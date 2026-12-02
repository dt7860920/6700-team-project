"""Scan service - the one place that resolves scan sources and runs the pipeline.

Both the HTTP API and the Gradio UI call :class:`ScanService`. Configured targets
must be allowlisted; public GitHub sources are validated server-side before use.

Scans are **asynchronous**: :meth:`ScanService.submit_scan` authorizes the target,
creates a ``queued`` scan record and hands the work to a small thread pool
(``settings.max_active_scans`` workers; a scan does blocking work - subprocess,
Docker, httpx - so it must never run on the event loop). Callers poll the record,
which the worker keeps up to date through a :class:`~ono.progress.ProgressSink`:

    queued -> running (progress: "Cloning ...", "Analyzing candidate 2 of 3 ...")
           -> done (findings persisted) | failed (message)

Beyond ``max_active_scans + max_queued_scans`` in-flight scans, ``submit_scan`` raises
:class:`~ono.errors.ScanBusyError` (HTTP 429) instead of growing the queue without bound.

:meth:`ScanService.run_scan` is the synchronous variant (create -> execute -> persist on
the calling thread) that the worker, tests and scripts use.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime

from ono.analyzer import BaseAnalyzer
from ono.config import Settings, request_id_var
from ono.errors import PipelineError, ScanBusyError
from ono.metrics import Metrics
from ono.models import (
    Finding,
    ProgressEvent,
    ReadinessCheck,
    ReadyResponse,
    Scan,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    StageResult,
    utcnow,
)
from ono.sca import ScaReport
from ono.sources import SourceCheckError, check_public_github_repo, target_from_public_github
from ono.store import ScanStore
from ono.targets import Target, TargetRegistry

log = logging.getLogger(__name__)

MAX_EVENTS = 200
"""Cap on the per-scan activity log kept in the record (oldest entries are dropped)."""

MAX_IDEMPOTENCY_KEYS = 4096
"""Cap on remembered idempotency keys per process (oldest are dropped first)."""


class _StoreProgress:
    """A :class:`~ono.progress.ProgressSink` that writes into the live scan record."""

    def __init__(self, store: ScanStore, scan_id: str) -> None:
        """Target updates at the scan record identified by ``scan_id`` in ``store``."""
        self._store = store
        self._scan_id = scan_id

    def step(self, message: str) -> None:
        """Set the record's ``progress`` line and append the event (capped at ``MAX_EVENTS``)."""
        event = ProgressEvent(at=utcnow(), message=message)

        def change(scan: Scan) -> Scan:
            """Apply the new progress message and trimmed event log to ``scan``."""
            events = [*scan.events, event][-MAX_EVENTS:]
            return scan.model_copy(update={"progress": message, "events": events})

        self._store.update_scan(self._scan_id, change)

    def stage(self, result: StageResult) -> None:
        """Append a completed pipeline stage's result to the record."""

        def change(scan: Scan) -> Scan:
            """Append ``result`` to ``scan``'s pipeline list."""
            return scan.model_copy(update={"pipeline": [*scan.pipeline, result]})

        self._store.update_scan(self._scan_id, change)


class ScanService:
    """Resolves scan sources, runs the analysis pipeline, and persists/serves results."""

    def __init__(
        self,
        settings: Settings,
        registry: TargetRegistry,
        analyzer: BaseAnalyzer,
        store: ScanStore,
        metrics: Metrics | None = None,
    ) -> None:
        """Wire up the target registry, analyzer backend, store, and the scan worker pool."""
        self.settings = settings
        self.registry = registry
        self.analyzer = analyzer
        self.store = store
        self.max_active_scans = settings.max_active_scans
        self.max_queued_scans = settings.max_queued_scans
        self._pool = ThreadPoolExecutor(
            max_workers=self.max_active_scans, thread_name_prefix="ono-scan"
        )
        self._lock = threading.Lock()
        self._running: set[str] = set()
        self._queued: set[str] = set()
        self._futures: dict[str, Future[None]] = {}
        # Idempotency: (owner, key) -> scan_id, so a retried POST /scans with the same
        # Idempotency-Key returns the original scan instead of starting a second one.
        self._idempotency: dict[tuple[str, str], str] = {}
        self._closed = False
        # Prometheus collectors (None = metrics disabled). Every hook is a counter
        # increment or a gauge set - never I/O - so they are safe under the lock and on
        # the event loop, and they change nothing about how a scan runs.
        self._metrics = metrics

    # -- Public API ---------------------------------------------------------------
    @property
    def metrics(self) -> Metrics | None:
        """The Prometheus collectors (None when metrics are disabled)."""
        return self._metrics

    @property
    def active_scans(self) -> int:
        """Count of scans currently running on a worker thread."""
        with self._lock:
            return len(self._running)

    @property
    def queued_scans(self) -> int:
        """Count of scans admitted but waiting for a free worker."""
        with self._lock:
            return len(self._queued)

    def submit_scan(
        self,
        request: ScanRequest,
        *,
        owner: str = "",
        idempotency_key: str | None = None,
    ) -> Scan:
        """Authorize, create a ``queued`` record, start the scan in the background.

        Returns immediately with the record (poll :meth:`get_scan`). ``owner`` is stored on
        the record so reads can be access-controlled per principal. When ``idempotency_key``
        is given and a scan already exists for this ``(owner, key)``, that existing scan is
        returned and no second scan is started.

        Raises:
            UnauthorizedTargetError: if ``request.target_id`` is not in the allowlist.
            ScanBusyError: if the worker pool and its queue are both full.
        """
        # Resolve configured targets through the exact allowlist. A user-selected
        # repository is accepted only after a server-side public GitHub check.
        target = self._resolve_target(request)

        # Capture the originating request id so every background-scan log line carries it.
        request_id = request_id_var.get()

        # 2. Admission: a bounded queue, never an unbounded backlog of model sessions.
        with self._lock:
            if idempotency_key is not None:
                existing_id = self._idempotency.get((owner, idempotency_key))
                if existing_id is not None:
                    existing = self.store.get_scan(existing_id)
                    if existing is not None:
                        return existing
            running, queued = len(self._running), len(self._queued)
            if self._closed or running + queued >= self.max_active_scans + self.max_queued_scans:
                raise ScanBusyError(running, queued, self.max_active_scans, self.max_queued_scans)
            scan = self._create_record(target, status="queued", owner=owner)
            if idempotency_key is not None:
                self._remember_idempotency(owner, idempotency_key, scan.scan_id)
            self._queued.add(scan.scan_id)
            self._futures[scan.scan_id] = self._pool.submit(
                self._worker, scan.scan_id, target, request, request_id
            )
            self._publish_inflight()
        log.info(
            "scan %s queued for target %s (backend=%s; %d running, %d queued)",
            scan.scan_id,
            target.target_id,
            self.analyzer.backend,
            running,
            queued + 1,
        )
        return scan

    def run_scan(self, request: ScanRequest, *, owner: str = "") -> ScanResponse:
        """Synchronous variant: authorize, run the pipeline here, persist, return findings.

        Raises:
            UnauthorizedTargetError: if ``request.target_id`` is not in the allowlist.
        """
        target = self._resolve_target(request)
        scan = self._create_record(target, status="running", owner=owner)
        scan, findings = self._execute(scan.scan_id, target, request)
        return ScanResponse(**scan.model_dump(), findings=findings)

    def _remember_idempotency(self, owner: str, key: str, scan_id: str) -> None:
        """Record ``(owner, key) -> scan_id`` under the lock, bounding the map's size."""
        self._idempotency[(owner, key)] = scan_id
        while len(self._idempotency) > MAX_IDEMPOTENCY_KEYS:
            self._idempotency.pop(next(iter(self._idempotency)))

    def check_repository(self, repo_url: str) -> dict[str, object]:
        """Return the public source check shown before the user starts a scan."""
        return check_public_github_repo(repo_url, max_clone_mb=self.settings.max_clone_mb)

    def _resolve_target(self, request: ScanRequest) -> Target:
        """Resolve the request to a ``Target``: allowlisted ``target_id`` or checked repo URL."""
        if request.repo_url is not None:
            if self.analyzer.backend != "service":
                raise SourceCheckError(
                    "Scanning a repository URL requires the real service backend; "
                    "the mock backend only returns demo results."
                )
            return target_from_public_github(request.repo_url)
        if request.target_id is None:  # ScanRequest validation normally prevents this.
            raise ValueError("a configured target or public repository URL is required")
        return self.registry.require(request.target_id)

    def wait(self, scan_id: str, timeout: float | None = None) -> Scan | None:
        """Block until the background scan ``scan_id`` has ended (tests / scripts)."""
        with self._lock:
            future = self._futures.get(scan_id)
        if future is not None:
            future.result(timeout=timeout)
        return self.store.get_scan(scan_id)

    def get_scan(self, scan_id: str, *, owner: str | None = None) -> Scan | None:
        """Return the scan, or ``None`` if unknown or not owned by ``owner``.

        ``owner=None`` disables the ownership check (in-process callers: the UI, scripts,
        tests). The HTTP API always passes the caller's identity, so a non-owner read gets
        ``None`` here and a 404 at the route (issue #114 follow-up).
        """
        scan = self.store.get_scan(scan_id)
        if scan is None or (owner is not None and scan.owner != owner):
            return None
        return scan

    def get_findings(self, scan_id: str, *, owner: str | None = None) -> list[Finding] | None:
        """Findings for a scan, or ``None`` if the scan is unknown or not owned by ``owner``."""
        if owner is not None:
            scan = self.store.get_scan(scan_id)
            if scan is None or scan.owner != owner:
                return None
        return self.store.get_findings(scan_id)

    def get_finding(self, finding_id: str, *, owner: str | None = None) -> Finding | None:
        """One finding by id, or ``None`` if unknown or its scan is not owned by ``owner``."""
        finding = self.store.get_finding(finding_id)
        if finding is None:
            return None
        if owner is not None:
            scan = self.store.get_scan(finding.scan_id)
            if scan is None or scan.owner != owner:
                return None
        return finding

    def list_scans(self, *, limit: int, offset: int, owner: str | None = None) -> list[Scan]:
        """Newest-first page of scans for the history view (``GET /scans``).

        ``owner`` scopes the page to one principal's scans; ``None`` lists all (in-process).
        """
        return self.store.list_scans(limit=limit, offset=offset, owner=owner)

    def count_scans(self, owner: str | None = None) -> int:
        """Total scan count, scoped to ``owner`` when given."""
        return self.store.count_scans(owner=owner)

    def readiness(self) -> ReadyResponse:
        """Probe the external dependencies this backend needs (model endpoint, Executor).

        Blocking (short HTTP probes), so the route runs it in a thread pool. The mock backend
        has no external dependency and is reported ready with no checks. Each probe degrades to
        a failed check with the reason rather than raising, so ``/ready`` always answers.
        """
        backend = self.analyzer.backend
        checks: list[ReadinessCheck] = []
        # ServiceAnalyzer exposes `.executor` (ExecutorClient) and `.model` (with `.health`);
        # the mock backend has neither, so getattr keeps this backend-agnostic.
        executor = getattr(self.analyzer, "executor", None)
        if executor is not None:
            # Prefer the no-retry probe so a down Executor fails readiness fast, not after
            # the full retry/backoff schedule; fall back to health() for any stub without it.
            probe = getattr(executor, "health_once", None) or getattr(executor, "health", None)
            if callable(probe):
                checks.append(self._probe("executor", probe))
        model = getattr(self.analyzer, "model", None)
        model_health = getattr(model, "health", None)
        if callable(model_health):
            checks.append(self._probe("model", model_health))
        return ReadyResponse(ready=all(c.ok for c in checks), backend=backend, checks=checks)

    @staticmethod
    def _probe(name: str, health: Callable[[], object]) -> ReadinessCheck:
        """Call ``health()``; turn any exception into a failed (not raised) check."""
        try:
            health()
        except Exception as exc:
            # Any probe failure means "not ready"; surface the reason, never raise.
            return ReadinessCheck(name=name, ok=False, detail=str(exc)[:300])
        return ReadinessCheck(name=name, ok=True)

    def close(self) -> None:
        """Stop accepting scans; queued ones are marked failed, running ones finish."""
        with self._lock:
            self._closed = True
            pending = list(self._queued)
        self._pool.shutdown(wait=False, cancel_futures=True)
        for scan_id in pending:
            self._finish(
                scan_id, status="failed", message="server shut down before the scan started"
            )

    # -- Internals ----------------------------------------------------------------
    def _create_record(self, target: Target, *, status: ScanStatus, owner: str = "") -> Scan:
        """Build and persist a new ``Scan`` record for ``target``; returns it."""
        queued = status == "queued"
        scan = Scan(
            scan_id=f"scn_{uuid.uuid4().hex[:12]}",
            target_id=target.target_id,
            owner=owner,
            target_name=target.name,
            languages=list(target.languages),
            status=status,
            model_backend=self.analyzer.backend,
            created_at=utcnow(),
            started_at=None if queued else utcnow(),
            progress="Waiting for a free scan worker" if queued else "Starting",
        )
        self.store.put_scan(scan, [])
        return scan

    def _publish_inflight(self) -> None:
        """Refresh the active/queued gauges. Call with ``self._lock`` held."""
        if self._metrics is not None:
            self._metrics.set_inflight(active=len(self._running), queued=len(self._queued))

    def _worker(
        self, scan_id: str, target: Target, request: ScanRequest, request_id: str = "-"
    ) -> None:
        """Thread-pool entry point: move the scan from queued to running, execute, clean up."""
        # Carry the originating request id into this worker thread so every log line emitted
        # while the scan runs shares that id (contextvars do not cross the thread-pool boundary
        # on their own). Observability gap #7.
        token = request_id_var.set(request_id)
        with self._lock:
            self._queued.discard(scan_id)
            self._running.add(scan_id)
            self._publish_inflight()
        try:
            self._execute(scan_id, target, request)
        except Exception:  # _execute reports every failure into the record; belt and braces
            log.exception("scan %s worker crashed", scan_id)
        finally:
            with self._lock:
                self._running.discard(scan_id)
                self._futures.pop(scan_id, None)
                self._publish_inflight()
            request_id_var.reset(token)

    def _execute(
        self, scan_id: str, target: Target, request: ScanRequest
    ) -> tuple[Scan, list[Finding]]:
        """Run the pipeline for an existing record, updating it live; never raises."""
        started_at = utcnow()
        self.store.update_scan(
            scan_id,
            lambda s: s.model_copy(
                update={"status": "running", "started_at": started_at, "progress": "Starting"}
            ),
        )
        log.info(
            "scan %s started for target %s (backend=%s)",
            scan_id,
            target.target_id,
            self.analyzer.backend,
        )
        progress = _StoreProgress(self.store, scan_id)
        try:
            if target.snapshot.startswith("github-public:"):
                progress.step("Checking public GitHub source and supported languages")
                checked = self.check_repository(target.source)
                if not checked["scan_ready"]:
                    raise SourceCheckError(str(checked["message"]))
            result = self.analyzer.run(scan_id, target, request.options, progress=progress)
        except SourceCheckError as exc:
            scan = self._finish(scan_id, status="failed", message=f"source check failed: {exc}")
            return scan, []
        except Exception as exc:
            log.exception("scan %s failed", scan_id)
            # PipelineError carries an operator-safe reason (e.g. "executor unreachable at
            # ..."); anything else stays generic so internals never leak into the response.
            message = (
                f"analysis pipeline failed: {exc}"[:500]
                if isinstance(exc, PipelineError)
                else "analysis pipeline raised; see server logs"
            )
            scan = self._finish(scan_id, status="failed", message=message)
            return scan, []

        if self._metrics is not None:
            self._metrics.verifier_results(
                passed=result.verifier_passed,
                failed=result.verifier_failed,
                skipped=result.verifier_skipped,
            )
        findings = result.findings
        scan = self._finish(
            scan_id,
            status="done",
            message=result.summary,
            findings=findings,
            pipeline=result.stages,
            sca=result.sca,
        )
        log.info("scan %s done: %s", scan_id, result.summary)
        return scan, findings

    def _finish(
        self,
        scan_id: str,
        *,
        status: ScanStatus,
        message: str,
        findings: list[Finding] | None = None,
        pipeline: list[StageResult] | None = None,
        sca: ScaReport | None = None,
    ) -> Scan:
        """Mark the record done/failed, store findings/pipeline/sca, and update metrics."""
        findings = findings or []
        completed_at: datetime = utcnow()
        by_rung: dict[int, int] = {}
        for f in findings:
            by_rung[f.rung] = by_rung.get(f.rung, 0) + 1

        def change(scan: Scan) -> Scan:
            """Apply the final status, counts, and optional pipeline/sca to ``scan``."""
            update: dict[str, object] = {
                "status": status,
                "completed_at": completed_at,
                "message": message,
                "progress": "",
                "findings_count": len(findings),
                "findings_by_rung": by_rung,
                "events": [
                    *scan.events,
                    ProgressEvent(at=completed_at, message=f"Scan {status}: {message}"),
                ][-MAX_EVENTS:],
            }
            if pipeline is not None:
                update["pipeline"] = pipeline
            if sca is not None:
                update["sca"] = sca
            return scan.model_copy(update=update)

        updated = self.store.update_scan(scan_id, change)
        if updated is None:  # the record vanished (not possible with the in-memory store)
            msg = f"scan {scan_id!r} disappeared from the store"
            raise RuntimeError(msg)
        self.store.put_scan(updated, findings)
        if self._metrics is not None:
            self._metrics.scan_finished(updated, findings)
        return updated
