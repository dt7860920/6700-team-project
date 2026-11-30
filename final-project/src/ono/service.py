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
from ono.config import Settings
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


class _StoreProgress:
    """A :class:`~ono.progress.ProgressSink` that writes into the live scan record."""

    def __init__(self, store: ScanStore, scan_id: str) -> None:
        self._store = store
        self._scan_id = scan_id

    def step(self, message: str) -> None:
        event = ProgressEvent(at=utcnow(), message=message)

        def change(scan: Scan) -> Scan:
            events = [*scan.events, event][-MAX_EVENTS:]
            return scan.model_copy(update={"progress": message, "events": events})

        self._store.update_scan(self._scan_id, change)

    def stage(self, result: StageResult) -> None:
        def change(scan: Scan) -> Scan:
            return scan.model_copy(update={"pipeline": [*scan.pipeline, result]})

        self._store.update_scan(self._scan_id, change)


class ScanService:
    def __init__(
        self,
        settings: Settings,
        registry: TargetRegistry,
        analyzer: BaseAnalyzer,
        store: ScanStore,
        metrics: Metrics | None = None,
    ) -> None:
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
        self._closed = False
        # Prometheus collectors (None = metrics disabled). Every hook is a counter
        # increment or a gauge set - never I/O - so they are safe under the lock and on
        # the event loop, and they change nothing about how a scan runs.
        self._metrics = metrics

    # -- Public API ---------------------------------------------------------------
    @property
    def active_scans(self) -> int:
        with self._lock:
            return len(self._running)

    @property
    def queued_scans(self) -> int:
        with self._lock:
            return len(self._queued)

    def submit_scan(self, request: ScanRequest) -> Scan:
        """Authorize, create a ``queued`` record, start the scan in the background.

        Returns immediately with the record (poll :meth:`get_scan`).

        Raises:
            UnauthorizedTargetError: if ``request.target_id`` is not in the allowlist.
            ScanBusyError: if the worker pool and its queue are both full.
        """
        # Resolve configured targets through the exact allowlist. A user-selected
        # repository is accepted only after a server-side public GitHub check.
        target = self._resolve_target(request)

        # 2. Admission: a bounded queue, never an unbounded backlog of model sessions.
        with self._lock:
            running, queued = len(self._running), len(self._queued)
            if self._closed or running + queued >= self.max_active_scans + self.max_queued_scans:
                raise ScanBusyError(running, queued, self.max_active_scans, self.max_queued_scans)
            scan = self._create_record(target, status="queued")
            self._queued.add(scan.scan_id)
            self._futures[scan.scan_id] = self._pool.submit(
                self._worker, scan.scan_id, target, request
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

    def run_scan(self, request: ScanRequest) -> ScanResponse:
        """Synchronous variant: authorize, run the pipeline here, persist, return findings.

        Raises:
            UnauthorizedTargetError: if ``request.target_id`` is not in the allowlist.
        """
        target = self._resolve_target(request)
        scan = self._create_record(target, status="running")
        scan, findings = self._execute(scan.scan_id, target, request)
        return ScanResponse(**scan.model_dump(), findings=findings)

    def check_repository(self, repo_url: str) -> dict[str, object]:
        """Return the public source check shown before the user starts a scan."""
        return check_public_github_repo(repo_url, max_clone_mb=self.settings.max_clone_mb)

    def _resolve_target(self, request: ScanRequest) -> Target:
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

    def get_scan(self, scan_id: str) -> Scan | None:
        return self.store.get_scan(scan_id)

    def get_findings(self, scan_id: str) -> list[Finding] | None:
        return self.store.get_findings(scan_id)

    def get_finding(self, finding_id: str) -> Finding | None:
        return self.store.get_finding(finding_id)

    def list_scans(self, *, limit: int, offset: int) -> list[Scan]:
        """Newest-first page of scans for the history view (``GET /scans``)."""
        return self.store.list_scans(limit=limit, offset=offset)

    def count_scans(self) -> int:
        return self.store.count_scans()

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
    def _create_record(self, target: Target, *, status: ScanStatus) -> Scan:
        queued = status == "queued"
        scan = Scan(
            scan_id=f"scn_{uuid.uuid4().hex[:12]}",
            target_id=target.target_id,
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

    def _worker(self, scan_id: str, target: Target, request: ScanRequest) -> None:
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
        findings = findings or []
        completed_at: datetime = utcnow()
        by_rung: dict[int, int] = {}
        for f in findings:
            by_rung[f.rung] = by_rung.get(f.rung, 0) + 1

        def change(scan: Scan) -> Scan:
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
