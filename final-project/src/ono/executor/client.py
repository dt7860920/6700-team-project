"""Typed client for the Executor service - what the orchestrator (step 3b) will use.

Nothing here touches Docker. The client packs a local workspace into a gzipped tar,
uploads it, and then mirrors the sandbox operations one-to-one, returning the same
pydantic models the service emits. Every call has a timeout; every failure is a
subclass of :class:`ExecutorError`.

    client = ExecutorClient("http://executor:8081", token)
    with client.sandbox("scn_123", Path(".ono-workspace/scn_123")) as sbx:
        sbx.grep("execute\\(")
        sbx.apply_patch(diff)
        sbx.run_tests()
        sbx.reset()
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

import httpx

from ono.executor.archive import ArchiveError, pack_workspace
from ono.executor.models import (
    ExecutorHealth,
    FileContent,
    GrepResult,
    PatchResult,
    ProvisionResult,
    RunResult,
    SandboxInfo,
    TestRunResult,
    TreeListing,
)
from ono.retry import RetryPolicy, parse_retry_after, retry_call

__all__ = [
    "ExecutorAuthError",
    "ExecutorClient",
    "ExecutorError",
    "ExecutorRequestError",
    "ExecutorUnavailableError",
    "SandboxHandle",
    "SandboxNotFoundError",
    "SandboxNotRunningError",
]

log = logging.getLogger(__name__)

_DEFAULT_TIMEOUT_S = 30.0
_RUN_SLACK_S = 30.0  # request timeout for run() = command budget + this
_PROVISION_DEFAULT_S = 300.0  # the server's default build budget (sandbox_deps_timeout_s)
_PROVISION_SLACK_S = 240.0  # + two tar round-trips and the builder's start/teardown

# Retrying ephemeral failures with jittered exponential backoff. Idempotency is respected
# by _is_retriable(): a connection-level failure (the request never reached the server) is
# retried for any method; a read timeout or a 502/503/504 - where a non-idempotent POST may
# already have taken effect - is retried only for idempotent methods (GET/HEAD/DELETE).
_EXECUTOR_RETRY = RetryPolicy(max_attempts=3, base_delay_s=0.2, max_delay_s=3.0)
_RETRY_STATUSES = frozenset({502, 503, 504})
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})


class ExecutorError(RuntimeError):
    """Base class for every client failure."""


class ExecutorUnavailableError(ExecutorError):
    """The Executor could not be reached (connection refused, DNS, read timeout)."""


class _ConnectFailureError(ExecutorUnavailableError):
    """Transport failure *before* the request reached the server (safe to retry any method)."""


class ExecutorAuthError(ExecutorError):
    """401: missing or wrong token."""


class SandboxNotFoundError(ExecutorError):
    """404: the sandbox id is unknown (destroyed, swept, or never existed)."""


class SandboxNotRunningError(ExecutorError):
    """409: the jail died (OOM / fork bomb / ...); ``reset()`` recreates it."""


class ExecutorRequestError(ExecutorError):
    """Any other non-2xx answer; ``status_code`` and ``detail`` carry the specifics."""

    def __init__(self, status_code: int, detail: str, *, retry_after: float | None = None) -> None:
        """Store the status code, detail and any ``Retry-After`` wait alongside the
        formatted message."""
        super().__init__(f"executor returned {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail
        self.retry_after = retry_after
        """Server-requested wait (seconds) from a ``Retry-After`` header, when one was sent."""


class ExecutorClient:
    """Thin, typed HTTP client. Safe to share across threads (httpx.Client is)."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout_s: float = _DEFAULT_TIMEOUT_S,
        max_archive_bytes: int = 200_000_000,
        transport: httpx.BaseTransport | None = None,
        retry_policy: RetryPolicy = _EXECUTOR_RETRY,
    ) -> None:
        """Build the underlying ``httpx.Client``, requiring a non-empty ``token``."""
        if not token:
            msg = "ExecutorClient needs the executor token"
            raise ValueError(msg)
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        self.max_archive_bytes = max_archive_bytes
        self._retry = retry_policy
        self._http = httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {token}", "User-Agent": "ono-executor-client"},
            timeout=timeout_s,
            transport=transport,
        )

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> Self:
        """Return ``self`` for ``with`` usage."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the client on context exit."""
        self.close()

    # -- transport ----------------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        content: bytes | None = None,
        params: dict[str, str] | None = None,
        timeout_s: float | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Issue one request, retrying transient failures per ``self._retry`` (see
        :func:`_is_retriable`)."""
        idempotent = method.upper() in _IDEMPOTENT_METHODS

        def attempt() -> httpx.Response:
            """One retry attempt: delegate to :meth:`_request_once` with the outer call's
            arguments."""
            return self._request_once(
                method,
                path,
                json=json,
                content=content,
                params=params,
                timeout_s=timeout_s,
                headers=headers,
            )

        return retry_call(
            attempt,
            retry_on=lambda exc: _is_retriable(exc, idempotent=idempotent),
            policy=self._retry,
            on_retry=lambda n, exc, delay: log.warning(
                "executor transient failure on %s %s (%s); retry %d in %.2fs",
                method,
                path,
                exc,
                n,
                delay,
            ),
            retry_after=lambda exc: getattr(exc, "retry_after", None),
        )

    def _request_once(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        content: bytes | None = None,
        params: dict[str, str] | None = None,
        timeout_s: float | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Issue one request with no retry, translating transport failures and non-2xx
        responses into the matching ``Executor*Error``."""
        try:
            response = self._http.request(
                method,
                path,
                json=json,
                content=content,
                params=params,
                headers=headers,
                timeout=timeout_s if timeout_s is not None else self.timeout_s,
            )
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
            # The request never left the client / never reached the server: retry any method.
            raise _ConnectFailureError(f"executor unreachable on {method} {path}: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise ExecutorUnavailableError(f"executor timed out on {method} {path}: {exc}") from exc
        except httpx.HTTPError as exc:
            raise ExecutorUnavailableError(
                f"executor unreachable on {method} {path}: {exc}"
            ) from exc
        if response.is_success:
            return response
        detail = _detail(response)
        if response.status_code == 401:
            raise ExecutorAuthError(f"executor rejected the token: {detail}")
        if response.status_code == 404:
            raise SandboxNotFoundError(detail)
        if response.status_code == 409:
            raise SandboxNotRunningError(detail)
        raise ExecutorRequestError(
            response.status_code,
            detail,
            retry_after=parse_retry_after(response.headers.get("retry-after")),
        )

    # -- service ------------------------------------------------------------------
    def health(self) -> ExecutorHealth:
        """Current health of the Executor, retried on transient failure."""
        return ExecutorHealth.model_validate(self._request("GET", "/health").json())

    def health_once(self) -> ExecutorHealth:
        """A single, no-retry health probe. Used by ``/ready``, which must fail fast: a down
        Executor should answer 503 promptly rather than after the full retry/backoff schedule."""
        return ExecutorHealth.model_validate(self._request_once("GET", "/health").json())

    def list_sandboxes(self) -> list[SandboxInfo]:
        """Every sandbox the Executor currently tracks."""
        data = self._request("GET", "/sandboxes").json()
        return [SandboxInfo.model_validate(item) for item in data]

    # -- lifecycle ----------------------------------------------------------------
    def create(self, scan_id: str, workspace_dir: Path, *, runtime: str = "python") -> SandboxInfo:
        """Pack ``workspace_dir`` and create a sandbox holding it. ``runtime`` ("python",
        "node" or "php") picks the jail's base image - see ``select_image`` on the Executor
        side."""
        try:
            archive = pack_workspace(workspace_dir, max_bytes=self.max_archive_bytes)
        except ArchiveError as exc:
            raise ExecutorRequestError(413, str(exc)) from exc
        return self.create_from_archive(scan_id, archive, runtime=runtime)

    def create_from_archive(
        self, scan_id: str, archive: bytes, *, runtime: str = "python"
    ) -> SandboxInfo:
        """Upload an already-packed gzipped tar and create a sandbox from it."""
        response = self._request(
            "POST",
            "/sandboxes",
            content=archive,
            params={"scan_id": scan_id, "runtime": runtime},
            headers={"Content-Type": "application/gzip"},
            timeout_s=max(self.timeout_s, 300.0),  # image pull + extraction can be slow
        )
        return SandboxInfo.model_validate(response.json())

    def get(self, sandbox_id: str) -> SandboxInfo:
        """Current info for ``sandbox_id``."""
        return SandboxInfo.model_validate(self._request("GET", f"/sandboxes/{sandbox_id}").json())

    def destroy(self, sandbox_id: str) -> None:
        """Tear the sandbox down. Idempotent from the caller's view: an unknown id is fine."""
        with contextlib.suppress(SandboxNotFoundError):
            self._request("DELETE", f"/sandboxes/{sandbox_id}")

    def reset(self, sandbox_id: str) -> SandboxInfo:
        """Reset ``sandbox_id`` back to its clean snapshot."""
        response = self._request(
            "POST", f"/sandboxes/{sandbox_id}/reset", timeout_s=max(self.timeout_s, 300.0)
        )
        return SandboxInfo.model_validate(response.json())

    # -- operations ---------------------------------------------------------------
    def read_file(self, sandbox_id: str, path: str) -> FileContent:
        """Whole file content for ``path`` in ``sandbox_id``."""
        response = self._request("POST", f"/sandboxes/{sandbox_id}/read", json={"path": path})
        return FileContent.model_validate(response.json())

    def read_lines(self, sandbox_id: str, path: str, start: int, end: int) -> FileContent:
        """Lines ``start..end`` of ``path`` in ``sandbox_id``."""
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/read",
            json={"path": path, "start": start, "end": end},
        )
        return FileContent.model_validate(response.json())

    def tree(
        self, sandbox_id: str, path: str = ".", *, max_entries: int = 2000, max_depth: int = 12
    ) -> TreeListing:
        """Directory listing for ``sandbox_id``, bounded by ``max_entries``/``max_depth``."""
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/tree",
            json={"path": path, "max_entries": max_entries, "max_depth": max_depth},
            timeout_s=max(self.timeout_s, 90.0),
        )
        return TreeListing.model_validate(response.json())

    def grep(
        self,
        sandbox_id: str,
        pattern: str,
        path: str = ".",
        *,
        ignore_case: bool = False,
        max_matches: int = 200,
    ) -> GrepResult:
        """Search ``sandbox_id``'s workspace for ``pattern``, bounded by ``max_matches``."""
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/grep",
            json={
                "pattern": pattern,
                "path": path,
                "ignore_case": ignore_case,
                "max_matches": max_matches,
            },
            timeout_s=max(self.timeout_s, 90.0),
        )
        return GrepResult.model_validate(response.json())

    def apply_patch(self, sandbox_id: str, diff: str) -> PatchResult:
        """Apply a unified diff to ``sandbox_id``'s workspace."""
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/apply_patch",
            json={"diff": diff},
            timeout_s=max(self.timeout_s, 90.0),
        )
        return PatchResult.model_validate(response.json())

    def run(self, sandbox_id: str, cmd: str, timeout_s: float | None = None) -> RunResult:
        """Run ``cmd`` in ``sandbox_id``, bounded by ``timeout_s``."""
        body: dict[str, Any] = {"cmd": cmd}
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/run",
            json=body,
            timeout_s=(timeout_s or self.timeout_s) + _RUN_SLACK_S,
        )
        return RunResult.model_validate(response.json())

    def run_tests(self, sandbox_id: str, timeout_s: float | None = None) -> TestRunResult:
        """Detect and run the test suite in ``sandbox_id``, bounded by ``timeout_s``."""
        body: dict[str, Any] = {}
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/run_tests",
            json=body,
            timeout_s=(timeout_s or self.timeout_s) + _RUN_SLACK_S,
        )
        return TestRunResult.model_validate(response.json())

    def provision(
        self, sandbox_id: str, timeout_s: float | None = None, *, near: list[str] | None = None
    ) -> ProvisionResult:
        """Build the workspace's declared dependencies in the Executor's builder and ship
        them into the jail. ``near`` lists sink files to provision from the nearest manifest.
        A failed build is a result (``status="failed"``), not an error."""
        body: dict[str, Any] = {}
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        if near:
            body["near"] = list(near)
        # Build budget + extraction + archive round-trips: generous, the server caps it.
        response = self._request(
            "POST",
            f"/sandboxes/{sandbox_id}/provision",
            json=body,
            timeout_s=(timeout_s or _PROVISION_DEFAULT_S) + _PROVISION_SLACK_S,
        )
        return ProvisionResult.model_validate(response.json())

    # -- convenience ----------------------------------------------------------------
    @contextmanager
    def sandbox(
        self, scan_id: str, workspace_dir: Path, *, runtime: str = "python"
    ) -> Iterator[SandboxHandle]:
        """``with client.sandbox(...) as sbx:`` - destroyed on exit, even on error."""
        info = self.create(scan_id, workspace_dir, runtime=runtime)
        handle = SandboxHandle(client=self, info=info)
        try:
            yield handle
        finally:
            self.destroy(info.sandbox_id)


@dataclass(slots=True)
class SandboxHandle:
    """A bound view of one sandbox: the client methods minus the ``sandbox_id`` argument."""

    client: ExecutorClient
    info: SandboxInfo

    @property
    def sandbox_id(self) -> str:
        """This handle's sandbox id."""
        return self.info.sandbox_id

    def read_file(self, path: str) -> FileContent:
        """See :meth:`ExecutorClient.read_file`."""
        return self.client.read_file(self.sandbox_id, path)

    def read_lines(self, path: str, start: int, end: int) -> FileContent:
        """See :meth:`ExecutorClient.read_lines`."""
        return self.client.read_lines(self.sandbox_id, path, start, end)

    def tree(self, path: str = ".", *, max_entries: int = 2000, max_depth: int = 12) -> TreeListing:
        """See :meth:`ExecutorClient.tree`."""
        return self.client.tree(self.sandbox_id, path, max_entries=max_entries, max_depth=max_depth)

    def grep(
        self, pattern: str, path: str = ".", *, ignore_case: bool = False, max_matches: int = 200
    ) -> GrepResult:
        """See :meth:`ExecutorClient.grep`."""
        return self.client.grep(
            self.sandbox_id, pattern, path, ignore_case=ignore_case, max_matches=max_matches
        )

    def apply_patch(self, diff: str) -> PatchResult:
        """See :meth:`ExecutorClient.apply_patch`."""
        return self.client.apply_patch(self.sandbox_id, diff)

    def run(self, cmd: str, timeout_s: float | None = None) -> RunResult:
        """See :meth:`ExecutorClient.run`."""
        return self.client.run(self.sandbox_id, cmd, timeout_s)

    def run_tests(self, timeout_s: float | None = None) -> TestRunResult:
        """See :meth:`ExecutorClient.run_tests`."""
        return self.client.run_tests(self.sandbox_id, timeout_s)

    def provision(
        self, timeout_s: float | None = None, *, near: list[str] | None = None
    ) -> ProvisionResult:
        """See :meth:`ExecutorClient.provision`."""
        return self.client.provision(self.sandbox_id, timeout_s, near=near)

    def reset(self) -> SandboxInfo:
        """Reset the sandbox and update ``self.info`` to the result."""
        self.info = self.client.reset(self.sandbox_id)
        return self.info

    def destroy(self) -> None:
        """See :meth:`ExecutorClient.destroy`."""
        self.client.destroy(self.sandbox_id)


def _is_retriable(exc: Exception, *, idempotent: bool) -> bool:
    """Which failures :meth:`ExecutorClient._request` may retry.

    A pure connection failure (:class:`_ConnectFailureError`) never reached the server, so it is
    safe to retry whatever the method. A ``429`` means the server *rejected* the request before
    acting on it (rate limit), so it too is safe to retry for any method, honouring any
    ``Retry-After``. A read timeout (:class:`ExecutorUnavailableError`) or a gateway 502/503/504
    (:class:`ExecutorRequestError`) might mean a non-idempotent request already ran, so those are
    retried only for idempotent methods. Everything else - a 401, 404, 409, 413 or any other 4xx
    - is permanent and never retried.
    """
    if isinstance(exc, _ConnectFailureError):
        return True
    if isinstance(exc, ExecutorUnavailableError):
        return idempotent
    if isinstance(exc, ExecutorRequestError):
        if exc.status_code == 429:
            return True
        return idempotent and exc.status_code in _RETRY_STATUSES
    return False


def _detail(response: httpx.Response) -> str:
    """Short human-readable error message from an HTTP response (its JSON ``detail``, or
    raw text)."""
    try:
        data = response.json()
    except ValueError:
        return response.text[:300]
    if isinstance(data, dict) and "detail" in data:
        return str(data["detail"])[:1000]
    return response.text[:300]
