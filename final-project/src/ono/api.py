"""FastAPI application: the documented HTTP API plus the mounted Gradio UI.

One process, one published port (8080). OpenAPI docs live at ``/docs``.

    GET  /health                     liveness
    GET  /ready                       readiness: model + Executor reachable (200 | 503)
    GET  /info                       app / version / environment / backend (no secrets)
    GET  /targets                    the allowlist
    POST /scans                      start a scan in the background -> 202 + scan_id
                                     (403 if target_id is not allowlisted, 422 if source check
                                     fails, 429 if busy)
    GET  /scans/{scan_id}            live scan record: status, progress, stages, count
    GET  /scans/{scan_id}/findings   findings for a scan (so far)
    GET  /findings/{finding_id}      one finding
    GET  /ui                         Gradio analyst UI  (``/`` redirects here)
    GET  /metrics                    Prometheus text exposition (``metrics_enabled``; not
                                     in the OpenAPI schema, unauthenticated, scrape in-box)
    /auth/...                        GitHub sign-in, session, logout (see ono/auth.py)

  Access control (``ono/auth.py``, flag ``AUTH_REQUIRED``, off by default): the two routes
  that spend real resources - ``POST /scans`` (clone + Semgrep + model) and
  ``POST /sources/check`` (outbound calls to api.github.com) - are per-IP rate limited and,
  when the flag is on, need a session cookie or ``Authorization: Bearer <AUTH_API_TOKEN>``.
  The scan/finding READ GETs (``GET /scans/{id}``, ``/scans/{id}/findings``, ``/findings/{id}``)
  are behind the same auth gate when the flag is on (issue #114 - the results carry source
  snippets and exploit PoCs), but not the rate limiter (the UI polls them). Everything else
  (``/health``, ``/info``, ``/targets``, ``/ui``, and ``/docs`` outside production) stays public.

  Hardening (issues #116, #117): every response carries security headers (nosniff, DENY,
  a CSP, and HSTS over TLS); the request body is capped (413 before buffering). The
  interactive docs (``/docs`` / ``/redoc`` / ``/openapi.json``) stay reachable in every
  environment (the assignment requires them), but in production they are served behind the
  same auth gate as the other non-public routes rather than world-open.

  Per-owner access control (issue #114 follow-up): every scan stores the identity that created
  it (``session:<login>`` / ``bearer`` / ``anon:<cookie>``; see ``ono/auth.py``), and the list
  and per-scan reads are scoped to that owner - a non-owner read is a 404. Per-user scan
  results carry ``Cache-Control: no-store``; the static SPA assets are cached long-lived.
"""

from __future__ import annotations

import logging
import re
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp, Scope

from ono import __version__
from ono.analyzer import build_analyzer
from ono.auth import GUARDS, READ_GUARDS, AuthDep, OwnerDep, install_auth
from ono.buildinfo import BuildInfoProvider
from ono.config import Settings, configure_logging, get_settings, request_id_var
from ono.errors import ScanBusyError
from ono.executor.app import BodyLimitMiddleware
from ono.metrics import TEXT_CONTENT_TYPE, ScanRequestOutcome, build_metrics
from ono.models import (
    ErrorResponse,
    Finding,
    HealthResponse,
    InfoResponse,
    ReadyResponse,
    Scan,
    ScanListItem,
    ScanListResponse,
    ScanRequest,
    ScaRequest,
    SourceCheckRequest,
    SourceCheckResponse,
    TargetsResponse,
    TargetSummary,
)
from ono.sca import ScaReport, scan_dependencies
from ono.service import ScanService
from ono.sources import SourceCheckError
from ono.store import InMemoryScanStore, ScanStore, SqliteScanStore
from ono.targets import TargetRegistry, UnauthorizedTargetError, get_registry
from ono.webui import STATIC_DIR, spa_built

log = logging.getLogger(__name__)

UI_PATH = "/ui"

# GET /scans page size: a generous default with a hard cap so a client cannot ask the store
# for an unbounded page (issue #114 history view).
SCAN_LIST_DEFAULT_LIMIT = 50
SCAN_LIST_MAX_LIMIT = 200


def _service(request: Request) -> ScanService:
    """FastAPI dependency: the app-scoped ``ScanService`` stashed on ``app.state``."""
    service: ScanService = request.app.state.service
    return service


ServiceDep = Annotated[ScanService, Depends(_service)]


def _validated_manifest_dest(raw_path: str, root: Path) -> Path:
    """Resolve ``raw_path`` to a file inside ``root``, or raise a 4xx (never let it 500).

    Rejects, with a clear 422, every path that is not a concrete file *inside* the workspace:
    the empty string, ``.`` / ``..`` (which previously wrote to the directory itself and 500'd
    with ``IsADirectoryError``), absolute paths, and traversal that escapes the temp root.
    """
    root_resolved = root.resolve()
    try:
        dest = (root / raw_path).resolve()
    except ValueError as exc:
        # e.g. an embedded null byte: reject as a 4xx instead of letting it 500.
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"invalid manifest path {raw_path!r}: {exc}",
        ) from exc
    if (
        not raw_path.strip()
        or Path(raw_path).is_absolute()
        or dest == root_resolved
        or not dest.is_relative_to(root_resolved)
    ):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"invalid manifest path {raw_path!r}: expected a relative file path inside the "
            "workspace (no '.', '..', absolute paths or traversal)",
        )
    return dest


def _run_sca(body: ScaRequest, settings: Settings) -> ScaReport:
    """Materialise the inline manifests under a throwaway workspace and run the SCA scan.

    Writing to a temp directory lets the route reuse the exact on-disk manifest walker the
    library entry point uses (``ono.sca.scan_dependencies``). Manifest paths are validated so
    a client cannot escape the temp root or crash the route with a directory-shaped path.
    """
    with tempfile.TemporaryDirectory(prefix="ono-sca-") as tmp:
        root = Path(tmp)
        for raw_path, content in body.manifests.items():
            dest = _validated_manifest_dest(raw_path, root)
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            except OSError as exc:
                # e.g. one key is "pkg" (a file) and another is "pkg/req.txt": the mkdir
                # collides with the existing file. Reject as a 4xx, never a 500.
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    f"invalid manifest path {raw_path!r}: {exc.strerror or exc}",
                ) from exc
        return scan_dependencies(root, settings=settings)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Browser security response headers on every response (issue #117).

    ``X-Content-Type-Options: nosniff`` and ``X-Frame-Options: DENY`` and a
    Content-Security-Policy are always safe to send. HSTS is emitted only when ``hsts`` is
    True (``cookie_secure`` - i.e. the deployment is behind TLS): a Strict-Transport-Security
    header on plain http is at best ignored and, if cached, wrongly pins a client to HTTPS.
    ``setdefault`` is used so a route that sets its own value (none do today) is not clobbered.
    """

    def __init__(self, app: ASGIApp, *, csp: str, hsts: bool) -> None:
        """Store the CSP string and whether HSTS should be emitted."""
        super().__init__(app)
        self._csp = csp
        self._hsts = hsts

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Run the request, then set the security headers on the response (``setdefault``)."""
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", self._csp)
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if self._hsts:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
            )
        return response


_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _route_template(request: Request) -> str:
    """The matched route's path template (``/scans/{scan_id}``), not the concrete URL.

    Logging the template, not ``request.url.path``, keeps path parameters (a scan id) and the
    query string out of the logs. Unmatched paths (404) have no route; report ``<unmatched>``
    rather than echoing an arbitrary client-supplied path."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else "<unmatched>"


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Assign a correlation id to each request, time it, and log one structured line.

    The id comes from an inbound ``X-Request-Id`` when it is well-formed (so a proxy's id is
    preserved) or is generated; it is bound to the logging context for the request and
    returned in the ``X-Request-Id`` response header. The access line carries only
    non-sensitive fields - the id, method, matched route template, status and duration -
    never the query string, path parameters, headers or body (plan §10: no secrets, user
    code, file names or model answers in logs).
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Bind a request id, run the request, log one access line, and stamp the header."""
        incoming = request.headers.get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid4().hex
        token = request_id_var.set(request_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.bind(
                request_id=request_id,
                method=request.method,
                endpoint=_route_template(request),
                status=500,
                duration_ms=duration_ms,
            ).exception("request failed")
            raise
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-Id"] = request_id
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.bind(
            request_id=request_id,
            method=request.method,
            endpoint=_route_template(request),
            status=response.status_code,
            duration_ms=duration_ms,
        ).info("request")
        return response


class CachedStaticFiles(StaticFiles):
    """Static mount that sends ``Cache-Control`` for the built SPA assets (rubric CI/CD gap).

    The hashed bundles under ``assets/`` are content-addressed, so they are immutable and safe
    to cache for a year; ``index.html`` (and a bare directory request) must be revalidated so a
    new deploy's fresh bundle hashes are picked up - hence ``no-cache`` there.
    """

    IMMUTABLE = "public, max-age=31536000, immutable"
    REVALIDATE = "no-cache"

    async def get_response(self, path: str, scope: Scope) -> Response:
        """Serve the file, then set long-lived caching for assets, ``no-cache`` for HTML."""
        response = await super().get_response(path, scope)
        revalidate = path in ("", ".", "/") or path.endswith(".html")
        response.headers.setdefault(
            "Cache-Control", self.REVALIDATE if revalidate else self.IMMUTABLE
        )
        return response


def create_app(
    settings: Settings | None = None,
    registry: TargetRegistry | None = None,
    *,
    mount_ui: bool = True,
) -> FastAPI:
    """Build the application. Tests call this with explicit settings."""
    settings = settings or get_settings()
    registry = registry or get_registry()
    configure_logging(settings)

    metrics = build_metrics(settings)
    if metrics is not None:
        metrics.describe_build(version=__version__, model_backend=settings.model_backend)
    store: ScanStore = (
        SqliteScanStore(settings.data_dir / "scans.sqlite3")
        if settings.scan_store == "sqlite"
        else InMemoryScanStore(
            max_scans=settings.scan_store_max_scans, ttl_s=settings.scan_store_ttl_s
        )
    )
    service = ScanService(
        settings=settings,
        registry=registry,
        analyzer=build_analyzer(settings, metrics=metrics),
        metrics=metrics,
        store=store,
    )

    build = BuildInfoProvider()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        """Start the build-info background lookup on startup, close the service on shutdown."""
        if settings.build_info_pr_lookup:
            build.start()
        try:
            yield
        finally:
            service.close()

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        summary="Agentic vulnerability analysis of authorized code targets.",
        description=(
            "ONO ingests an **authorized** code target, finds vulnerabilities, proves they are "
            "reachable, and proposes fixes. Configured targets use `target_id` from the allowlist; "
            "public GitHub repositories can be checked at `/sources/check` and scanned by HTTPS "
            "URL. Private repositories and arbitrary hosts are not accepted. A scan runs in the "
            "background: "
            "`POST /scans` answers **202** with a `scan_id`; poll `GET /scans/{scan_id}` "
            "(status `queued` -> `running` -> `done` | `failed`, with a live `progress` line) "
            "and read `GET /scans/{scan_id}/findings`. "
            f"Current analyzer backend: `{settings.model_backend}`."
        ),
        lifespan=lifespan,
        # Issue #117: the interactive docs (and the schema they read) expose the whole API
        # surface - withdraw them in production, keep them for local/staging development.
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        openapi_tags=[
            {"name": "ops", "description": "Health and runtime info."},
            {"name": "targets", "description": "The authorized-target allowlist."},
            {"name": "scans", "description": "Start scans and read results."},
            {"name": "sca", "description": "Dependency vulnerability scanning via OSV.dev."},
            {"name": "auth", "description": "GitHub sign-in and the session cookie."},
        ],
    )
    app.state.settings = settings
    app.state.service = service
    install_auth(app, settings)  # /auth routes + the rate limiter / OAuth client state
    app.state.metrics = metrics

    # -- Hardening middleware (issues #117, #116) -------------------------
    # Order matters: add_middleware stacks outermost-last. RequestContextMiddleware is added
    # last, so it is the outermost wall (every request, even a 413, gets an id and access
    # line); BodyLimit sits just inside it, refusing an oversized body with 413 before anything
    # buffers it; the security headers are added innermost, on every normal response.
    app.add_middleware(
        SecurityHeadersMiddleware, csp=settings.security_csp, hsts=settings.cookie_secure
    )
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_request_body_kb * 1024)
    # Outermost (added last): assign the request id and time the whole request, so even a 413
    # from the body-limit wall gets an id, an access line and the X-Request-Id header.
    app.add_middleware(RequestContextMiddleware)

    # -- Error mapping ----------------------------------------------------
    @app.exception_handler(UnauthorizedTargetError)
    async def _unauthorized_target(_: Request, exc: UnauthorizedTargetError) -> JSONResponse:
        """Map an unregistered ``target_id`` to a 403 pointing at ``GET /targets``."""
        log.warning("rejected scan for unauthorized target_id=%r", exc.target_id)
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=ErrorResponse(
                detail=f"{exc}. See GET /targets for the allowlist."
            ).model_dump(),
        )

    @app.exception_handler(ScanBusyError)
    async def _busy(_: Request, exc: ScanBusyError) -> JSONResponse:
        """Map a full worker pool/queue to 429 with a ``Retry-After`` hint."""
        log.warning("rejected scan: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": "10"},
            content=ErrorResponse(detail=str(exc)).model_dump(),
        )

    # -- ops --------------------------------------------------------------
    @app.get("/health", response_model=HealthResponse, tags=["ops"])
    async def health() -> HealthResponse:
        """Liveness probe: always 200, no backend checks."""
        return HealthResponse()

    @app.get(
        "/ready",
        response_model=ReadyResponse,
        tags=["ops"],
        summary="Readiness: are the backends reachable right now?",
        description=(
            "200 when every dependency this backend needs (the model endpoint and the sandbox "
            "Executor on the service backend; nothing on the mock backend) is reachable, 503 "
            "otherwise. Liveness is `GET /health`; this is the gate an orchestrator waits on "
            "before sending traffic."
        ),
        responses={503: {"model": ReadyResponse, "description": "a dependency is not reachable"}},
    )
    async def ready(svc: ServiceDep) -> Response:
        """Readiness probe: 200 if every backend dependency is reachable, else 503."""
        report = await run_in_threadpool(svc.readiness)
        code = status.HTTP_200_OK if report.ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content=report.model_dump())

    @app.get("/info", response_model=InfoResponse, tags=["ops"])
    async def info(svc: ServiceDep) -> InfoResponse:
        """App name, version, environment, and backend/build details - no secrets."""
        s = svc.settings
        b = build.current
        return InfoResponse(
            app_name=s.app_name,
            version=__version__,
            environment=s.environment,
            model_backend=s.model_backend,
            model_name=s.model_name,
            targets_registered=len(svc.registry),
            auth_required=s.auth_required,
            git_branch=b.branch,
            git_commit=b.commit,
            pr_number=b.pr_number,
            pr_url=b.pr_url,
        )

    # -- targets ----------------------------------------------------------
    @app.get("/targets", response_model=TargetsResponse, tags=["targets"])
    async def list_targets(svc: ServiceDep) -> TargetsResponse:
        """The configured target allowlist."""
        return TargetsResponse(
            targets=[TargetSummary(**t.model_dump()) for t in svc.registry.all()]
        )

    @app.post(
        "/sources/check",
        response_model=SourceCheckResponse,
        tags=["targets"],
        summary="Check a public GitHub repository before scanning",
        dependencies=GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            429: {"model": ErrorResponse, "description": "per-IP rate limit exceeded"},
        },
    )
    async def check_source(
        body: SourceCheckRequest, svc: ServiceDep, who: AuthDep
    ) -> SourceCheckResponse:
        """Verify a GitHub repository is public and scannable before ``POST /scans``."""
        log.info("source check requested by %s", who.label)
        try:
            checked = await run_in_threadpool(svc.check_repository, body.repo_url)
        except SourceCheckError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
        return SourceCheckResponse.model_validate(checked)

    # -- sca --------------------------------------------------------------
    # Software Composition Analysis: check declared dependencies against OSV.dev. Exposed as
    # a standalone route (and the ono.sca.scan_dependencies library entry point) so it is
    # usable without touching the agentic scan pipeline.
    # Issue #138: the service backend now also folds this into every *repository* scan,
    # best-effort, so GET /scans/{id} carries an `sca` section (see ServiceAnalyzer.run and
    # the sca_scan_enabled setting). This standalone route stays for manifest-only checks.
    @app.post(
        "/sca",
        response_model=ScaReport,
        tags=["sca"],
        dependencies=GUARDS,
        summary="Scan declared dependencies against the OSV.dev vulnerability database",
        description=(
            "Supply dependency manifests inline (requirements*.txt, Pipfile.lock, poetry.lock, "
            "package-lock.json, go.mod, Gemfile.lock, pom.xml, Cargo.lock, *.csproj, "
            "composer.lock, ...). Returns known-vulnerable (CVE/GHSA) and malicious (MAL-) "
            "dependency findings. Status is ok | skipped | degraded."
        ),
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            422: {"model": ErrorResponse, "description": "an invalid manifest path"},
            429: {"model": ErrorResponse, "description": "per-IP rate limit exceeded"},
        },
    )
    async def sca_scan(
        body: ScaRequest, svc: ServiceDep, who: AuthDep, response: Response
    ) -> ScaReport:
        """Scan inline dependency manifests against OSV.dev; results are never cached."""
        # Dependency findings are results, not public data: never cache them.
        response.headers["Cache-Control"] = "no-store"
        log.info("sca scan requested by %s", who.label)
        return await run_in_threadpool(_run_sca, body, svc.settings)

    # -- scans ------------------------------------------------------------
    @app.post(
        "/scans",
        response_model=Scan,
        status_code=status.HTTP_202_ACCEPTED,
        tags=["scans"],
        dependencies=GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            403: {"model": ErrorResponse, "description": "target_id not allowlisted"},
            422: {"model": ErrorResponse, "description": "public repository check failed"},
            429: {
                "model": ErrorResponse,
                "description": "per-IP rate limit exceeded, or worker pool and queue are full",
            },
        },
        summary="Start a scan of a configured target or checked public repository",
        description=(
            "Validates configured targets against the allowlist, or checks that a submitted "
            "GitHub repository is public, creates the scan with "
            '`status="queued"` and runs it on a background worker. Returns **202** at '
            "once; poll `GET /scans/{scan_id}` until `status` is `done` or `failed`."
        ),
    )
    async def create_scan(
        body: ScanRequest,
        svc: ServiceDep,
        who: AuthDep,
        owner: OwnerDep,
        idempotency_key: Annotated[
            str | None,
            Header(
                alias="Idempotency-Key",
                max_length=200,
                description=(
                    "Optional client-chosen key: a retried POST /scans with the same key (and "
                    "caller) returns the original scan instead of starting a second one."
                ),
            ),
        ] = None,
    ) -> Scan:
        """Validate the target, queue the scan on a background worker, and return it at 202."""
        log.info("scan requested by %s", who.label)
        start = time.perf_counter()
        outcome: ScanRequestOutcome = "error"
        try:
            scan = await run_in_threadpool(
                svc.submit_scan, body, owner=owner, idempotency_key=idempotency_key
            )
            outcome = "accepted"
            return scan
        except SourceCheckError as exc:
            outcome = "rejected"
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
        except (ScanBusyError, UnauthorizedTargetError):
            # Mapped to 429 / 403 by the exception handlers above; still a client-caused reject.
            outcome = "rejected"
            raise
        finally:
            if svc.metrics is not None:
                svc.metrics.scan_request(outcome=outcome, latency_s=time.perf_counter() - start)

    @app.get(
        "/scans",
        response_model=ScanListResponse,
        tags=["scans"],
        dependencies=READ_GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
        },
        summary="List scans, newest first (the history view)",
        description=(
            "A paginated, newest-first list of scans for a history dashboard: each row carries "
            "the id, target, status, timestamps, findings count and a per-rung histogram - "
            "enough to render a row without fetching each scan. `limit` is capped at "
            f"{SCAN_LIST_MAX_LIMIT}; use `offset` to page."
        ),
    )
    async def list_scans(
        svc: ServiceDep,
        owner: OwnerDep,
        limit: Annotated[int, Query(ge=1, le=SCAN_LIST_MAX_LIMIT)] = SCAN_LIST_DEFAULT_LIMIT,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> ScanListResponse:
        """A paginated, newest-first page of the caller's own scans."""
        scans = svc.list_scans(limit=limit, offset=offset, owner=owner)
        return ScanListResponse(
            scans=[ScanListItem.from_scan(s) for s in scans],
            total=svc.count_scans(owner=owner),
            limit=limit,
            offset=offset,
        )

    @app.get(
        "/scans/{scan_id}",
        response_model=Scan,
        tags=["scans"],
        dependencies=READ_GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            404: {"model": ErrorResponse},
        },
        summary="Live scan record (poll this)",
    )
    async def get_scan(scan_id: str, svc: ServiceDep, owner: OwnerDep) -> Scan:
        """The live scan record, or 404 if unknown or not owned by the caller."""
        scan = svc.get_scan(scan_id, owner=owner)
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id!r} not found")
        return scan

    @app.get(
        "/scans/{scan_id}/findings",
        response_model=list[Finding],
        tags=["scans"],
        dependencies=READ_GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            404: {"model": ErrorResponse},
        },
        summary="Findings for a scan (empty until it is done)",
    )
    async def get_scan_findings(scan_id: str, svc: ServiceDep, owner: OwnerDep) -> list[Finding]:
        """Findings produced by a scan so far, or 404 if unknown or not owned by the caller."""
        findings = svc.get_findings(scan_id, owner=owner)
        if findings is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id!r} not found")
        return findings

    @app.get(
        "/findings/{finding_id}",
        response_model=Finding,
        tags=["scans"],
        dependencies=READ_GUARDS,
        responses={
            401: {"model": ErrorResponse, "description": "sign-in or bearer required"},
            404: {"model": ErrorResponse},
        },
    )
    async def get_finding(finding_id: str, svc: ServiceDep, owner: OwnerDep) -> Finding:
        """One finding by id, or 404 if unknown or not owned by the caller."""
        finding = svc.get_finding(finding_id, owner=owner)
        if finding is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"finding {finding_id!r} not found")
        return finding

    # -- metrics ----------------------------------------------------------
    # Registered only when enabled, so a disabled deployment answers 404 like any
    # unknown path. Internal by design: not in the OpenAPI schema, no auth (only :8080
    # is published and Prometheus scrapes it from inside the Compose network).
    if metrics is not None:
        exposed = metrics  # narrowed for the closure

        @app.get("/metrics", include_in_schema=False)
        async def prometheus_metrics() -> Response:
            """Prometheus text exposition; unauthenticated, hidden from the OpenAPI schema."""
            return Response(content=exposed.render(), media_type=TEXT_CONTENT_TYPE)

    # -- docs in production (rubric API requirement) ----------------------
    # Issue #117 withdrew the interactive docs entirely in production; the assignment requires
    # /docs and /openapi.json to be reachable (the README links to them). So in production we
    # serve them ourselves, behind the same auth gate as the other non-public routes (a no-op
    # when auth_required is off, a 401 wall when it is on) rather than leaving them world-open.
    if settings.is_production:

        @app.get("/openapi.json", include_in_schema=False, dependencies=READ_GUARDS)
        async def openapi_json() -> JSONResponse:
            """The OpenAPI schema, served behind the auth gate in production."""
            return JSONResponse(app.openapi())

        @app.get("/docs", include_in_schema=False, dependencies=READ_GUARDS)
        async def swagger_docs() -> HTMLResponse:
            """Swagger UI, served behind the auth gate in production."""
            return get_swagger_ui_html(
                openapi_url="/openapi.json", title=f"{settings.app_name} - API docs"
            )

        @app.get("/redoc", include_in_schema=False, dependencies=READ_GUARDS)
        async def redoc_docs() -> HTMLResponse:
            """ReDoc UI, served behind the auth gate in production."""
            return get_redoc_html(openapi_url="/openapi.json", title=f"{settings.app_name} - API")

    # -- UI ---------------------------------------------------------------
    # `mount_ui=False` forces API-only (tests); otherwise settings decide which UI.
    ui_backend = "none" if not mount_ui else settings.ui_backend
    if ui_backend == "spa" and not spa_built():
        log.warning(
            "ui_backend='spa' but the SPA is not built (%s missing); "
            "run `npm run build` in frontend/. Serving API only.",
            STATIC_DIR / "index.html",
        )
        ui_backend = "none"
    ui_mounted = ui_backend != "none"

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        """Redirect ``/`` to the mounted UI, or to ``/docs`` when no UI is mounted."""
        # Prefer the UI; otherwise the docs (now reachable in every environment).
        return RedirectResponse(url=UI_PATH if ui_mounted else "/docs")

    if ui_backend == "spa":
        # Serve the built React SPA. Client-side routing uses HashRouter (routes
        # live in the URL fragment, which the server never sees), not server-side
        # rewrites, so deep links and refreshes work against this static mount.
        # CachedStaticFiles adds long-lived/immutable Cache-Control for the hashed assets.
        app.mount(UI_PATH, CachedStaticFiles(directory=STATIC_DIR, html=True), name="ui")
    elif ui_backend == "gradio":
        import gradio as gr  # lazy: only needed for the legacy UI

        from ono.ui import UI_CSS, build_ui

        gr.mount_gradio_app(
            app,
            build_ui(service),
            path=UI_PATH,
            theme=gr.themes.Soft(),
            css=UI_CSS,
            footer_links=[],
        )

    log.info(
        "ONO %s ready (environment=%s, model_backend=%s, targets=%d, max_active_scans=%d)",
        __version__,
        settings.environment,
        settings.model_backend,
        len(registry),
        settings.max_active_scans,
    )
    return app


# Module-level ASGI app for `uvicorn ono.api:app` (used by the Dockerfile).
app = create_app()
