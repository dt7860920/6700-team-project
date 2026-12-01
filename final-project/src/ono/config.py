"""Application settings.

All runtime configuration flows through :class:`Settings` (pydantic-settings),
which reads environment variables and an optional ``.env`` file. Nothing else in
the codebase reads ``os.environ`` directly - this is the single source of truth
that the Docker image, Compose file, and CI all configure through.

Secrets (``model_service_api_key``, ``executor_token``, ``github_oauth_client_secret``,
``auth_session_secret``, ``auth_api_token``) are ``SecretStr`` and are never rendered by
``repr``/``str``, so they cannot leak through logs or the ``/info`` endpoint.
"""

from __future__ import annotations

import contextvars
import logging
import sys
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from loguru import logger
from pydantic import Field, SecretStr, StringConstraints, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["local", "staging", "production"]
"""Deployment environment. Controls defaults such as log verbosity and docs exposure."""

ModelBackend = Literal["mock", "local", "service"]
"""Which analyzer backend to run.

* ``mock``    - deterministic, GPU-free findings (Deliverable 2 path; also what CI runs).
* ``local``   - the frozen Qwen2.5-Coder agent served by an in-box vLLM (Deliverable 3).
* ``service`` - the same agent, but calling a remote OpenAI-compatible endpoint.
"""

AgentToolProtocol = Literal["auto", "native", "text"]
"""How agent tools are presented to the model (see ``Settings.agent_tool_protocol``)."""

UIBackend = Literal["spa", "gradio", "none"]
"""Which analyst UI to mount at ``/ui``.

* ``spa``    - the React single-page app built to ``ono/webui/static`` (default).
* ``gradio`` - the legacy Gradio UI (kept while the SPA is being verified).
* ``none``   - no UI; ``/`` redirects to ``/docs`` (useful for API-only deployments).
"""


class Settings(BaseSettings):
    """Runtime settings, loaded from the environment / ``.env``.

    Environment variable names are the upper-cased field names (``ENVIRONMENT``,
    ``MODEL_BACKEND``, ...). See ``.env.example.local`` and
    ``.env.example.production`` for the two supported profiles.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        # Our fields legitimately start with ``model_``; silence pydantic's namespace warning.
        protected_namespaces=(),
    )

    app_name: str = Field(default="Operation: Negative One", description="Human-readable app name.")
    environment: Environment = Field(default="local", description="Deployment environment.")
    build_info_pr_lookup: bool = Field(
        default=True,
        description=(
            "At startup, look up (in the background, GitHub public API) the pull request whose "
            "head is the running git branch, for the UI's version badge. False = no lookup."
        ),
    )
    log_level: str = Field(default="INFO", description="Python logging level name.")

    host: str = Field(default="0.0.0.0", description="Bind address for uvicorn.")
    port: int = Field(default=8080, ge=1, le=65535, description="The ONE published port.")

    model_backend: ModelBackend = Field(
        default="mock",
        description="Analyzer backend. 'mock' is the Deliverable-2 path and what CI runs.",
    )
    model_name: str = Field(
        default="Qwen/Qwen2.5-Coder-7B-Instruct",
        description="Model identifier used by the local/service backends (informational for mock).",
    )
    model_service_url: str | None = Field(
        default=None,
        description="Base URL of the OpenAI-compatible model endpoint (required for 'service').",
    )
    model_service_api_key: SecretStr | None = Field(
        default=None,
        description="API key for the model endpoint. Never logged or returned by the API.",
    )
    github_oauth_client_id: str | None = Field(
        default=None,
        description="GitHub OAuth App client id for connecting an account (read:user only).",
    )
    github_oauth_client_secret: SecretStr | None = Field(
        default=None,
        description="GitHub OAuth App secret; never logged or returned by the API.",
    )
    github_oauth_callback_url: str | None = Field(
        default=None,
        description="Exact callback URL registered with GitHub (<base>/auth/github/callback).",
    )

    # -- Tier-2 auth: who may start scans (see ono/auth.py and docs/auth.md) ---------
    # Off by default so the open prototype, the mock backend and the test-suite are
    # unchanged. Production turns it on; the validator below then insists on the secrets.
    auth_required: bool = Field(
        default=False,
        description=(
            "Gate POST /scans and POST /sources/check behind a GitHub session cookie or the "
            "static bearer token. False = open (the Deliverable-2 behaviour)."
        ),
    )
    auth_session_secret: SecretStr | None = Field(
        default=None,
        description=(
            "HMAC key for our own session cookie (>= 32 chars; `openssl rand -hex 32`). "
            "Required when auth_required. Never logged or returned."
        ),
    )
    auth_api_token: SecretStr | None = Field(
        default=None,
        description=(
            "Optional static bearer (>= 16 chars) for CI / machine clients: "
            "`Authorization: Bearer <token>`. Never logged or returned."
        ),
    )
    cookie_secure: bool = Field(
        default=True,
        description="Mark the session/state cookies Secure (HTTPS only). False for local http dev.",
    )
    trusted_proxy: bool = Field(
        default=False,
        description=(
            "True only when a proxy we control (the Caddy service) is the sole way in: the "
            "rate limiter then keys on the right-most X-Forwarded-For entry instead of the peer."
        ),
    )
    rate_limit_max: int = Field(
        default=30,
        ge=0,
        le=100_000,
        description="Requests per client IP per window on the gated routes. 0 disables.",
    )
    rate_limit_window_s: float = Field(
        default=60.0,
        ge=1.0,
        le=86400.0,
        description="Length of the rate-limit window in seconds.",
    )

    # -- Hardening: request-body cap + browser security headers (issues #116, #117) ---
    # Starlette buffers the whole request body before pydantic's field caps run, so a
    # byte-level wall in front of the app (mirroring the Executor's BodyLimitMiddleware)
    # is what actually bounds memory. The legit bodies are small: repo_url <= 2048 and a
    # snippet <= 20000 chars, so 256 KiB is comfortably above them.
    max_request_body_kb: int = Field(
        default=256,
        ge=1,
        le=65536,
        description=(
            "Request-body cap (KiB) on the main app. Larger bodies get 413 before they are "
            "buffered or parsed. Above the field caps (repo_url 2048, snippet 20000 chars)."
        ),
    )
    security_csp: str = Field(
        default=(
            "default-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "connect-src 'self'; worker-src 'self' blob:; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'"
        ),
        description=(
            "Content-Security-Policy sent on every response. The default allows the same-origin "
            "SPA plus the jsdelivr CDN that Swagger UI (/docs) loads from; tighten per deployment."
        ),
    )

    max_verifier_retries: int = Field(
        default=3,
        ge=1,
        le=5,
        description=(
            "Hard cap on the verifier-in-the-loop self-correction cycle per finding: how many "
            "times the prover / fixer may revise after the deterministic checks fail "
            "(prevents thrash; 'give up -> unverified' is a first-class outcome)."
        ),
    )

    # -- Graded verifier (Deliverable 3, step 3b-2) -----------------------------------
    # The verifier opens its own jail after analysis, runs the prover's read-only PoC under
    # the sink oracle (rung 3), then applies the fixer's patch and re-checks (rung 4). The
    # agents only ever propose; every execution is done by deterministic code.
    verifier_enabled: bool = Field(
        default=True,
        description=(
            "Run the graded verifier on the service/local backends. False = findings stay "
            "model-asserted (verified=False, rung <= 2) and no PoC or patch is attempted."
        ),
    )
    prover_max_steps: int = Field(
        default=4,
        ge=1,
        le=16,
        description="Model calls the prover may spend per attempt (reads + the submission).",
    )
    fixer_max_steps: int = Field(
        default=4,
        ge=1,
        le=16,
        description="Model calls the fixer may spend per attempt (reads + the submission).",
    )
    verifier_poc_timeout_s: float = Field(
        default=60.0,
        ge=1.0,
        le=3600.0,
        description="Hard cap on one PoC run under the sink oracle inside the jail.",
    )
    verifier_tests_timeout_s: float = Field(
        default=240.0,
        ge=1.0,
        le=3600.0,
        description="Hard cap on the target's test suite run after a patch.",
    )
    verifier_finding_timeout_s: float = Field(
        default=600.0,
        ge=10.0,
        le=7200.0,
        description="Wall-clock budget for verifying one finding (all attempts together).",
    )
    verifier_python_era: bool = Field(
        default=True,
        description=(
            "When a Python target declares no version (.python-version, runtime.txt, Pipfile, "
            "Dockerfile FROM python:X.Y), date it by its exact pins on PyPI and verify it on "
            "the Python of that era, so old pins build and import. False = default image."
        ),
    )

    # -- Persistence + the learning loop (Deliverable 3, plan sections 1.5 / 8.6) -----
    data_dir: Path = Field(
        default=Path(".ono-data"),
        description="Directory for durable state (the SQLite scan store and knowledge memory).",
    )
    scan_store: Literal["memory", "sqlite"] = Field(
        default="memory",
        description=(
            "Where scans/findings live. 'memory' is lost on restart (default, what tests and "
            "the mock backend use); 'sqlite' is a durable single file under data_dir."
        ),
    )
    # -- Bounded in-memory retention (issue #115): the dict store only ever grew ------
    scan_store_max_scans: int = Field(
        default=1000,
        ge=1,
        le=1_000_000,
        description=(
            "Cap on scans retained by the in-memory store; the oldest are evicted once it is "
            "crossed (with their findings). Only affects scan_store='memory'; sqlite is durable."
        ),
    )
    scan_store_ttl_s: float | None = Field(
        default=None,
        ge=1.0,
        description=(
            "Optional max age (seconds) for a scan in the in-memory store; older scans are "
            "evicted on the next write. None = cap-only eviction. Memory store only."
        ),
    )
    learning_enabled: bool = Field(
        default=False,
        description=(
            "Turn on the frontier-free learning loop: harvest verifier-passed PoCs into a "
            "persistent knowledge memory and seed the prover with them on later scans. Off by "
            "default (changes nothing about a single scan); measurable across rounds when on."
        ),
    )
    knowledge_db_path: Path | None = Field(
        default=None,
        description=(
            "Override for the knowledge-memory SQLite file. Defaults to "
            "<data_dir>/knowledge.sqlite3 when learning is enabled."
        ),
    )

    # -- Scan workers + the polling UI -----------------------------------------------
    # ``POST /scans`` is asynchronous: the scan runs on a background worker thread and the
    # client polls ``GET /scans/{id}``. Each active scan holds a model session and (on the
    # service backend) one jailed sandbox, so concurrency is capped and the overflow is a
    # bounded queue; beyond that the API answers 429 "busy".
    max_active_scans: int = Field(
        default=2,
        ge=1,
        le=16,
        description="Scans that may run at the same time (worker threads).",
    )
    max_queued_scans: int = Field(
        default=8,
        ge=0,
        le=100,
        description="Scans that may wait for a worker before POST /scans answers 429 (busy).",
    )
    ui_backend: UIBackend = Field(
        default="spa",
        description="UI mounted at /ui: the React SPA, the legacy Gradio UI, or none.",
    )
    ui_poll_interval_s: float = Field(
        default=1.0,
        ge=0.2,
        le=10.0,
        description="How often the Gradio UI refreshes a running scan's status.",
    )
    ui_poll_timeout_s: float = Field(
        default=3600.0,
        ge=30.0,
        le=86400.0,
        description=(
            "How long the UI keeps watching one scan before it stops polling (the scan itself "
            "continues; the page offers a 'look up scan id' box to pick it up again)."
        ),
    )

    # -- Observability (plan §8.6, layer 2) ------------------------------------------
    metrics_enabled: bool = Field(
        default=True,
        description=(
            "Expose Prometheus metrics at GET /metrics (scan counts and durations, findings "
            "by severity/rung/verdict, verifier results, worker-pool gauges, model latency and "
            "tokens). The endpoint is unauthenticated and meant to be scraped in-box on the "
            "one published port. False = no /metrics route and nothing is collected."
        ),
    )

    # -- Ingest + SAST (service / local backends; the mock backend ignores these) ----
    workspace_dir: Path = Field(
        default=Path(".ono-workspace"),
        description=(
            "Directory holding per-scan workspaces (<workspace_dir>/<scan_id>/). Each clone "
            "is removed when its scan ends. Must be writable (the container uses /tmp)."
        ),
    )
    sast_ruleset: str = Field(
        default="p/owasp-top-ten",
        description=(
            "Comma-separated Semgrep --config values (registry packs or local rule files). "
            "A language pack (p/python, p/javascript, ...) is appended per target language. "
            "Registry names (p/...) are fetched from semgrep.dev at scan time and cached, so "
            "the SAST stage is not air-gapped by default; point this at a local rules file or "
            "directory for fully offline operation. "
            "Empty string = skip Semgrep and use the built-in regex scanner "
            "(Python, Dockerfile, HTML, CSS)."
        ),
    )
    max_candidates: int = Field(
        default=20,
        ge=1,
        le=200,
        description="Cap on SAST candidates kept per scan - and therefore on model calls.",
    )
    context_lines: int = Field(
        default=25,
        ge=5,
        le=200,
        description="Lines of code shown to the model on each side of a candidate sink.",
    )
    clone_timeout_s: float = Field(
        default=120.0,
        ge=5.0,
        le=1800.0,
        description="Hard timeout for the shallow git clone during ingest.",
    )
    max_clone_mb: int = Field(
        default=200,
        ge=1,
        le=5000,
        description="Snapshots larger than this (after .git is stripped) abort the scan.",
    )
    threat_map_enabled: bool = Field(
        default=True,
        description=(
            "Run the threat-mapping stage (entry points + one-hop data flow, Python and JS/TS) "
            "as the plan stage: re-ranks the SAST queue by reachability and unions in reachable "
            "sinks the pattern scanners missed. False = the SAST order, no union."
        ),
    )
    threat_map_timeout_s: float = Field(
        default=120.0,
        ge=5.0,
        le=1800.0,
        description=(
            "Wall-clock budget for parsing the workspace in the threat-mapping stage; files "
            "past it are skipped and the stage summary says so."
        ),
    )

    # -- Agentic detection core (Deliverable 3, step 3b-1) ---------------------------
    # The planner and analyst are *definitions* (role prompt + tools + budget) on the one
    # pinned model; the orchestrator is deterministic code that enforces these budgets.
    # Upper bound on model calls per scan: max_candidates * (analyst_max_steps + 1 + planner).
    planner_enabled: bool = Field(
        default=True,
        description=(
            "Run the planner agent (one model call per candidate) to emit an investigation "
            "plan for the analyst. False = a fixed default plan, no planner call."
        ),
    )
    analyst_max_steps: int = Field(
        default=8,
        ge=1,
        le=32,
        description=(
            "Hard cap on model calls in the analyst's ReAct loop per candidate (tool calls, "
            "retries after malformed replies and the final verdict all count)."
        ),
    )
    agent_temperature: float = Field(
        default=0.0,
        ge=0.0,
        le=2.0,
        description="Sampling temperature for every agent call (0 = deterministic).",
    )
    agent_tool_protocol: AgentToolProtocol = Field(
        default="auto",
        description=(
            "How the analyst's tools are exposed to the model: 'native' = OpenAI "
            "function-calling, 'text' = one strict JSON action per reply, 'auto' = native "
            "first, fall back to text (for the rest of the process) if the endpoint rejects "
            "the tools field."
        ),
    )
    agent_tool_output_chars: int = Field(
        default=6000,
        ge=500,
        le=100_000,
        description="Max characters of any single tool result fed back to the model (truncated).",
    )
    agent_candidate_timeout_s: float = Field(
        default=300.0,
        ge=10.0,
        le=3600.0,
        description=(
            "Wall-clock budget per candidate (planner + analyst loop). Checked between steps; "
            "an in-flight model call is additionally bounded by the model request timeout."
        ),
    )
    agent_trajectory_dir: Path | None = Field(
        default=None,
        description=(
            "If set, every agent trajectory (each model call, tool call and result) is "
            "appended as JSON lines to <dir>/<scan_id>.jsonl - observability / learning data."
        ),
    )

    # -- Executor service + sandbox jail (Deliverable 3, step 3a) ----------------------
    # The Executor is a separate, internal-only, token-authenticated service that owns
    # the Docker socket and spawns one jailed container per scan. ``executor_*`` is how
    # the two processes find and trust each other; ``sandbox_*`` are the jail's limits.
    executor_url: str = Field(
        default="http://127.0.0.1:8081",
        description="Base URL the ONO app uses to reach the Executor (never published).",
    )
    executor_token: SecretStr | None = Field(
        default=None,
        description=(
            "Shared secret for the Executor API (Authorization: Bearer). The Executor refuses "
            "to start without one. Never logged or returned by any endpoint."
        ),
    )
    executor_host: str = Field(
        default="127.0.0.1",
        description="Bind address of the Executor service. Loopback by default; 0.0.0.0 only "
        "inside the Compose internal network.",
    )
    executor_port: int = Field(default=8081, ge=1, le=65535, description="Executor bind port.")
    executor_max_body_mb: int = Field(
        default=16,
        ge=1,
        le=256,
        description=(
            "Request-body cap (MB) on every Executor route except the archive upload, which "
            "is bounded by max_clone_mb. Larger bodies get 413 before they are parsed."
        ),
    )
    sandbox_image: str = Field(
        default="python:3.13-slim",
        description="Image the jailed target containers start from (pulled if missing).",
    )
    sandbox_image_node: str = Field(
        default="nikolaik/python-nodejs:python3.13-nodejs20-slim",
        description=(
            "Image selected instead of sandbox_image for a scan with any JS/TS finding. Must "
            "still have Python (the in-jail read/tree/grep guest helper always runs as "
            "`python3`, regardless of the target's language) PLUS `node`/`npm` - a combined "
            "image, not a swap, since a scan can mix Python and JS/TS findings in one jail."
        ),
    )
    sandbox_image_php: str = Field(
        default="ono-php-jail:local",
        description=(
            "Image selected instead of sandbox_image for a scan with any PHP finding "
            "(runtime=php). Must carry php 8.x WITH the `uopz` PECL extension enabled (the "
            "runtime oracle hooks PHP builtins through uopz), PLUS python3 (the in-jail "
            "read/tree/grep guest helper always runs `python3`, regardless of the target's "
            "language) and git. Built by docker/php-jail.Dockerfile - build or pull it on the "
            "Executor host; the default tag is what that Dockerfile produces."
        ),
    )
    sandbox_builder_image: str = Field(
        default="ghcr.io/astral-sh/uv:python3.13-bookworm",
        description=(
            "Image for the ephemeral dependency BUILDER (Python scans) - deliberately NOT the "
            "jail image. The jail stays slim/hardened; the builder needs a full compiler "
            "toolchain (gcc/g++/make) so sdist-only wheels build, and `uv` so transitive "
            "dependencies resolve era-correctly (--exclude-newer; see _builder.py). Must have "
            "python3, pip and `uv` on PATH. The builder is torn down after every build."
        ),
    )
    sandbox_builder_image_node: str = Field(
        default="nikolaik/python-nodejs:python3.13-nodejs20",
        description=(
            "Image for the dependency BUILDER of a JS/TS scan (runtime=node) - the non-slim "
            "combined image, so node-gyp's toolchain (make/g++/python3) is present and native "
            "addons that CAN build do. One uncompilable legacy addon no longer zeroes the "
            "install: the builder falls back to `npm install --ignore-scripts` (see _builder.py)."
        ),
    )
    sandbox_python_versions: list[Annotated[str, StringConstraints(pattern=r"^3\.\d{1,2}$")]] = (
        Field(
            default=["3.9", "3.10", "3.11", "3.12", "3.13"],
            description=(
                "Python versions a verifier jail may run on (runtime=pythonX.Y picks the oldest "
                "listed version >= X.Y, else sandbox_image). The builder needs >= 3.9; each "
                "version pairs sandbox_image_python with sandbox_builder_image_python."
            ),
        )
    )
    sandbox_image_python: str = Field(
        default="python:{version}-slim",
        pattern=r"\{version\}",
        description="Jail image template for a target's own Python ({version} = e.g. 3.11).",
    )
    sandbox_builder_image_python: str = Field(
        default="ghcr.io/astral-sh/uv:python{version}-bookworm",
        pattern=r"\{version\}",
        description=(
            "Dependency-builder image template paired with sandbox_image_python: same Python, "
            "plus a compiler toolchain and `uv` (see sandbox_builder_image)."
        ),
    )
    sandbox_mem_mb: int = Field(
        default=1024,
        ge=64,
        le=65536,
        description="Memory limit per sandbox (no swap). Includes the tmpfs workspace contents.",
    )
    sandbox_cpus: float = Field(
        default=1.0, ge=0.1, le=64.0, description="CPU quota per sandbox (nano_cpus)."
    )
    sandbox_pids_limit: int = Field(
        default=256, ge=16, le=8192, description="PID limit per sandbox (fork bombs)."
    )
    sandbox_cmd_timeout_s: float = Field(
        default=300.0,
        ge=1.0,
        le=3600.0,
        description="Hard cap on any single run()/run_tests() inside a sandbox.",
    )
    sandbox_ttl_s: float = Field(
        default=1800.0,
        ge=30.0,
        le=86400.0,
        description="Max sandbox age; the sweeper force-removes older (orphaned) containers.",
    )
    sandbox_output_cap_bytes: int = Field(
        default=1_000_000,
        ge=1024,
        le=50_000_000,
        description="Per-stream cap on captured stdout/stderr (and on file reads).",
    )
    sandbox_workspace_mb: int = Field(
        default=512,
        ge=16,
        le=16384,
        description="Size of the writable tmpfs holding the workspace (/tmp gets half of it).",
    )
    sandbox_max_active: int = Field(
        default=8, ge=1, le=64, description="Max concurrently live sandboxes on this Executor."
    )
    sandbox_snapshot_dir: Path | None = Field(
        default=None,
        description=(
            "Directory where the Executor keeps each live sandbox's workspace archive (the "
            "reset() snapshot) ON DISK instead of in memory. None = a private directory under "
            "the system temp dir. Retained size is bounded by sandbox_max_active x max_clone_mb; "
            "in Compose /tmp is a tmpfs, so point this at a volume for real disk backing."
        ),
    )
    sandbox_seccomp_profile: str | None = Field(
        default="hardened",
        description=(
            "Seccomp profile for the jailed containers: 'hardened' = the profile shipped with "
            "ONO (Docker's default minus ptrace, personality, modify_ldt, Linux AIO, SysV IPC, "
            "POSIX message queues and non-UNIX/INET socket families), 'docker-default' (or "
            "empty) = add nothing and keep the daemon's built-in profile, anything else = path "
            "to a custom profile JSON. Validate a custom profile with "
            "`ONO_DOCKER_TESTS=1 pytest -m docker` before relying on it."
        ),
    )

    # -- Dependency provisioning for the verification jail (the BUILDER phase) -----------
    # The verification jail has no network, so a target's third-party packages (Flask,
    # Django, ...) are installed in a separate, ephemeral, hardened builder container that
    # *does* have network (pip needs it) and are shipped into the jail as read-only files.
    # Installing an untrusted repo's dependencies executes arbitrary code (setup.py, build
    # backends), which is why it happens only there: non-root, cap_drop ALL, read-only
    # rootfs, resource caps, no host mounts, never the Docker socket, destroyed afterwards.
    sandbox_deps_enabled: bool = Field(
        default=True,
        description=(
            "Build the target's declared Python dependencies (requirements*.txt, "
            "pyproject.toml, setup.cfg/setup.py, Pipfile) in an ephemeral network-enabled "
            "builder container and ship them read-only into the verification jail so the "
            "prover can import the real app. False = never start a builder; findings in "
            "framework apps stay unproven at import time (the pre-provisioning behaviour)."
        ),
    )
    sandbox_deps_timeout_s: float = Field(
        default=300.0,
        ge=10.0,
        le=3600.0,
        description="Wall-clock cap on one dependency build (pip resolution + download + install).",
    )
    sandbox_deps_max_mb: int = Field(
        default=256,
        ge=8,
        le=8192,
        description=(
            "Cap on the installed dependency set (also the size of the jail's /deps tmpfs, "
            "which is charged to sandbox_mem_mb). A build above it is discarded."
        ),
    )
    sandbox_deps_index_url: str | None = Field(
        default=None,
        description=(
            "Package index the builder uses (PIP_INDEX_URL); None = PyPI. Point it at an "
            "internal mirror to keep the builder off the public internet."
        ),
    )
    sandbox_deps_npm_registry: str | None = Field(
        default=None,
        description=(
            "Registry the builder's npm install/ci uses (NPM_CONFIG_REGISTRY); None = npm's "
            "default (registry.npmjs.org). Point it at an internal mirror to keep the "
            "builder off the public internet, same as sandbox_deps_index_url for pip."
        ),
    )

    # -- Software Composition Analysis (SCA): declared deps vs. OSV.dev -----------------
    # A self-contained capability (ono/sca/) that checks a cloned repo's dependency
    # manifests against the free, ecosystem-general OSV.dev database for known-vulnerable
    # versions (CVE/GHSA) and malicious packages (OSV MAL- advisories). stdlib-only HTTP.
    sca_enabled: bool = Field(
        default=True,
        description=(
            "Run the OSV.dev dependency scan (POST /sca and the scan_dependencies entry point). "
            "False = the SCA report is 'skipped' and OSV is never contacted."
        ),
    )
    osv_api_url: str = Field(
        default="https://api.osv.dev",
        description=(
            "Base URL of the OSV.dev API (querybatch/query/vulns). Point at a mirror if one exists."
        ),
    )
    sca_timeout_s: float = Field(
        default=20.0,
        ge=1.0,
        le=600.0,
        description=(
            "Per-request timeout for each OSV.dev HTTP call. A timeout degrades, never aborts."
        ),
    )
    sca_offline: bool = Field(
        default=False,
        description=(
            "Skip all OSV network calls and return the SCA report with status 'skipped'. For "
            "air-gapped runs and the test suite; dependencies are still parsed, not queried. "
            "Also skips the KEV/EPSS exploitation-intel enrichment below."
        ),
    )
    sca_scan_enabled: bool = Field(
        default=True,
        description=(
            "Fold the OSV dependency (SCA) scan into every repository scan (issue #138): a "
            "completed repo scan then carries an `sca` section in GET /scans/{id}. Snippet "
            "scans never run it. It runs after analyze/verify over the still-present clone, so "
            "it only adds latency to the tail of a scan (one batched OSV request plus the "
            "optional KEV/EPSS feeds, each bounded by sca_timeout_s and degrading on timeout). "
            "False = scans skip the fold and carry no dependency section; the standalone POST "
            "/sca route and the scan_dependencies entry point are unaffected. Also gated by "
            "sca_enabled."
        ),
    )

    # -- Exploitation-based prioritization: CISA KEV + EPSS (ono/sca/intel.py) ----------
    # Enrich each OSV finding with two free, daily-updated, ecosystem-agnostic feeds that key
    # on CVE id, then re-rank so the findings most likely to be exploited surface first:
    # CISA's Known Exploited Vulnerabilities catalog and FIRST.org's Exploit Prediction
    # Scoring System. Best effort and stdlib-only HTTP; a feed being down never aborts a scan.
    kev_epss_enabled: bool = Field(
        default=True,
        description=(
            "Enrich SCA findings with CISA KEV membership and EPSS probability and re-rank by "
            "likely exploitation. False = findings keep their malicious/severity order and the "
            "feeds are never contacted. Also skipped when sca_offline is true."
        ),
    )
    cisa_kev_url: str = Field(
        default=(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        ),
        description="URL of the CISA Known Exploited Vulnerabilities catalog JSON.",
    )
    epss_api_url: str = Field(
        default="https://api.first.org/data/v1",
        description="Base URL of the FIRST.org EPSS API (the /epss batch endpoint).",
    )

    @model_validator(mode="after")
    def _service_backend_requires_url(self) -> Self:
        if self.model_backend == "service" and not self.model_service_url:
            msg = "model_service_url is required when model_backend == 'service'"
            raise ValueError(msg)
        if self.model_backend == "service" and not (
            self.executor_token and self.executor_token.get_secret_value()
        ):
            # Every read of target code goes through the jailed Executor (step 3b-1);
            # without its token the agents would have no hands at all.
            msg = (
                "executor_token is required when model_backend == 'service': the agents read "
                "target code only through the Executor sandbox (set EXECUTOR_TOKEN)"
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _auth_settings_are_complete(self) -> Self:
        """Fail at boot, not at the first login, when auth is switched on half-configured."""
        secret = self.auth_session_secret.get_secret_value() if self.auth_session_secret else ""
        if secret and len(secret) < 32:
            msg = "auth_session_secret must be at least 32 characters (openssl rand -hex 32)"
            raise ValueError(msg)
        api_token = self.auth_api_token.get_secret_value() if self.auth_api_token else ""
        if self.auth_api_token is not None and len(api_token) < 16:
            msg = "auth_api_token must be at least 16 characters (openssl rand -hex 32)"
            raise ValueError(msg)
        callback = self.github_oauth_callback_url
        if callback and not (
            callback.startswith(("https://", "http://"))
            and callback.endswith("/auth/github/callback")
        ):
            msg = (
                "github_oauth_callback_url must be the absolute URL of this app's "
                "/auth/github/callback route (e.g. https://ono.example.org/auth/github/callback)"
            )
            raise ValueError(msg)
        if not self.auth_required:
            return self
        if not secret:
            msg = (
                "auth_session_secret is required when auth_required=true "
                "(set AUTH_SESSION_SECRET to `openssl rand -hex 32`)"
            )
            raise ValueError(msg)
        oauth_secret = (
            self.github_oauth_client_secret.get_secret_value()
            if self.github_oauth_client_secret
            else ""
        )
        if not (self.github_oauth_client_id and oauth_secret and callback):
            msg = (
                "auth_required=true needs the GitHub OAuth App: set GITHUB_OAUTH_CLIENT_ID, "
                "GITHUB_OAUTH_CLIENT_SECRET and GITHUB_OAUTH_CALLBACK_URL (see docs/auth.md)"
            )
            raise ValueError(msg)
        if self.ui_backend == "gradio":
            # The legacy Gradio UI calls ScanService in-process, bypassing the HTTP gate.
            msg = (
                "auth_required=true is incompatible with ui_backend='gradio' (use 'spa' or 'none')"
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _normalize_log_level(self) -> Self:
        level = self.log_level.upper()
        if level not in logging.getLevelNamesMapping():
            msg = f"log_level must be a Python logging level name, got {self.log_level!r}"
            raise ValueError(msg)
        self.log_level = level
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def knowledge_path(self) -> Path:
        """Where the knowledge memory lives (explicit override, else under data_dir)."""
        return self.knowledge_db_path or (self.data_dir / "knowledge.sqlite3")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached after first load)."""
    return Settings()


# ---------------------------------------------------------------------------
# Structured logging (loguru) - plan §10 logging hygiene
# ---------------------------------------------------------------------------
#
# The app logs ONE JSON object per line (loguru ``serialize=True``) to stderr, so a log
# shipper (or ``docker logs | jq``) gets machine-readable records with a stable shape.
# A request-scoped id (set by the API middleware, see ono/api.py) rides along on every
# record emitted while handling that request, so a line can be traced back to its request
# and returned to the client in the ``X-Request-Id`` header.
#
# Hygiene (plan §10): ``diagnose=False`` / ``backtrace=False`` keep variable values and
# full frames OUT of serialized tracebacks - a traceback must never carry a secret, target
# source, a file path or a model answer. Callers follow the same rule: log identifiers and
# counts (scan id, target id, token totals), never code, prompts, answers or file contents.

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("ono_request_id", default="-")
"""Request-scoped correlation id. ``"-"`` outside a request (startup, background workers)."""

_logging_configured = False


class _InterceptHandler(logging.Handler):
    """Route records from the stdlib ``logging`` tree into loguru.

    Every module keeps its idiomatic ``log = logging.getLogger(__name__)``; this handler is
    installed on the root logger so those records - and the stdlib loggers of libraries we
    run under (uvicorn, httpx, ...) - are emitted through loguru's single JSON sink instead
    of a second, differently-formatted stream. We do not touch any library's own logger
    configuration (levels, propagation): only where the records come out changes.
    """

    def emit(self, record: logging.LogRecord) -> None:
        try:
            level: str | int = logger.level(record.levelname).name
        except ValueError:
            level = record.levelno
        # Walk back to the frame that actually logged, so loguru reports the real call site.
        frame: Any = logging.currentframe()
        depth = 2
        while frame is not None and frame.f_code.co_filename == logging.__file__:
            frame = frame.f_back
            depth += 1
        logger.opt(depth=depth, exception=record.exc_info).log(level, record.getMessage())


def _inject_request_id(record: dict[str, Any]) -> None:
    """loguru patcher: stamp the current request id onto every record's ``extra``."""
    record["extra"].setdefault("request_id", request_id_var.get())


def configure_logging(settings: Settings) -> None:
    """Point the app's logging at a single loguru JSON sink. Idempotent (first call wins).

    Called from :func:`ono.api.create_app`; safe to call again (later calls are no-ops) so
    building several apps in one process - as the test suite does - configures logging once.
    """
    global _logging_configured
    if _logging_configured:
        return
    logger.remove()
    logger.configure(patcher=_inject_request_id)  # type: ignore[arg-type]
    logger.add(
        sys.stderr,
        level=settings.log_level,
        serialize=True,  # one JSON object per line
        backtrace=False,  # no expanded frames in tracebacks ...
        diagnose=False,  # ... and no variable values (plan §10: never leak secrets/code)
        enqueue=False,  # thread-safe without a background thread (scans run on workers)
    )
    # Install the bridge on the root logger so existing ``logging`` calls flow into loguru.
    # ``force=True`` clears the default StreamHandler so records are not emitted twice.
    logging.basicConfig(handlers=[_InterceptHandler()], level=settings.log_level, force=True)
    _logging_configured = True
