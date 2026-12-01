# Changelog

All notable changes to Operation: Negative One (ONO) are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). The authoritative version lives
in `pyproject.toml`; tagging a commit `vX.Y.Z` triggers the release job in
`.github/workflows/ci.yml`, which publishes the image to GHCR and smoke-tests it.

## [Unreleased]

## [0.3.0] - 2026-12-01

Deliverable 3: production-readiness. Ships over HTTPS by default, persists scans durably,
releases and rolls back from a registry image, keeps each caller's scans private to them,
and stays observable and resilient when a dependency fails.

### Added

- **Scan ownership.** Every scan records an owner; a caller sees and polls only their own
  scans. Signed-in callers are scoped by identity; anonymous callers by an opaque, HttpOnly
  `ono_owner` cookie. Ownership is checked on every read of a scan or finding.
- **Idempotency** on `POST /scans`: repeating a request with the same idempotency key returns
  the original scan instead of starting a second one.
- **`POST /scans` metrics**: request count, failure count, and latency histogram for the main
  route, exported at `/metrics` for the SLO.
- **Release pipeline.** On a version tag, CI publishes the container image to the GitHub
  Container Registry (`ghcr.io/<owner>/ono`) tagged by commit SHA and release tag, then pulls
  it back by digest and smoke-tests `/health` before the build is trusted.
- **Deploy / rollback script** (`scripts/deploy.sh`): pulls a release by tag or digest, runs
  it under Compose, health-checks it, and records the image digest and git SHA to `deploy.log`.
  Rollback is the same command with an older reference.
- **Backups** (`scripts/backup.sh`, `scripts/restore.sh`): consistent, timestamped snapshots of
  the SQLite scan store via SQLite's online `.backup`/`.restore` (never `cp` on a live file),
  with an integrity check and the `scp` command to copy a backup off the instance.
- **Readiness endpoint** (`GET /ready`): 200/503 on whether the model endpoint and the sandbox
  Executor are reachable (the mock backend is always ready); liveness stays at `GET /health`.
- **Structured logging** via loguru: one JSON object per line, a per-request correlation id
  returned in the `X-Request-Id` response header, and a content-free access line (method,
  route template, status, duration) plus model-call token counts — never secrets, user code,
  file names or model answers.
- **Service Level Objective** for the scan route in `docs/slo.md`.

### Changed

- The two outbound HTTP clients (model and Executor) now retry ephemeral failures
  (connection refused, timeout, 502/503/504) with exponential backoff and full jitter, never
  retrying a non-idempotent request that might have already taken effect.

### Security

- **`/sca` hardened**: the dependency-audit route now requires the same auth gate and rate limit
  as the scan routes, caps the manifest payload size, and returns 4xx (never 500) on a malformed
  manifest path.
- **Log redaction**: file paths, user code, and model-reply previews are kept out of logs;
  logging hygiene is covered by tests.
- Dockerfile base images are pinned by digest; every GitHub Action is pinned to a commit SHA.

## [0.2.0] - Deliverable 2 prototype

### Added

- FastAPI service (one published port, 8080) exposing the scan API and a mounted UI, with the
  deterministic `mock` analyzer backend and the pipeline skeleton (ingest → SAST → plan →
  analyze → verify) the `service` backend fills in.
- Asynchronous scans (`POST /scans` → 202 + poll `GET /scans/{id}`) with a bounded worker pool
  and queue, a findings "output-strength ladder" (rungs 1–5) and a durable SQLite scan store.
- Software Composition Analysis against OSV.dev with CISA KEV / EPSS exploitation intel.
- The token-authenticated, internal-only sandbox Executor and its hardened per-scan jails.
- Hardening: allowlisted targets, request-body cap, browser security headers, optional GitHub
  sign-in, a Caddy TLS profile, Prometheus `/metrics` with an opt-in Prometheus + Grafana
  observability profile, typed Pydantic settings, a pinned-action CI, and a hardened image
  (uv.lock, non-root, read-only rootfs, `HEALTHCHECK`).

[Unreleased]: https://github.com/dt7860920/6700-team-project/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/dt7860920/6700-team-project/releases/tag/v0.2.0
