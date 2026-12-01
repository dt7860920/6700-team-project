# syntax=docker/dockerfile:1.7
#
# Operation: Negative One - application image.
#
# Architecture decision: the model runs IN-PROCESS behind the `model_backend`
# setting. For the Deliverable-2 prototype that backend is `mock` (deterministic,
# GPU-free). On the Jetstream2 g3.large the same image runs with
# `MODEL_BACKEND=local`, talking to a vLLM process on the same box that is
# never published outside the host. Only port 8080 is ever exposed.

# ---- Frontend build: compile the React SPA to static assets ----------------
# Vite writes to ../src/ono/webui/static (see frontend/vite.config.ts), so with
# WORKDIR /app/frontend the output lands at /app/src/ono/webui/static, matching
# the repo layout. The final image copies just that directory.
# Base images are pinned by digest (tag + @sha256): a tag can be re-pointed, a digest cannot,
# so every build - local, CI, release - resolves the identical bytes. To bump, look up the new
# digest (`docker buildx imagetools inspect <image>:<tag>`) and replace both the tag and sha.
FROM node:20-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0 AS frontend
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ---- Application image ------------------------------------------------------
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca AS base

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# 0. git for the ingest stage (shallow clone of allowlisted targets); sqlite3 CLI for the
#    online-backup flow (scripts/backup.sh via `docker compose exec app`). Semgrep itself
#    ships as a Python wheel and arrives with the dependencies below.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# 1. Install dependencies first (cached layer; invalidated only by lockfile changes).
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project

# 2. Then copy the source and install the project itself.
COPY README.md ./
COPY src/ ./src/
# The built React SPA (served at /ui when ui_backend=spa) from the frontend stage.
COPY --from=frontend /app/src/ono/webui/static ./src/ono/webui/static
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev

# 3. Run as a non-root user. Create /data (DATA_DIR) owned by `ono`: when Compose mounts a
#    fresh named volume there it inherits this ownership, so the read_only-rootfs app can still
#    write <DATA_DIR>/scans.sqlite3 (SCAN_STORE=sqlite) to a durable volume.
RUN groupadd --system ono && useradd --system --gid ono --home-dir /app --shell /usr/sbin/nologin ono \
    && mkdir -p /data \
    && chown -R ono:ono /app /data
USER ono

# The root filesystem is read-only under Compose; per-scan clones and Semgrep's own
# state go to /tmp (a tmpfs). Semgrep never phones home or checks for updates.
ENV PATH="/app/.venv/bin:$PATH" \
    HOST=0.0.0.0 \
    PORT=8080 \
    GRADIO_ANALYTICS_ENABLED=False \
    WORKSPACE_DIR=/tmp/ono-workspace \
    # Durable state (the SQLite scan store, the learning-loop knowledge DB) lives here.
    # Compose mounts the `ono_data` named volume at /data; the dir is created above owned by
    # `ono` so the non-root, read-only-rootfs app can write to it. SCAN_STORE selects the store.
    DATA_DIR=/data \
    # HOME on the /tmp tmpfs: the rootfs is read-only, and Semgrep writes
    # $HOME/.semgrep (settings/version cache). Without this it fails with
    # "Read-only file system: '/app/.semgrep'" and silently falls back to regex.
    HOME=/tmp \
    SEMGREP_SETTINGS_FILE=/tmp/semgrep-settings.yml \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status == 200 else 1)"]

CMD ["uvicorn", "ono.api:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]
