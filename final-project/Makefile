.PHONY: install init init-service dev executor lint format typecheck test test-docker check smoke-ci smoke-live docker-build docker-run compose-up compose-up-http compose-down compose-up-tls compose-down-tls compose-up-proxied compose-down-proxied observability-up observability-down deploy backup restore

install:          ## Install runtime + dev dependencies
	uv sync --frozen

init:             ## Bootstrap a fresh clone: write .env (production/mock profile) + a random EXECUTOR_TOKEN
	@test ! -f .env || { echo "init: .env already exists - not overwriting (edit it, or rm it first)"; exit 1; }
	cp .env.example.production .env
	printf 'EXECUTOR_TOKEN=%s\n' "$$(openssl rand -hex 32)" >> .env
	@echo "init: wrote .env (MODEL_BACKEND=mock, SCAN_STORE=sqlite, TLS by default) with a fresh EXECUTOR_TOKEN."
	@echo "init: next -> docker compose up -d   (HTTPS on 80/443; app persists to the ono_data volume)"

init-service:     ## Same as init but the real-model profile (.env.example.service: MODEL_BACKEND=service)
	@test ! -f .env || { echo "init-service: .env already exists - not overwriting (edit it, or rm it first)"; exit 1; }
	cp .env.example.service .env
	printf 'EXECUTOR_TOKEN=%s\n' "$$(openssl rand -hex 32)" >> .env
	@echo "init-service: wrote .env (MODEL_BACKEND=service) with a fresh EXECUTOR_TOKEN. Point MODEL_SERVICE_URL at your model, then: docker compose up -d"

dev:              ## Run locally with auto-reload (reads .env)
	uv run ono

executor:         ## Run the sandbox Executor locally (needs Docker + EXECUTOR_TOKEN in .env)
	uv run ono-executor

lint:
	uv run ruff check

format:
	uv run ruff format

typecheck:
	uv run mypy src/

test:             ## Unit tests (+ the real-Docker stress tests when a daemon is reachable)
	uv run pytest

test-docker:      ## Only the real-Docker sandbox stress tests (forces them on, e.g. in CI)
	ONO_DOCKER_TESTS=1 uv run pytest -m docker -v

check: lint typecheck test   ## Everything CI runs
	uv run ruff format --check

smoke-ci:         ## Golden path against the in-process app (mock backend, no server)
	uv run scripts/golden_path.py --in-process

BASE_URL ?= http://localhost:8080
smoke-live:       ## Golden path against a running deployment (reads AUTH_API_TOKEN if it is gated)
	uv run scripts/golden_path.py --base-url $(BASE_URL)

docker-build:
	docker build -t ono:prototype .

docker-run: docker-build
	docker run --rm -p 8080:8080 --env-file .env.example.production ono:prototype

compose-up:       ## Default stack: app + executor + Caddy (HTTPS on 80/443). The app's :8080 stays on loopback
	docker compose up -d --build

compose-up-http:  ## Plain HTTP for local dev: app + executor only (no Caddy). ONO_APP_BIND=0.0.0.0 to reach it off-box
	docker compose up -d --build app executor

compose-down:
	docker compose down

compose-up-tls:   ## Alias for compose-up (TLS is now the default); set ONO_DOMAIN/ONO_TLS_MODE in .env for a public cert
	docker compose up -d --build

compose-down-tls:
	docker compose down
compose-up-proxied:   ## The stack with the Executor behind a read-limited docker-socket-proxy, no raw socket (see docs/executor-hardening.md)
	docker compose -f compose.yml -f compose.socket-proxy.yml up -d --build

compose-down-proxied:
	docker compose -f compose.yml -f compose.socket-proxy.yml down

observability-up:   ## The stack plus Prometheus + Grafana (loopback-only UIs; see observability/README.md)
	docker compose --profile observability up -d --build

observability-down:
	docker compose --profile observability down

deploy:           ## Deploy (or roll back to) a published image: make deploy REF=ghcr.io/<owner>/ono:<sha>
	scripts/deploy.sh $(REF) $(PROFILE)

backup:           ## Online SQLite backup of the scan store to ./backups (see scripts/backup.sh)
	scripts/backup.sh

restore:          ## Restore the scan store from a backup: make restore BACKUP=backups/scans-<ts>.sqlite3
	scripts/restore.sh $(BACKUP)
