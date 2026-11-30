.PHONY: install dev executor lint format typecheck test test-docker check smoke-ci smoke-live docker-build docker-run compose-up compose-down compose-up-tls compose-down-tls compose-up-proxied compose-down-proxied observability-up observability-down deploy backup restore

install:          ## Install runtime + dev dependencies
	uv sync --frozen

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

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down

compose-up-tls:   ## Base stack + the Caddy TLS front door (needs ONO_DOMAIN in .env; docs/auth.md)
	docker compose --profile tls up -d --build

compose-down-tls:
	docker compose --profile tls down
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
