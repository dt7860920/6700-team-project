# Operation: Negative One (ONO)

**An agentic system that finds software vulnerabilities in authorized code targets, proves they are real, and proposes verified fixes.**

DSAN 6700 — Deploying Machine Learning Applications to Customers · Georgetown University
Team: Sazan Khalid · Kenedy Ducheine · Junyi Tang · Jeffrey Pinarchick

| | |
|---|---|
| Live app (Jetstream2) | [https://149.165.155.0.sslip.io/ui/](https://149.165.155.0.sslip.io/ui/), running the `service` backend with `qwen2.5-coder:7b` (HTTPS via Caddy with a publicly-trusted Let's Encrypt cert for the sslip.io name — no browser warning) |
| API docs (OpenAPI) | [https://149.165.155.0.sslip.io/docs](https://149.165.155.0.sslip.io/docs) |
| Repository | [`dt7860920/6700-team-project`](https://github.com/dt7860920/6700-team-project), in `final-project/` |
| Design docs | [Project plan](docs/plan.md) · [Deliverable 2 write-up](docs/deliverable2.md) · [Access control and TLS](docs/auth.md) · [Executor deployment hardening](docs/executor-hardening.md) |

> **Status.** The API, configuration, container, and analyst UI are real and deployable. The default **analyzer is mocked** (`MODEL_BACKEND=mock`): it is shaped exactly like the production pipeline — `ingest → SAST shortlist → plan → analyze → verify` — but returns deterministic, representative findings instead of calling a model, so its `rung`, `verified`, and line-number values are illustrative. `MODEL_BACKEND=service` runs the real pipeline up to and including **detection** (Deliverable 3, step 3b-1): real ingest, Semgrep shortlist, and a planner + analyst agent loop that reads the target only through the jailed sandbox Executor, and a graded verifier with prover + fixer agents (merged in #77) that try to prove each finding in a fresh jail. Findings the verifier proves come back `verified=true` at rung 3 or 4 with an applied patch; findings it can't prove stay `verified=false` at rung 1 or 2 with no patch. `MODEL_BACKEND=local` is not implemented yet. See [Where the real pipeline slots in](#where-the-real-pipeline-slots-in).

---

## What it does

ONO scans code snapshots, not live websites. Practice apps, snippets, and packaged examples use the exact `target_id` allowlist. Users can also check and scan a public GitHub repository by HTTPS URL; the server accepts only `github.com` repositories that GitHub confirms are public. Private repositories, arbitrary hosts, and repository archive uploads are not accepted. Unknown configured ids return **HTTP 403**; invalid or non-public repository sources return **HTTP 422**.

Each **finding** is shaped by the *output-strength ladder*:

| Rung | Output |
|---|---|
| 1 | bare flag ("line X looks vulnerable") |
| 2 | + CWE + suggested patch |
| 3 | + proof the flaw is reachable (read-only PoC in the sandbox) |
| 4 | + proof the fix works (patch applies, PoC no longer fires, tests pass) — **our floor** |
| 5 | + a detection rule to catch exploitation until the patch ships — stretch |

```json
{
  "finding_id": "fnd_…", "cwe": "CWE-89", "severity": "critical",
  "file": "introduction/views.py", "line_range": [210, 211],
  "trace": [{"file": "…", "line": 208, "symbol": "request.POST.get(\"name\")", "note": "attacker-controlled source"}, "…"],
  "confidence": 0.94, "rung": 4, "verified": true,
  "patch_diff": "--- a/introduction/views.py\n+++ b/introduction/views.py\n@@ …",
  "detection_rule": null
}
```

---

## Run locally (uv)

Requires Python 3.13 or newer and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/dt7860920/6700-team-project.git
cd 6700-team-project/final-project
uv sync --frozen                # installs the app + the dev group (ruff, mypy, pytest, ...)
cp .env.example.local .env
cd frontend && npm ci && npm run build && cd ..   # builds the React UI served at /ui
uv run ono                      # http://localhost:8080  (UI at /ui, docs at /docs)
```

Quality gates (the same ones CI runs on every push and pull request):

```bash
uv run ruff check && uv run ruff format --check
uv run mypy src/
uv run pytest
uv run scripts/golden_path.py --in-process     # golden-path heartbeat, no server needed
# or simply:  make check smoke-ci
```

CI lives in the repository root's [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (GitHub only runs workflows from there). Its `ono-*` jobs run in `final-project/`: `uv sync --frozen`, ruff, mypy, pytest, the in-process golden path, then a Docker build that probes `/health` and runs one scan end to end. Every action is pinned to a commit SHA.

## Run with Docker

```bash
docker build -t ono:prototype .
docker run --rm -p 8080:8080 --env-file .env.example.production ono:prototype
curl http://localhost:8080/health             # {"status":"ok"}
```

The image is based on `ghcr.io/astral-sh/uv:python3.13-bookworm-slim`, installs dependencies from the lockfile in a cached layer *before* copying source, runs as a non-root user, and carries a `HEALTHCHECK` against `/health`. Only port **8080** is exposed.

## Connect to the live instance

The team instance runs on Jetstream2 as `exouser`, with the repo at `~/6700-team-project/final-project`. Its floating IP has changed across the project (219 -> 115 -> 155.0); it is `149.165.155.0` as of the Dec 2026 unshelve. If the IP changes again, look it up in [Exosphere](https://jetstream2.exosphere.app).

From your laptop:

```bash
ssh exouser@149.165.155.0
```

On the instance:

```bash
cd ~/6700-team-project/final-project
git pull                                # or: git checkout <branch> && git pull
docker compose up -d --build            # rebuild + restart app, executor AND Caddy (TLS by default)
docker compose ps                       # wait for all three services to be "healthy"
curl -sk https://localhost/health       # via Caddy (public path); -k skips the internal-CA warning
curl -s  http://localhost:8080/health   # the app on loopback (in-box only)
docker compose logs -f app              # follow app logs; Ctrl-C to stop
```

The UI is then at `https://149.165.155.0.sslip.io/ui/`. (Deploying the published image by digest instead
of building from source, and rollback, are in [docs/runbook.md](docs/runbook.md#2-deploy-a-new-version).)

If `ssh` prints `REMOTE HOST IDENTIFICATION HAS CHANGED`, the instance was rebuilt or the IP now belongs to another VM. Check the instance and its IP in Exosphere first. Then remove the stale key with `ssh-keygen -R <old-ip>` and connect to the current IP.

## Run with Compose on Jetstream2

On the instance (Docker + Compose plugin installed; security group allows inbound **80/443** —
Caddy is the only public surface, the app's `:8080` is on loopback):

```bash
git clone https://github.com/dt7860920/6700-team-project.git
cd 6700-team-project/final-project
make init                                      # writes .env (mock profile) + a random EXECUTOR_TOKEN
docker compose up -d --build                   # app + executor + Caddy (HTTPS on 80/443) by default
docker compose ps                              # wait for all three services to be "healthy"
curl -sk https://localhost/health              # via Caddy; -k skips the bare-IP internal-CA warning
```

`make init` is the one bootstrap step a fresh clone needs (it refuses to overwrite an existing
`.env`); `make init-service` does the same from the real-model profile. The stack ships
**`SCAN_STORE=sqlite` by default**, persisting scans to the named `ono_data` volume at `/data`,
so they survive `docker compose down && up`. For plain HTTP during local dev (no Caddy), start
only the two core services: `docker compose up -d app executor` (add `ONO_APP_BIND=0.0.0.0` to
reach it off-box). For a real DNS name + a publicly-trusted certificate, set `ONO_DOMAIN` and
`ONO_TLS_MODE=<your-acme-email>` in `.env`.

For the real model (`MODEL_BACKEND=service`), bootstrap with `make init-service` instead. It points the app at Ollama through `http://host.docker.internal:11434/v1` (`compose.yml` maps that name to the host): inside the container `localhost` is the container itself, which is why scans failed with "connection refused". Ollama must listen beyond loopback for this, e.g. `sudo systemctl edit ollama` → `Environment="OLLAMA_HOST=0.0.0.0"`, then `sudo systemctl restart ollama`; keep port 11434 closed in the security group. Each scan now checks the model endpoint first (`GET /models`, and that `MODEL_NAME` is served) and fails in seconds, before cloning, if it is down.

From your laptop: `curl -sk https://<FLOATING-IP>/health` (through Caddy). For a deployment running `MODEL_BACKEND=mock`, you can also run `uv run scripts/golden_path.py --base-url https://<FLOATING-IP>` (add `--insecure`/`-k` equivalent handling for the internal CA, or run it in-box against `http://localhost:8080`). Don't use it against the `service` backend by default: it starts a real scan, and a real scan can take minutes and isn't guaranteed to land a verified finding with a patch (pass `--timeout` generously if you do).

`compose.yml` defines **three default services**: the app; the sandbox **Executor** (see [The sandbox Executor](#the-sandbox-executor-step-3a)) on an `internal: true` network with no `ports:` block; and **Caddy**, the HTTPS front door. **TLS is the default now** — Caddy publishes 80/443 (HSTS, security headers, automatic certificates) and reverse-proxies to the app, whose `:8080` is bound to `127.0.0.1` so Caddy is the only externally reachable listener. On a bare Jetstream floating IP with no DNS, Caddy signs with its own internal CA (`ONO_TLS_MODE=internal`, the default); set `ONO_DOMAIN` + `ONO_TLS_MODE=<email>` for a public certificate — see [docs/auth.md](docs/auth.md#tls-with-caddy). The scan store is durable by default (`SCAN_STORE=sqlite` on the `ono_data` volume at `/data`); the Executor, threat-intel cache and vLLM stay internal *without* `ports:`, so the public surface stays exactly 80/443.

---

## API

Interactive documentation is generated from the code at **`/docs`** (Swagger UI) and **`/redoc`**; the raw schema is at `/openapi.json`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness → `{"status":"ok"}` |
| `GET` | `/ready` | Readiness: **200** when every dependency this backend needs (the model endpoint and the sandbox Executor on the `service` backend; nothing on `mock`) is reachable, **503** otherwise. The gate an orchestrator waits on before sending traffic |
| `GET` | `/info` | App name, version, environment, model backend (no secrets) |
| `GET` | `/targets` | The authorized-target allowlist |
| `POST` | `/sources/check` | Check that a GitHub URL points to a public repo within the configured size limit and report GitHub-detected languages. Per-IP rate limited (**429** + `Retry-After`); needs a session or bearer when `AUTH_REQUIRED=true` (**401**). |
| `POST` | `/sca` | Software Composition Analysis: scan inline dependency manifests against OSV.dev and return known-vulnerable (CVE/GHSA) and malicious (`MAL-`) findings. Per-IP rate limited; needs a session or bearer when `AUTH_REQUIRED=true` (**401**). Responses carry `Cache-Control: no-store` |
| `POST` | `/scans` | Start a scan in the background using an allowlisted `target_id` or public `repo_url` with `authorized_to_scan: true`. **401** without a credential when `AUTH_REQUIRED=true`; **403** for an unknown id; **422** if repository validation fails; **429** if rate limited or busy. |
| `GET` | `/auth/github/login` | "Sign in with GitHub": 302 to GitHub (scope `read:user`) with a CSRF `state` cookie; `?next=/path` returns there afterwards |
| `GET` | `/auth/github/callback` | The OAuth callback registered with GitHub; exchanges the code server-side, sets the `ono_session` cookie, redirects to `next` |
| `GET` | `/auth/me` | `{"login": ...}` from the session cookie, or **401** |
| `POST` | `/auth/logout` | Clears the session cookie (**204**) |
| `GET` | `/scans` | Paginated, newest-first list of your scans (the history view): each row carries id, target, status, timestamps, findings count and a per-rung histogram. `limit` (≤200) and `offset` page it. Owner-scoped; `Cache-Control: no-store` |
| `GET` | `/scans/{scan_id}` | The **live** scan record: `status` (`queued → running → done \| failed`), `progress` (what it is doing now), `events` (activity log), `pipeline` (stage results so far), `findings_count`, `message` |
| `GET` | `/scans/{scan_id}/findings` | Findings for a scan (empty until it is `done`) |
| `GET` | `/findings/{finding_id}` | One finding. `finding_id` is unique per scan; the `fingerprint` field is the same for the same sink across scans, so use it to compare scans |
| `GET` | `/ui` | Gradio analyst UI (`/` redirects here) — see [The analyst UI](#the-analyst-ui-handoff-surface) |
| `GET` | `/metrics` | Prometheus text exposition (scan counts/durations, findings by severity/rung/verdict, verifier results, worker-pool gauges, model latency/tokens). Internal: not in the OpenAPI schema, unauthenticated, 404 when `METRICS_ENABLED=false` — see [Observability](#observability-prometheus--grafana-opt-in) |

```bash
BASE=http://localhost:8080

curl -s $BASE/health
# {"status":"ok"}

# Readiness gate: 200 when the backends are reachable (always 200 on the mock backend), else 503
curl -s -o /dev/null -w '%{http_code}\n' $BASE/ready
# 200
curl -s $BASE/ready | python -m json.tool
# {"ready": true, "checks": [...]}

curl -s $BASE/info | python -m json.tool
# {"app_name": "Operation: Negative One", "version": "0.3.0", "environment": "local", "model_backend": "mock", ...}

curl -s $BASE/targets | python -m json.tool
# {"targets": [{"target_id": "pygoat", "name": "OWASP PyGoat", "kind": "practice-app", ...}, ...]}

# Check that a GitHub URL is a public, in-size-limit repo before scanning it
curl -s -X POST $BASE/sources/check -H 'content-type: application/json' \
     -d '{"repo_url": "https://github.com/OWASP/NodeGoat"}' | python -m json.tool
# {"repository": "OWASP/NodeGoat", "scan_ready": true, "languages": [...], ...}

# Software Composition Analysis: check dependency manifests against OSV.dev
curl -s -X POST $BASE/sca -H 'content-type: application/json' \
     -d '{"manifests": {"requirements.txt": "flask==0.5\n"}}' | python -m json.tool
# {"status": "ok", "findings": [{"package": "flask", "vuln_ids": ["CVE-..."], ...}], ...}

# Start a scan of an authorized target: 202 Accepted, the scan runs in the background
curl -s -X POST $BASE/scans -H 'content-type: application/json' \
     -d '{"target_id": "pygoat"}' | python -m json.tool
# {"scan_id": "scn_…", "status": "queued", "progress": "Waiting for a free scan worker", ...}

# List your scans, newest first (the history view); page with limit/offset
curl -s "$BASE/scans?limit=20&offset=0" | jq '{total, scans: [.scans[].scan_id]}'
# {"total": 1, "scans": ["scn_…"]}

# Poll the live record until status is "done" or "failed"
curl -s $BASE/scans/<scan_id> | jq '{status, progress, findings_count, pipeline: [.pipeline[].stage]}'
# {"status": "running", "progress": "Analyzing candidate 2 of 3 - app/views.py:16 (CWE-89)", ...}

# Then read the findings
curl -s $BASE/scans/<scan_id>/findings
curl -s $BASE/findings/<finding_id>

# Scan a pasted snippet (the mock SAST reacts to the actual code)
curl -s -X POST $BASE/scans -H 'content-type: application/json' \
     -d '{"target_id": "snippet", "options": {"snippet": "cur.execute(f\"SELECT * FROM t WHERE id={uid}\")"}}'

# Unauthorized target -> 403, nothing runs
curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/scans \
     -H 'content-type: application/json' -d '{"target_id": "example.com"}'
# 403
```

**Who may start a scan.** By default nobody needs a credential (`AUTH_REQUIRED=false`, the Deliverable-2 behaviour), but the two routes that spend resources, `POST /scans` and `POST /sources/check`, are always **rate limited per client IP** (`RATE_LIMIT_MAX` per `RATE_LIMIT_WINDOW_S`, 30/min by default; **429** + `Retry-After`). With `AUTH_REQUIRED=true` they additionally need either a **"Sign in with GitHub" session cookie** (identity only, scope `read:user`; the GitHub token is discarded, only the login is kept in our own HMAC-signed, HttpOnly, Secure cookie) or `Authorization: Bearer <AUTH_API_TOKEN>` for automation; otherwise **401**. TLS is terminated by an opt-in Caddy container (`docker compose --profile tls up`). The flow, the exact GitHub OAuth App registration steps, the env vars and the IP-only (`tls internal`) case are in [docs/auth.md](docs/auth.md). *The SPA does not have a "Sign in" button yet - that is a frontend follow-up; the backend contract (`/info` → `auth_required`, 401 → go to `/auth/github/login`) is in place.*

**How a scan runs.** `POST /scans` only checks the allowlist and creates the record; the pipeline runs on a small **background worker pool** (`MAX_ACTIVE_SCANS` threads — a scan does blocking work: `git clone`, Semgrep, Docker, model HTTP calls — so it never touches the event loop). The worker writes into the record as it goes: `status`, a one-line `progress` (`Fetching the target snapshot` → `Static analysis` → `Analyzing candidate 2 of 3 - app/views.py:16` → `Candidate 2 of 3 dismissed: …`), the `events` log, and each `pipeline` stage result as it completes. On failure `status` is `failed` and `message` carries the reason (`analysis pipeline failed: executor unreachable at …`). Up to `MAX_QUEUED_SCANS` scans wait for a worker (`status: "queued"`); beyond that `POST /scans` answers **429** with a `Retry-After` header instead of growing an unbounded backlog of model sessions. `scripts/golden_path.py` shows the submit-then-poll loop in ten lines.

---

### Data handling and retention

* **Scans and findings live in process memory only.** They stay readable by `scan_id` / `finding_id` until the app restarts or is redeployed, and are then gone; there is no database yet. Save anything you need (the Raw JSON panel in the UI, or the API responses).
* **Code is never kept on disk.** Each scan gets a workspace (`WORKSPACE_DIR/<scan_id>/`) holding the clone or the pasted snippet; it is deleted when the scan ends, whether it succeeded or failed.
* **Where code goes.** The analysis agents read the workspace only through the sandbox Executor, and send excerpts of it to the model endpoint in `MODEL_SERVICE_URL`. With the Ollama setup in `.env.example.service` that model runs on the same machine as the app, so code does not leave it. With the `mock` backend no model is called.
* **What is logged.** Logs record scan ids, targets, file:line locations and candidate verdicts; ingest logs the snippet's *length*, not its text. Each agent step is logged at `INFO` with a short preview of the model reply or tool result, which can contain a few lines of code. Full agent transcripts are written only if `AGENT_TRAJECTORY_DIR` is set.

## The analyst UI (handoff surface)

`http://<host>:8080/ui` is the only surface a reviewer needs; it is mounted inside the same FastAPI process (no extra port) and calls the same `ScanService` the API uses, so source checks cannot be bypassed from the browser.

1. **Choose a source.** Pick a configured practice app/example, paste code, or choose **Public GitHub repository** and enter an HTTPS URL such as `https://github.com/owner/repository`. Press **Check source** before scanning. Public repos need no GitHub account connection; private repos and archive uploads are not supported.
2. **Review coverage and confirm permission.** The source check reports public visibility, repository size, and GitHub-detected languages. Semgrep is configured for Python, JavaScript, TypeScript, Java, Go, Ruby, and PHP; other detected languages may not be analyzed. This is an estimate of coverage, not proof every file is scanned. The user confirms they are authorized to scan the source and that it is processed by the configured analysis service.
3. **Click Analyze.** The scan is submitted in the background and the page **polls** it every `UI_POLL_INTERVAL_S` seconds, so the browser never waits on a long request. The progress card shows a status pill (Queued / Running / Done / Failed), the elapsed time, the current step, a five-stage checklist with timings, and an expandable activity log. The real backend checks the Docker sandbox before cloning; ONO reads code through the sandbox and does not execute repository code.
4. **Read the findings.** Each finding is a card: title; **CWE** linked to MITRE; **severity**; the **rung** badge (1–5, hover for what it means); **✔ verified** (the deterministic verifier passed) or **⚠ not verified** (model-asserted); **confidence**; `file:line`; the readable **source → sink trace**; the description; and the **proposed patch** as a collapsible colored diff (plus the detection rule on rung 5). Cards are ordered by severity. "How to read a finding" explains the ladder; "Raw JSON" shows exactly what the API returned.
5. **No findings** is a clear green state ("No vulnerabilities found", with how many candidates were reviewed and dismissed). **A failed scan** shows the reason in plain language ("Scan failed: executor unreachable at …") with a hint to check the model endpoint and the Executor — never a stack trace. If ONO is at capacity you see "Busy … retry in a moment".
6. **Long scans.** A real `service`-backend scan takes minutes. You can leave the page: the scan keeps running, and **Look up a scan by id** re-attaches to it (the id is in the status card and in the API response).

The UI works unchanged on both backends: `mock` finishes in milliseconds (good for a first click), `service` streams real progress for the whole run.

---

## Observability: Prometheus + Grafana (opt-in)

The app always exposes `GET /metrics` (unless `METRICS_ENABLED=false`): `ono_scans_total{target,status}`, `ono_scan_duration_seconds`, `ono_findings_total{severity,rung,verified}`, `ono_verifier_results_total{result}`, `ono_active_scans` / `ono_queued_scans`, and from the shared model client `ono_model_requests_total{outcome}`, `ono_model_latency_seconds`, `ono_model_tokens_total{kind}` — counts and timings only, never scan ids, paths, code or prompts. An optional Compose **profile** brings up Prometheus (scraping the app every 15 s over the internal network) and Grafana with a provisioned dashboard:

```bash
docker compose --profile observability up -d --build      # or: make observability-up
open http://127.0.0.1:3000                                 # Grafana, admin / $GRAFANA_ADMIN_PASSWORD (default admin)
```

Both UIs bind to the host's **loopback only** — reach them in-box or over an SSH tunnel; port 8080 stays the only published port. Metric definitions, the dashboard's panels and the TTFT caveat are in [`observability/README.md`](observability/README.md).

---

## Configuration

All configuration is read by `ono.config.Settings` (pydantic-settings) from environment variables or a `.env` file. Three profiles ship: `.env.example.local`, `.env.example.production`, and `.env.example.service` (real model via Ollama, see below). Invalid values fail fast at startup.

| Variable | Default | Values / notes |
|---|---|---|
| `APP_NAME` | `Operation: Negative One` | Display name |
| `ENVIRONMENT` | `local` | `local` · `staging` · `production` (validated) |
| `LOG_LEVEL` | `INFO` | Any Python logging level name (validated) |
| `HOST` / `PORT` | `0.0.0.0` / `8080` | Bind address for `uv run ono`. The Docker image always binds `0.0.0.0:8080`, the one published port |
| `BUILD_INFO_PR_LOOKUP` | `true` | The UI's bottom-left badge shows the running git branch, commit and PR. Branch/commit come from `git`; the PR number from one unauthenticated GitHub API call at startup, in the background (up to 3 tries, failures ignored). `false` skips the call. A Docker image has no `.git`: set `ONO_GIT_BRANCH` / `ONO_GIT_COMMIT` / `ONO_PR_NUMBER` instead |
| `MODEL_BACKEND` | `mock` | `mock` · `local` · `service` (validated). **Deliverable 2 runs `mock`**; `service` calls a real model; `local` is not implemented yet. |
| `MODEL_NAME` | `Qwen/Qwen2.5-Coder-7B-Instruct` | Informational for `mock`; sent as the `model` field by `service` (e.g. `qwen2.5-coder:7b` for Ollama) |
| `MODEL_SERVICE_URL` | — | **Required when `MODEL_BACKEND=service`** (startup fails otherwise). OpenAI-compatible base URL, e.g. `http://localhost:11434/v1` |
| `MODEL_SERVICE_API_KEY` | — | `SecretStr`: never logged, never returned by `/info` |
| `AUTH_REQUIRED` | `false` | Gate `POST /scans` and `POST /sources/check` behind a GitHub session cookie or the static bearer. Startup fails if `true` without `AUTH_SESSION_SECRET` + the three `GITHUB_OAUTH_*` values, or with `UI_BACKEND=gradio` (it bypasses HTTP). See [docs/auth.md](docs/auth.md) |
| `AUTH_SESSION_SECRET` | — | `SecretStr`, ≥32 chars (`openssl rand -hex 32`). HMAC key for our own 12-hour session cookie. Required when `AUTH_REQUIRED=true` |
| `AUTH_API_TOKEN` | — | `SecretStr`, ≥16 chars. Optional static bearer for CI / `curl` / `make smoke-live` (`Authorization: Bearer …`) |
| `GITHUB_OAUTH_CLIENT_ID` / `_SECRET` / `_CALLBACK_URL` | — | The GitHub OAuth App (scope `read:user`). The callback must be `<origin>/auth/github/callback`, exactly as registered with GitHub; the secret is a `SecretStr` |
| `COOKIE_SECURE` | `true` | Session/state cookies carry `Secure` (HTTPS only). `false` only for plain-http local dev |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_S` | `30` / `60` | Requests per client IP per window on the gated routes (token bucket, in-process). `0` disables |
| `TRUSTED_PROXY` | `false` | `true` only behind the Caddy profile (app port on loopback): the limiter then keys on the right-most `X-Forwarded-For` entry |
| `ONO_DOMAIN` / `ONO_TLS_MODE` / `ONO_APP_BIND` | `:443` / `internal` / `127.0.0.1` | Compose/Caddy-only (not read by the app). `ONO_DOMAIN`: Caddy site address — default `:443` (any host, fits a bare IP); set a DNS name for a public cert. `ONO_TLS_MODE`: `internal` = Caddy self-signed CA; `<your-acme-email>` = automatic public cert. `ONO_APP_BIND`: host interface the app's `8080` binds to — loopback by default; `0.0.0.0` for plain-HTTP dev |
| `MAX_VERIFIER_RETRIES` | `3` | 1–5. Reserved cap for the verifier self-correction loop, which is not built yet (3b-2) |
| `MAX_ACTIVE_SCANS` | `2` | 1–16. Scans that run at the same time (background worker threads). Each holds a model session and, on `service`, one sandbox |
| `MAX_QUEUED_SCANS` | `8` | 0–100. Scans allowed to wait for a worker; beyond this `POST /scans` answers 429 (busy) |
| `METRICS_ENABLED` | `true` | Expose Prometheus metrics at `GET /metrics` (unauthenticated, meant to be scraped in-box). `false` = no route (404) and nothing is collected |
| `UI_POLL_INTERVAL_S` | `1.0` | 0.2–10. How often the UI refreshes a running scan's status card |
| `UI_POLL_TIMEOUT_S` | `3600` | 30–86400. How long the UI keeps watching one scan (the scan itself continues; "Look up a scan by id" picks it up again) |
| `WORKSPACE_DIR` | `.ono-workspace` | Per-scan clone workspaces (`<dir>/<scan_id>/`), removed when each scan ends. Must be writable; the image sets `/tmp/ono-workspace` |
| `SAST_RULESET` | `p/owasp-top-ten` | Comma-separated Semgrep `--config` values (registry packs or local rule files). A language pack (`p/python`, `p/javascript`, `p/dockerfile`, …) is appended per target language; HTML and CSS, which have no registry pack, get Ono's bundled offline rules (`src/ono/rules/html.yaml`, `css.yaml`). **Registry names (`p/...`) are fetched from semgrep.dev at scan time** (then cached), so the SAST stage is not air-gapped by default; point this at a local rules file/directory for fully offline operation. Empty = skip Semgrep, regex scanner only (Python, Dockerfile, HTML, CSS) |
| `MAX_CANDIDATES` | `20` | 1–200. Cap on SAST candidates kept per scan — and therefore on model calls |
| `CONTEXT_LINES` | `25` | 5–200. Lines of code shown to the model on each side of a candidate sink |
| `CLONE_TIMEOUT_S` | `120` | 5–1800. Hard timeout for the shallow `git clone` |
| `MAX_CLONE_MB` | `200` | 1–5000. Snapshots larger than this (after `.git` is stripped) abort the scan; also the cap on a workspace archive uploaded to the Executor |
| `PLANNER_ENABLED` | `true` | Run the planner agent (one model call per candidate) before the analyst. `false` = fixed default plan, no planner call |
| `ANALYST_MAX_STEPS` | `8` | 1–32. Hard cap on model calls in the analyst's ReAct loop per candidate (tool calls, retries after malformed replies and the final verdict all count), plus at most one more when a dismissal contradicts its own reason |
| `AGENT_TEMPERATURE` | `0.0` | 0–2. Sampling temperature for every agent call |
| `AGENT_TOOL_PROTOCOL` | `auto` | `native` (OpenAI function calling) · `text` (one JSON action per reply) · `auto` (native first; falls back to text for the rest of the process if the endpoint rejects `tools`) |
| `AGENT_TOOL_OUTPUT_CHARS` | `6000` | 500–100000. Max characters of any single tool result fed back to the model (truncated on whole lines) |
| `AGENT_CANDIDATE_TIMEOUT_S` | `300` | 10–3600. Wall-clock budget per candidate (planner + analyst), checked between steps |
| `AGENT_TRAJECTORY_DIR` | — | If set, every agent trajectory (each model call, tool call, result, verdict) is appended as JSON lines to `<dir>/<scan_id>.jsonl` |
| `EXECUTOR_URL` | `http://127.0.0.1:8081` | Where the app reaches the Executor (`http://executor:8081` under Compose) |
| `EXECUTOR_TOKEN` | — | `SecretStr`, ≥16 chars. **Required by the Executor** (it refuses to start without it) **and by `MODEL_BACKEND=service`** (the agents read code only through the sandbox); sent as `Authorization: Bearer` |
| `EXECUTOR_HOST` / `EXECUTOR_PORT` | `127.0.0.1` / `8081` | Executor bind address. Loopback by default; `0.0.0.0` only inside the Compose internal network. Never published |
| `EXECUTOR_MAX_BODY_MB` | `16` | 1–256. Byte cap on every Executor request body except the archive upload (which `MAX_CLONE_MB` bounds); larger bodies get 413 before parsing |
| `SANDBOX_IMAGE` | `python:3.13-slim` | Base image of the jailed target containers (pulled if missing) |
| `SANDBOX_MEM_MB` | `1024` | 64–65536. Memory limit per jail, swap disabled; the tmpfs workspace counts against it |
| `SANDBOX_CPUS` | `1.0` | 0.1–64. CPU quota per jail |
| `SANDBOX_PIDS_LIMIT` | `256` | 16–8192. PID limit per jail (fork bombs) |
| `SANDBOX_CMD_TIMEOUT_S` | `300` | 1–3600. Hard cap on any single `run()` / `run_tests()` |
| `SANDBOX_TTL_S` | `1800` | 30–86400. Max jail age; the sweeper force-removes older containers, orphans included |
| `SANDBOX_OUTPUT_CAP_BYTES` | `1000000` | 1 KB–50 MB. Per-stream cap on captured stdout/stderr and on file reads |
| `SANDBOX_WORKSPACE_MB` | `512` | 16–16384. Size of the writable tmpfs holding the workspace (`/tmp` gets half) |
| `SANDBOX_MAX_ACTIVE` | `8` | 1–64. Max concurrently live jails per Executor |
| `SANDBOX_SNAPSHOT_DIR` | — | Where the Executor keeps each live jail's workspace archive (the `reset()` snapshot) **on disk** instead of in memory; default = a private temp dir. Retained bytes ≤ `SANDBOX_MAX_ACTIVE × MAX_CLONE_MB`, reported as `snapshot_bytes` by the Executor's `/health` |
| `SANDBOX_SECCOMP_PROFILE` | `hardened` | Seccomp profile for the jails: `hardened` = the shipped profile (Docker's default minus ptrace, personality, Linux AIO, SysV IPC, message queues, non-UNIX/INET socket families), `docker-default` = the daemon's built-in profile, or a path to a custom profile JSON |
| `SANDBOX_DEPS_ENABLED` | `true` | Build the target's declared Python dependencies in an ephemeral, hardened, network-enabled **builder** container and ship them read-only into the verifier's jail (see *Dependency provisioning*). `false` = never start a builder; framework apps stay unproven at import time. Read by both the app (whether to ask) and the Executor (whether to allow) |
| `SANDBOX_DEPS_TIMEOUT_S` | `300` | 10–3600. Wall-clock cap on one dependency build (resolution + download + install); the builder is killed and removed at the deadline |
| `SANDBOX_DEPS_MAX_MB` | `256` | 8–8192. Cap on the installed dependency set; a build above it is discarded. Also the size of the jail's `/deps` tmpfs (charged to `SANDBOX_MEM_MB`) and of the builder's scratch space |
| `SANDBOX_DEPS_INDEX_URL` | — | Package index for the builder (`PIP_INDEX_URL`); unset = PyPI. Point it at an internal mirror to keep the builder off the public internet |

The ingest/SAST/agent settings apply to the `service` backend (`mock` never clones, runs Semgrep, calls a model or opens a sandbox). Semgrep runs on the host with a scrubbed environment (only `PATH`/`HOME`/locale/proxy/CA variables and `SEMGREP_*` pass through; metrics and version checks are off), but **`p/...` rulesets are downloaded from the Semgrep registry on first use** — for an air-gapped deployment set `SAST_RULESET` to local rule files. If Semgrep is unavailable or crashes, the built-in regex fallback covers **Python, Dockerfiles, HTML and CSS only**: on a JavaScript/Java/Go/Ruby/PHP target the scan reports `Static analysis degraded: … results are incomplete` in its activity log rather than presenting an empty shortlist as a clean result. The `EXECUTOR_URL` / `EXECUTOR_TOKEN` pair is how the app reaches the Executor service; the `SANDBOX_*` settings configure the jails the Executor spawns. Upper bound on model calls per scan: `MAX_CANDIDATES × (ANALYST_MAX_STEPS + 1 for a dismissal challenge + 1 if PLANNER_ENABLED)` — 200 with the defaults — and the orchestrator enforces it as a hard counter.

The **configured target allowlist** lives in [`src/ono/targets.yaml`](src/ono/targets.yaml) and is loaded into an exact mapping (`TargetRegistry`). User-selected repositories are a narrow exception: only HTTPS GitHub owner/repository URLs are accepted, GitHub must confirm they are public and within the size limit, and each scan gets a generated target id. Three cloneable examples ship: `pygoat`, `juice-shop`, and `vulpy`.

---

## Project layout

```
final-project/
├── src/ono/
│   ├── api.py          FastAPI app: documented endpoints + mounted Gradio UI
│   ├── auth.py         GitHub OAuth sign-in (identity only), session/bearer gate, per-IP rate limiter
│   ├── github.py       sign_session / verify_session: the HMAC-signed 12 h session token
│   ├── ui.py           Gradio analyst UI (target picker -> Analyze -> live progress -> finding cards)
│   ├── service.py      ScanService: allowlist gate -> background worker pool -> live scan record
│   ├── progress.py     ProgressSink: how the pipeline reports "what I am doing now"
│   ├── analyzer.py     Pipeline skeleton (ingest/sast/plan/analyze/verify) + MockAnalyzer + ServiceAnalyzer
│   ├── ingest.py       Stage 1 for real backends: shallow clone / snippet file into a per-scan workspace
│   ├── sast.py         Stage 2 for real backends: Semgrep JSON -> Candidate queue, regex fallback
│   ├── orchestrator.py step 3b-1: the deterministic detection state machine (one sandbox per scan,
│   │                   planner -> analyst per candidate, every budget enforced here)
│   ├── agents/         step 3b-1: agent *definitions* on the one pinned model
│   │   ├── definitions.py  PLANNER / ANALYST = role prompt + allowed tools + step budget + temperature
│   │   ├── model.py        shared OpenAI-compatible client: native tool calling, text fallback, call budget
│   │   ├── tools.py        read_lines / read_file / grep / tree dispatched to the jail; truncation; read ledger
│   │   ├── protocol.py     tolerant parsing of model replies into tool calls / verdicts
│   │   ├── planner.py      one call -> InvestigationPlan (degrades to a default plan)
│   │   ├── analyst.py      the bounded ReAct loop -> anchored Finding or dismissal
│   │   └── trajectory.py   per-run step log (JSONL sink) - observability / learning data
│   ├── errors.py       PipelineError: scan failures whose message is safe to show
│   ├── models.py       Pydantic schemas: ScanRequest, Finding, Scan, ScanResponse, ...
│   ├── targets.py      TargetRegistry (exact allowlist) + targets.yaml
│   ├── store.py        ScanStore protocol + in-memory implementation
│   ├── metrics.py      Prometheus collectors (one registry per app) + the helpers that move them
│   ├── config.py       Settings (pydantic-settings)
│   ├── __main__.py     `ono` / `python -m ono` entrypoint (uvicorn)
│   └── executor/       step 3a: the sandboxed "hands" (separate, internal-only service)
│       ├── sandbox.py      SandboxManager / Sandbox: jailed per-scan containers, exec protocol, TTL sweeper
│       ├── _guest.py       stdlib helper that runs INSIDE the jail: confined read/tree/grep, diff applier
│       ├── archive.py      workspace <-> gzipped tar (ship in, validate, snapshot for reset)
│       ├── app.py          the Executor FastAPI service (bearer-token auth on everything but /health)
│       ├── client.py       ExecutorClient: typed HTTP client the orchestrator uses
│       ├── models.py       request/response schemas shared by service and client
│       └── __main__.py     `ono-executor` / `python -m ono.executor`
├── tests/              pytest: config, API (incl. 403 allowlist test), analyzers, ingest, SAST, executor, agents
│   ├── fixtures/       tiny vulnerable sample repo + a real Semgrep JSON document (tests stay offline)
│   ├── fakedocker.py   fake docker-py client (extracts the tar, runs the real guest helper) for CI
│   ├── agentfakes.py   scripted model + local sandbox + fake Executor for the agent / orchestrator tests
│   ├── test_agents.py  protocol parsing, tools + ledger, ReAct loop, planner, model wire format, orchestrator
│   ├── test_executor_docker.py      REAL-container stress tests (`-m docker`; auto-skipped in CI / without a daemon)
│   └── test_orchestrator_docker.py  REAL-jail end-to-end run of the detection core, model scripted (`-m docker`)
├── scripts/golden_path.py   smoke heartbeat (live server or --in-process; --api-token for gated deployments)
├── docs/               project plan, Deliverable 2 write-up, access control + TLS (auth.md)
├── Dockerfile · compose.yml (+ opt-in `tls` profile) · Caddyfile · .dockerignore
├── observability/      opt-in Prometheus scrape config + Grafana provisioning/dashboard (compose profile)
├── .env.example.local · .env.example.production · .env.example.service
└── Makefile · .pre-commit-config.yaml
```

---

## Where the real pipeline slots in

`ono/analyzer.py` defines `BaseAnalyzer` with five stage methods. `MockAnalyzer` implements them with canned data; `ServiceAnalyzer` implements the same five methods for real, with `verify` still a pass-through:

| Stage | Mock today | Real (Deliverable 3) |
|---|---|---|
| `ingest` | returns the pinned snapshot ref | **done (step 2):** shallow clone into a per-scan workspace, `.git` stripped, size/time bounded (`ono/ingest.py`). Still to come: the egress-blocked sandbox container around it, CVE-string stripping, tree-sitter + call graph |
| `sast_shortlist` | canned candidates (regex SAST for snippets) | **done (step 2):** Semgrep JSON → normalized, ranked, deduplicated `Candidate` queue with a regex fallback (`ono/sast.py`). Still to come: CodeQL → SARIF |
| `plan` | fixed step list | **done (step 3b-1):** the frozen Qwen **planner role** emits a compact per-candidate investigation plan (what to read, which taint to check, how to decide) that feeds the analyst (`ono/agents/planner.py`) |
| `analyze` | canned findings | **done (step 3b-1):** the Qwen **analyst role** in a bounded ReAct loop over read-only sandbox tools (`read_lines` / `read_file` / `grep` / `tree`), driven by a deterministic orchestrator; findings are anchored to lines actually read through the jail (`ono/orchestrator.py`, `ono/agents/analyst.py`). Still to come (3b-2): the fixer agent and the execution tools |
| `verify` | passes `verified=True` | **not built yet (3b-2):** a deterministic verifier (plain code): line exists, PoC reaches sink, patch applies, PoC no longer fires, tests pass; failure reasons feed a bounded self-correction loop (`MAX_VERIFIER_RETRIES`) |

Switching is a config change: `MODEL_BACKEND=service` calls an OpenAI-compatible endpoint today. `MODEL_BACKEND=local` (vLLM on the same box, never published) is planned and raises `NotImplementedError` at startup until then. `build_analyzer()` is the only place that needs to know. The in-memory `ScanStore` is likewise the seam for the internal findings database.

### Service backend today: the agentic detection core (step 3b-1)

`ServiceAnalyzer` (`MODEL_BACKEND=service`) analyzes **real repository files** with two agents on one pinned model, orchestrated by deterministic code:

1. **preflight** — the Executor must answer `/health` (and see Docker), otherwise the scan fails *before* anything is cloned with `status: "failed"` and a message such as `executor unreachable at http://127.0.0.1:8081 (...); start it with \`make executor\``. There is no silent fallback to reading code on the host.
2. **ingest** — `repo` / `practice-app` targets are shallow-cloned (`git clone --depth 1 --no-tags --single-branch`, timeout `CLONE_TIMEOUT_S`, cap `MAX_CLONE_MB`) into `WORKSPACE_DIR/<scan_id>/`; `.git` is deleted immediately. A `snippet` is written to `snippet.py` in the same workspace. The workspace is removed when the scan ends, success or failure.
3. **sast_shortlist** — Semgrep over the workspace (regex fallback if Semgrep is unavailable), normalized to `Candidate{file, line, cwe_hint, rule, excerpt}`, ranked, deduplicated and capped at `MAX_CANDIDATES`.
4. **plan** — deterministic: the candidate queue the orchestrator will walk (no model call).
5. **analyze** — `DetectionOrchestrator.detect` (`ono/orchestrator.py`), a state machine, not an LLM:
   * opens **one jailed sandbox for the scan** (`ExecutorClient.sandbox(scan_id, workspace)`), only if there is at least one candidate; it is destroyed by the context manager on success, error or budget exhaustion;
   * per candidate — **WINDOW**: the orchestrator reads `CONTEXT_LINES` around the sink *through the jail* (this seeds the analyst's read ledger); **PLAN**: the **planner** agent makes one bounded call and returns a compact JSON investigation plan (hypothesis, source, sink, greps, reads, steps, decision rule), degrading to a default plan on unusable output; **ANALYZE**: the **analyst** agent runs a ReAct loop — reason → call one of `read_lines` / `read_file` / `grep` / `tree` (each dispatched to the sandbox, each result truncated to `AGENT_TOOL_OUTPUT_CHARS`) → see the result → repeat, at most `ANALYST_MAX_STEPS` model calls, ending with `confirm(...)` or `dismiss(reason)`; **COLLECT**: a confirmed verdict becomes a `Finding`, a dismissal becomes nothing;
   * **anchoring**: the finding's file and line range, and every hop of its source→sink trace, are honoured only if the analyst actually read those lines through the sandbox (a `ReadLedger` of `file → lines seen`); anything else snaps to the SAST sink, and unread trace hops are dropped. The model cannot invent a location;
   * **robustness**: a malformed reply, an unknown tool, bad arguments or a path the jail refuses are fed back as text and the loop continues (every retry counts against the step budget); the last step is announced and may only end with a verdict — a non-verdict there is `exhausted` (no finding). A dead model endpoint fails the scan; it never produces an empty "clean" result;
   * **budgets**: `MAX_CANDIDATES` on the queue, `ANALYST_MAX_STEPS` per candidate, `AGENT_CANDIDATE_TIMEOUT_S` wall-clock per candidate, at most 3 tool executions per model turn, and one scan-wide model-call counter (`MAX_CANDIDATES × (ANALYST_MAX_STEPS + 1 + planner)`) that no agent can exceed. A large repo cannot fan out past these;
   * **tool calling**: `AGENT_TOOL_PROTOCOL=auto` sends OpenAI-style `tools` first and falls back to a strict text protocol (`{"tool": "...", "args": {...}}`, one JSON object per reply) for the rest of the process if the endpoint rejects them; replies in either style are parsed by the same tolerant parser (fenced JSON, prose around JSON, `{"name","arguments"}` spellings, the step-2 `{"vulnerable": ...}` verdict shape, ...);
   * **trajectories**: every model call, tool call, result and verdict is logged (`trajectory[...]` lines) and, with `AGENT_TRAJECTORY_DIR`, appended as JSON lines per scan — observability now, learning data later.
6. **verify** is still a pass-through (`TODO(3b-2)`), so findings remain `verified=False`: rung 2 when the CWE comes with an evidence-anchored multi-hop trace, rung 1 otherwise. The `patch_diff` slot stays empty until the fixer agent (3b-2); `apply_patch` / `run` / `run_tests` are deliberately not exposed to the analyst in this step.

**End to end on the instance** (Ollama serving `qwen2.5-coder:7b` on `localhost:11434`, Docker installed, `git` on `PATH`; Semgrep arrives with `uv sync`):

```bash
cp .env.example.service .env
echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env   # shared by the app and the Executor

# terminal 1: the sandbox Executor (owns the Docker socket; pulls python:3.13-slim once)
make executor                                           # http://127.0.0.1:8081/health -> {"docker": true}

# terminal 2: the app
uv run ono                                              # http://localhost:8080

# terminal 3: scan the ingested OSS repo target. Expect: clone -> Semgrep -> one jail ->
# up to MAX_CANDIDATES x (planner + analyst loop) model calls. Minutes, not seconds.
# (Or open http://localhost:8080/ui, pick "vulpy", click Analyze and watch the progress card.)
SCAN=$(curl -s -X POST localhost:8080/scans -H 'content-type: application/json' -d '{"target_id":"vulpy"}' | jq -r .scan_id)
watch -n 2 "curl -s localhost:8080/scans/$SCAN | jq '{status, progress, pipeline: [.pipeline[] | {stage, status, summary}]}'"
curl -s localhost:8080/scans/$SCAN/findings | jq '.[] | {cwe, file, line_range, rung, verified, title, trace}'

# watch the agents work
tail -f .ono-trajectories/scn_*.jsonl                   # if AGENT_TRAJECTORY_DIR=.ono-trajectories
```

The `.pipeline` array shows each stage's status and timing; the `analyze` summary reads like `2 raw finding(s) from 9 candidate(s) (2 confirmed, 6 dismissed, 1 exhausted); 31/81 model call(s)`, and the `events` log lists every candidate the agents confirmed or dismissed, with the reason. If the Executor is down the record ends with `status: "failed"` and the reason in `.message`. Under Compose the same flow runs with `EXECUTOR_URL=http://executor:8081` (already set in `compose.yml`) and `MODEL_SERVICE_URL` pointing at the host's Ollama (`http://host.docker.internal:11434/v1` or the instance's internal address).

---

## The sandbox Executor (step 3a)

Rung 3/4 output ("the PoC reaches the sink", "the patch applies and the tests still pass") means **running untrusted target code**. That happens only inside the **Executor**: a separate, internal-only, token-authenticated FastAPI service (`ono.executor.app`, container C in `compose.yml`) that spins up **one ephemeral, jailed Docker container per scan**, runs operations against it over `docker exec`, and destroys it afterwards (on `DELETE`, on Executor shutdown, or when the TTL sweeper finds it).

**Trust boundary.** The Executor is *privileged* — it mounts the host Docker socket, which is equivalent to root on the host — so it is kept tiny and audited, never published (Compose puts it on an `internal: true` network with no `ports:`), and runs nothing untrusted itself. Operators who want a smaller blast radius have an **optional** override that puts a read-limited docker-socket-proxy in front of the daemon and lets the Executor drop root (`make compose-up-proxied`), plus guidance on `userns-remap` and token rotation, in [`docs/executor-hardening.md`](docs/executor-hardening.md). The **target containers it spawns are the untrusted, jailed ones**:

| Jail flag | Why |
|---|---|
| `network_mode=none` | no egress at all: only `lo`; cannot reach the internet, the Executor, the app, the model, or another sandbox |
| non-root, two uids | PID 1 (`docker-init` + `sleep`) runs as uid 10002, every exec as uid 10001 — so a `kill -9 -1` *as the sandbox user* reaps every stray process (including `setsid` escapes) without touching PID 1, and the inmate cannot kill its own container |
| `cap_drop=ALL`, `no-new-privileges`, `nosuid,nodev` mounts | zero capabilities, no privilege-escalation path |
| `read_only=True` rootfs + bounded `tmpfs` for `/workspace` (owned by uid 10001) and `/tmp` | the image is immutable; writable space is sized |
| `mem_limit` (= `memswap_limit`), `nano_cpus`, `pids_limit`, `init=True`, `oom_score_adj=1000` | memory hogs are OOM-killed inside the jail, fork bombs hit the PID wall, zombies are reaped, and under host memory pressure sandbox processes die first |
| no volumes at all | the Docker socket is never mounted into a target |
| labels `ono.sandbox` / `ono.scan_id` / `ono.created_at` | the TTL sweeper force-removes orphans (e.g. after an Executor crash) |
| `/deps` tmpfs owned by uid 10002, `exec` | the target's **provisioned third-party packages** (below): the inmate can import them, never modify them |

**Operations** — all executed *inside* the jail, all with a hard deadline and a byte cap: `read_file` / `read_lines` / `tree` / `grep` (path-confined: no absolute paths, no `..`, every component opened with `O_NOFOLLOW` so a planted symlink is never followed), `apply_patch` (strict all-or-nothing unified-diff applier), `run(cmd, timeout_s)` (`timeout -s KILL` plus a host-side socket deadline; strays reaped afterwards; `timed_out` / `oom_killed` / `truncated` reported), `run_tests()` (pytest / npm detection, best-effort), `provision()` (below), and `reset()` (destroy + recreate from the snapshot kept on the trusted side — about 100 ms — which also revives a jail that died).

**Dependency provisioning (the builder phase).** A real Flask/Django/FastAPI app cannot even be *imported* in the stock `python:3.13-slim` jail, so before dependency provisioning every finding in a framework app died at `import flask` and the prove-rate on real repositories was 0. The jail has no network by design, so the target's declared packages are installed somewhere else: `POST /sandboxes/{id}/provision` detects the manifests in the snapshot (`requirements*.txt` at the root or one level down, `pyproject.toml` PEP 621 / poetry, `setup.cfg`, `setup.py`, `Pipfile`), starts an **ephemeral builder container** that is the jail in every respect but one — it is on the default bridge network so `pip` can reach the index — ships the snapshot in, runs `pip install --target` (the pip pinned in the image; no cache, no self-upgrade, `--prefer-binary`, whole file first, then one requirement at a time, then a failed pin relaxed to its bare name), tars the install target out, **validates that archive like a workspace upload** (no `..`, no symlinks, size cap) and extracts it into the jail's `/deps` as the keeper uid. The jail itself is untouched: still `network_mode=none`, still cap-dropped and read-only; the oracle appends `/deps` to `sys.path` after the workspace and the stdlib (`python3 -I` ignores `PYTHONPATH` on purpose), plain `python3` runs such as the target's test-suite see it through `PYTHONPATH`. Installing an untrusted repository's dependencies **executes its code** (`setup.py`, build backends), which is exactly why it happens only in that builder: non-root (uid 10001), `cap_drop=ALL`, `no-new-privileges`, the same seccomp profile, read-only rootfs with two bounded tmpfs mounts, memory/CPU/PID caps, a wall-clock budget (`SANDBOX_DEPS_TIMEOUT_S`), an installed-size cap (`SANDBOX_DEPS_MAX_MB`), no host mounts, never the Docker socket, force-removed when the build ends (success, failure, timeout, or the sandbox's own teardown) and labelled with a short TTL so the sweeper catches it if the Executor dies mid-build. The verifier calls it once per scan right after opening its jail; the outcome — `provisioned` / `skipped` (no manifest) / `disabled` / `failed` (with why) — is recorded on every finding's `verification.dependencies`, and anything but `provisioned` falls back to the stdlib-only jail. `SANDBOX_DEPS_ENABLED=false` turns the whole phase off; `SANDBOX_DEPS_INDEX_URL` points the builder at an internal mirror. Measured on the real oracle (`tests/test_verifier_fixtures_docker.py`): a real Flask app (SQLi behind a login, `requirements.txt`) and a real FastAPI app (command injection behind a token header, `pyproject.toml`) go from **0/2 proven** (both PoCs die at import) to **2/2 rung 3**, while a planted parameterized Flask route stays unproven and precondition-skipping PoCs are still rejected. Known limits: Python only (the oracle is Python-only anyway); packages that only ship as C-extension sdists do not build (the slim image has no compiler — the line is skipped and reported, the rest still installs); `setup.py`-only projects are built via `pip --dry-run --report` metadata, which fails for exotic build backends; lock files (`poetry.lock`, `Pipfile.lock`, `uv.lock`) are not consulted, so resolution is pip's, not the lock's.

```bash
# Run the Executor locally (Docker required; it pulls python:3.13-slim on first use)
echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env
make executor                        # == uv run ono-executor  -> http://127.0.0.1:8081/docs

# Drive it from Python (this is what the orchestrator's tools do in step 3b-1)
uv run python -c '
from pathlib import Path
from ono.executor.client import ExecutorClient
client = ExecutorClient("http://127.0.0.1:8081", "<EXECUTOR_TOKEN>")
with client.sandbox("scn_demo", Path("tests/fixtures/vuln_repo")) as sbx:
    print(sbx.grep(r"os\.system", path="app").matches)
    print(sbx.run("python3 -c \"import urllib.request as u; u.urlopen(\"http://example.com\")\"", timeout_s=5).exit_code)  # != 0: no egress
    print(sbx.run("sleep 999", timeout_s=2).timed_out)      # True
'

# The real-container stress suite: egress, timeouts, OOM, fork bombs, disk fill, path
# escapes, teardown-on-error, orphan sweeper, concurrency, patch/reset, service auth.
make test-docker
```

The stress tests live in `tests/test_executor_docker.py` and run automatically with plain `pytest` whenever a Docker daemon is reachable (they are skipped in CI, where the unit tests exercise the same code paths against `tests/fakedocker.py`).

---

## Course concepts demonstrated

- **Configuration through settings** — one `Settings` class (pydantic-settings) drives the app, the container, Compose, and CI; environment and backend values are validated; secrets are `SecretStr`. Three `.env.example.*` profiles.
- **Containerized deployment** — multi-step `Dockerfile` (lockfile-first cached dependency layer, non-root user, `HEALTHCHECK`, base + sandbox images pinned by `@sha256` digest), `.dockerignore`, and a `compose.yml` where `make init` + `docker compose up -d` is the whole start procedure (TLS, a durable SQLite volume, and `app → executor` health ordering all on by default).
- **Documented API** — FastAPI with typed pydantic request/response models, generated OpenAPI at `/docs` and `/redoc`, explicit error schemas (403 / 404 / 422 / 429).
- **Minimal public surface + TLS by default** — of the default Compose services, only **Caddy** publishes public ports (80/443, HTTPS); the app's `8080` is bound to `127.0.0.1` and the Executor has no `ports:` block. Future DB / vLLM services stay internal the same way.
- **Testing and CI** — pytest (including the blocking allowlist security test), ruff, strict mypy, a golden-path smoke script, and and a GitHub Actions workflow (at the repository root, actions pinned to commit SHAs) that runs all of them on every push and pull request, then builds the image, probes `/health`, and runs one scan in the container.

## Guardrails

ONO is defensive tooling that uses offensive techniques, so the boundary is enforced in code, not policy: configured targets are allowlisted; user-selected sources are limited to public GitHub repositories; the agents read target code only through a jailed container with no network; and the Executor is never published. ONO does not run repository code. Ingest and Semgrep still run outside the jail for now. Read-only proofs-of-concept are planned for step 3b-2 and will run only inside that sandbox. The full ethics and dual-use discussion is in [§10 of the project plan](docs/plan.md#10-ethics--dual-use-guardrails).
