# Operations runbook

Every routine task on the ONO deployment, as the exact commands plus **what you should
see when it worked**. A teammate who has never run ONO should be able to follow this
top to bottom. It assumes the team's Jetstream2 instance (Ubuntu, Docker + the Compose
plugin) and the repository at `~/6700-team-project/final-project`.

> **Where things run.** The Compose stack is `ono-app` (the API + UI, container A),
> `ono-executor` (the privileged sandbox Executor, container C), and — only with the
> socket-proxy override — `ono-docker-socket-proxy`. Caddy (`ono-caddy`) is opt-in
> (`--profile tls`). **The only published port is the app's `:8080`** (and 80/443 when
> Caddy is on). The Executor has no `ports:` and lives on an `internal: true` network;
> the model server (Ollama `:11434`) listens on the host and is reached over
> `host.docker.internal` but is kept out of the security group; Prometheus/Grafana, when
> enabled, bind to the host's loopback only. Nothing but `:8080` is exposed.

| Fact | Value |
|---|---|
| Host user | `exouser` |
| Floating IP | `149.165.154.115` (was `149.165.154.219`; look it up in [Exosphere](https://jetstream2.exosphere.app) if it changed again) |
| Repo path | `~/6700-team-project/final-project` |
| Live UI | `http://149.165.154.115:8080/ui/` |
| Default backend on the instance | `MODEL_BACKEND=service`, Ollama serving `qwen2.5-coder:14b` (the committed `.env.example.service` ships `:7b` as a lighter default; the instance's `.env` sets `MODEL_NAME=qwen2.5-coder:14b` on its A100 — swapping the model is a one-line `.env` change) |

Connect from your laptop:

```bash
ssh exouser@149.165.154.115
cd ~/6700-team-project/final-project
```

> If `ssh` prints `REMOTE HOST IDENTIFICATION HAS CHANGED`, the IP was reassigned to a
> different VM (common after an unshelve — see **Reboot / unshelve recovery**). Confirm
> the instance and its IP in Exosphere, then `ssh-keygen -R 149.165.154.115` and reconnect.

---

## 1. Fresh install (first time on a clean box)

Prerequisites: Docker and the Compose plugin installed; `docker compose version` prints a
version. For `MODEL_BACKEND=service`, Ollama installed on the host with the model pulled
(`ollama pull qwen2.5-coder:7b`).

```bash
git clone https://github.com/dt7860920/6700-team-project.git
cd 6700-team-project/final-project
```

**(a) Install the Python app and build the React UI.** These two are only needed to run
ONO *outside* Docker (local dev, the quality gates, the in-process smoke test). The Docker
image builds both itself, so you can skip to (b) if you only ever run under Compose.

```bash
uv sync --frozen                          # app + dev group from the lockfile
cd frontend && npm ci && npm run build && cd ..
```

*You should see:* `uv sync` ends with `Installed N packages`; the Vite build ends with
`✓ built in …` and writes to `src/ono/webui/static/` (what `api.py` serves at `/ui`).
Skipping the UI build is the #1 cause of a `404` at `/ui` (issue #128).

**(b) Configure the environment.** Pick the profile for how you will run:

```bash
cp .env.example.production .env           # mock backend, plain HTTP — the simplest start
# OR, for the real model on the instance:
cp .env.example.service .env              # MODEL_BACKEND=service, points at host Ollama

echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env   # REQUIRED: the Executor refuses to start without one
```

For the `service` backend, make sure the host Ollama listens beyond loopback so the
container can reach it (the container's own `localhost` is itself):

```bash
sudo systemctl edit ollama                # add: Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
ollama list                               # qwen2.5-coder:7b must be present
```

Keep port `11434` **closed** in the Jetstream security group — `host.docker.internal`
reaches it inside the box, nothing outside needs to.

**(c) Start the stack.**

```bash
docker compose up -d --build
docker compose ps
```

*You should see:* both `ono-app` and `ono-executor` listed and, after `start_period`,
`State: running (healthy)`. If `ono-executor` is `unhealthy`, its `/health` reports
`docker:false` — the socket mount or the daemon is the problem (see troubleshooting).

**(d) Confirm it is alive.**

```bash
curl -s http://localhost:8080/health                       # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -m json.tool  # model_backend etc., no secrets
# the Executor has no published port and the image has no curl, so check it from inside:
docker compose exec executor python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/health').read().decode())"  # {"status":"ok","docker":true,...}
```

*You should see:* `{"status":"ok"}`; `/info` shows the expected `model_backend`; the
Executor reports `docker:true`. The UI is then at `http://<FLOATING-IP>:8080/ui/`.

**(e) One end-to-end smoke scan.**

```bash
# mock backend (milliseconds):
uv run scripts/golden_path.py --base-url http://localhost:8080
# service backend (minutes — a real clone + Semgrep + agents + verifier):
SCAN=$(curl -s -X POST localhost:8080/scans -H 'content-type: application/json' \
       -d '{"target_id":"vulpy"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["scan_id"])')
watch -n 2 "curl -s localhost:8080/scans/$SCAN | python3 -m json.tool | head -40"
```

*You should see:* the golden path prints per-check `[PASS]` lines ending in `Golden path:
GREEN`; or the live record walks
`queued → running → done` with a growing `pipeline` array (`ingest → sast → plan →
analyze → verify`). `status:"failed"` with a `message` means a dependency is missing —
read the message, it is written to be actionable (e.g. `executor unreachable at …`).

---

## 2. Deploy a new version

Run on the instance, from `~/6700-team-project/final-project`.

```bash
git fetch origin
git checkout main && git pull            # or: git checkout <branch> && git pull
docker compose up -d --build             # rebuilds the image (incl. the React UI) and restarts
docker compose ps                        # wait for both services "healthy"
curl -s http://localhost:8080/health     # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -c 'import sys,json;print(json.load(sys.stdin).get("git_commit"))'
```

*You should see:* both services `healthy`, `/health` ok, and `/info`'s build badge (or the
UI's bottom-left badge) showing the commit you just deployed. `docker compose up -d`
recreates only the containers whose image or config changed, so an unchanged Executor is
left running.

If you run the TLS front door, use the profile so Caddy comes up too:

```bash
make compose-up-tls                      # == docker compose --profile tls up -d --build
curl -s https://$ONO_DOMAIN/health       # {"status":"ok"}
```

For the socket-proxy hardened variant: `make compose-up-proxied` (brings up
`ono-docker-socket-proxy`, drops the Executor's root and raw socket — see
[executor-hardening.md](executor-hardening.md)).

---

## 3. Roll back to the previous version

The app is stateless in the default (in-memory) configuration, so a rollback is a
checkout of the last-good commit and a rebuild. Note the current commit first so you can
roll *forward* again.

```bash
git rev-parse --short HEAD               # write this down — the version you're leaving
git fetch origin
git checkout <last-good-commit-or-tag>   # e.g. the merge commit before the bad deploy
docker compose up -d --build
docker compose ps                        # both healthy
curl -s http://localhost:8080/health     # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -c 'import sys,json;print(json.load(sys.stdin).get("git_commit"))'
```

*You should see:* `/info` / the UI badge now showing the rolled-back commit, both services
healthy. An in-flight scan on the old container is lost on recreate (in-memory store);
that is expected. To return to the newest code: `git checkout main && git pull && docker
compose up -d --build`.

> There is no separate image registry in this project — the image is built from source on
> the box (`image: ono:prototype`), so "rollback" is always "check out the commit and
> rebuild", never "repoint a tag". If you need the exact old binary without git history,
> `docker image ls ono` shows locally cached builds, but a clean source checkout + rebuild
> is the supported path.

---

## 4. Back up

In the **default** configuration there is almost nothing to back up on purpose: scans and
findings live in process memory and cloned code is deleted when each scan ends. What is
durable and worth saving:

| What | Where | Why it matters |
|---|---|---|
| `.env` (secrets) | `final-project/.env` | `EXECUTOR_TOKEN`, auth secrets, OAuth client secret — **not** in git |
| Caddy certificates / ACME account | the `caddy_data` Docker volume | lose it and you re-issue certs and can hit Let's Encrypt rate limits |
| Durable scan store (only if `SCAN_STORE=sqlite`) | `<data_dir>/scans.sqlite3` — `data_dir` defaults to `.ono-data` (`DATA_DIR` in `.env`). Note: the default Compose app runs `read_only` with only a `/tmp` tmpfs, so to actually persist this you must mount a writable volume for `data_dir` first | scan history + the learning-loop substrate |
| Agent trajectories (only if `AGENT_TRAJECTORY_DIR` set) | that directory | observability / learning data |

```bash
cd ~/6700-team-project/final-project
STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p ~/ono-backups/$STAMP

# 1. secrets
cp .env ~/ono-backups/$STAMP/env.bak && chmod 600 ~/ono-backups/$STAMP/env.bak

# 2. the Caddy data volume (certs + ACME account) — only if you run the tls profile
docker run --rm -v final-project_caddy_data:/data -v ~/ono-backups/$STAMP:/out \
  alpine tar czf /out/caddy_data.tgz -C /data .

# 3. the durable store + trajectories, if you enabled them
cp -a <sqlite-db-path> ~/ono-backups/$STAMP/ 2>/dev/null || true
cp -a <trajectory-dir> ~/ono-backups/$STAMP/ 2>/dev/null || true

ls -lh ~/ono-backups/$STAMP
```

*You should see:* `env.bak` (mode `600`), a non-empty `caddy_data.tgz` if TLS is on, and
any store/trajectory files you configured. Store the backup off the instance (it contains
secrets). Confirm the volume name first with `docker volume ls | grep caddy` — Compose
prefixes it with the project directory name.

---

## 5. Restore

On a clean box (or after a rebuild), restore the durable pieces, then start the stack.

```bash
cd ~/6700-team-project/final-project
STAMP=<the-backup-you-want>

# 1. secrets
cp ~/ono-backups/$STAMP/env.bak .env && chmod 600 .env

# 2. Caddy data (only if you run tls) — recreate the named volume then unpack into it
docker volume create final-project_caddy_data
docker run --rm -v final-project_caddy_data:/data -v ~/ono-backups/$STAMP:/in \
  alpine sh -c "tar xzf /in/caddy_data.tgz -C /data"

# 3. durable store / trajectories back to their configured paths
cp -a ~/ono-backups/$STAMP/<sqlite-db> <sqlite-db-path> 2>/dev/null || true

docker compose up -d --build
docker compose ps
curl -s http://localhost:8080/health     # {"status":"ok"}
```

*You should see:* both services `healthy`; with TLS, `curl https://$ONO_DOMAIN/health`
succeeds with the restored certificate and **no** new ACME issuance in the Caddy logs
(`docker compose logs caddy | grep -i certificate`). If you did not restore `caddy_data`,
Caddy re-issues on first start — fine once, but watch the rate limit if you redeploy a lot.

---

## 6. Reboot / unshelve recovery

Jetstream2 instances are **shelved** when idle (0 SU) and **unshelved** to use them. An
unshelve is not a clean resume — plan for three things.

### 6a. The floating IP may be reassigned

An unshelve can detach the floating IP and land the instance on a new one (this is exactly
how `…219 → …115` happened). Recover:

```bash
# from your laptop — look up the current IP in Exosphere first, then:
ssh-keygen -R <old-ip>                    # clear the stale host key
ssh exouser@<new-ip>
```

Then, on the box, update anything that hard-codes the IP: `ONO_DOMAIN` in `.env` (if you
use IP-only TLS), the GitHub OAuth App callback URL (`https://<new-ip>/auth/github/callback`,
character-for-character), and the links teammates use. Re-check the security group still
allows inbound `8080` (and `80`/`443` under TLS).

### 6b. The BuildKit cache can be corrupted — the known gotcha

After an unshelve, `docker compose up -d --build` can fail or hang with BuildKit cache /
snapshot errors (corrupted snapshot layers from the interrupted disk state). This also
tends to coincide with the SSH/IP churn above, so the whole deploy looks broken. **Fix:**

```bash
docker builder prune -af                  # drop the entire BuildKit cache
docker compose build --no-cache           # rebuild the image from scratch
docker compose up -d
docker compose ps
```

*You should see:* a clean cold build (slower than usual — the dependency layer is rebuilt),
then both services `healthy`. This is the single most common post-unshelve failure; reach
for `docker builder prune -af` first rather than debugging individual layers.

### 6c. Bring the stack back and verify

```bash
cd ~/6700-team-project/final-project
docker compose up -d                      # restart:unless-stopped usually does this on boot
docker compose ps                         # both healthy
curl -s http://localhost:8080/health      # {"status":"ok"}
docker compose exec executor python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/health').read().decode())"   # {"status":"ok","docker":true,...}
# service backend only — the model must be back too:
systemctl is-active ollama && ollama list
```

*You should see:* both services `healthy`, the Executor reporting `docker:true`, and (on
the `service` backend) Ollama active with the model present. Run one golden-path scan
(section 1e) as the final confidence check before telling anyone the site is back.

---

## Troubleshooting quick reference

| Symptom | Likely cause | Fix |
|---|---|---|
| `/ui` returns 404 | the React UI was never built | run section 1a's `npm ci && npm run build`, or rebuild the image (its `frontend` stage does it) |
| `docker compose up` fails: `EXECUTOR_TOKEN must be set` | no token in `.env` | `echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env` |
| `ono-executor` `unhealthy`, `/health` says `docker:false` | daemon/socket not reachable | check `docker ps` works on the host; `docker compose restart executor` |
| scans fail: `executor unreachable at …` | Executor down or wrong `EXECUTOR_URL` | `docker compose ps`; under Compose `EXECUTOR_URL=http://executor:8081` is already set |
| `service` scans fail: `connection refused` to the model | Ollama bound to loopback only | set `OLLAMA_HOST=0.0.0.0`, restart Ollama (section 1b) |
| build fails/hangs after an unshelve | corrupted BuildKit cache | `docker builder prune -af` then `docker compose build --no-cache` (section 6b) |
| `ssh` host-key changed | IP reassigned to a new VM | confirm in Exosphere; `ssh-keygen -R <old-ip>`; reconnect (section 6a) |

Logs for any of the above: `docker compose logs -f app` (or `executor`, `caddy`); Ctrl-C
to stop following.
