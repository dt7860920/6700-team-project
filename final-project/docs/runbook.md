# Operations runbook

Every routine task on the ONO deployment, as the exact commands plus **what you should
see when it worked**. A teammate who has never run ONO should be able to follow this
top to bottom. It assumes the team's Jetstream2 instance (Ubuntu, Docker + the Compose
plugin) and the repository at `~/6700-team-project/final-project`.

> **Where things run.** A plain `docker compose up -d` brings up `ono-app` (the API + UI,
> container A), `ono-executor` (the privileged sandbox Executor, container C), and
> `ono-caddy` (TLS front door, container E) — **TLS is the default now, not an opt-in
> profile.** The socket-proxy override adds `ono-docker-socket-proxy`. **The only
> externally reachable ports are Caddy's `:80` and `:443`;** the app's `:8080` is published
> to `127.0.0.1` only (loopback, for in-box health checks) and Caddy reaches it over the
> Compose network as `app:8080`. The Executor has no `ports:` and lives on an
> `internal: true` network; the model server (Ollama `:11434`) listens on the host and is
> reached over `host.docker.internal` but is kept out of the security group;
> Prometheus/Grafana, when enabled, bind to the host's loopback only. Nothing but 80/443 is
> exposed. The app persists its SQLite scan store (`SCAN_STORE=sqlite`, the default) to the
> named `ono_data` volume mounted at `/data`, so scans survive `docker compose down && up`.

| Fact | Value |
|---|---|
| Host user | `exouser` |
| Floating IP | `149.165.155.0` (was `149.165.155.0`; look it up in [Exosphere](https://jetstream2.exosphere.app) if it changed again) |
| Repo path | `~/6700-team-project/final-project` |
| Live UI | `https://149.165.155.0.sslip.io/ui/` (Caddy TLS with a publicly-trusted Let's Encrypt cert for the sslip.io name — no browser warning) |

> **Browser-trusted HTTPS on a bare IP.** A self-signed cert (`ONO_TLS_MODE=internal`)
> is rejected by modern browsers on a raw IP (no `serverAuth` cert they will accept over
> TLS 1.3). To get a real, warning-free Let's Encrypt cert without owning a DNS name, use
> the IP's sslip.io hostname, which resolves to the IP: set in `.env`
> `ONO_DOMAIN=149.165.155.0.sslip.io` and `ONO_TLS_MODE=<your-acme-email>`, then
> `docker compose up -d`. Caddy completes the ACME challenge on port 80/443 and serves a
> publicly-trusted cert. The app is then at **https://149.165.155.0.sslip.io/**. SSH still
> uses the bare IP.
| Default backend on the instance | `MODEL_BACKEND=service`, Ollama serving `qwen2.5-coder:14b` (the committed `.env.example.service` ships `:7b` as a lighter default; the instance's `.env` sets `MODEL_NAME=qwen2.5-coder:14b` on its A100 — swapping the model is a one-line `.env` change) |

> **Verified on the live instance (2026-12-01).** The Jetstream2 instance runs this
> revision over HTTPS (Caddy on 80/443, app bound to loopback) with the durable
> `ono_data` SQLite volume. Backup, restore, and a full `sudo reboot` recovery were
> all run on the box; their real results are recorded below (sections 4, 5, 6d).

Connect from your laptop:

```bash
ssh exouser@149.165.155.0
cd ~/6700-team-project/final-project
```

> If `ssh` prints `REMOTE HOST IDENTIFICATION HAS CHANGED`, the IP was reassigned to a
> different VM (common after an unshelve — see **Reboot / unshelve recovery**). Confirm
> the instance and its IP in Exosphere, then `ssh-keygen -R 149.165.155.0` and reconnect.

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

**(b) Configure the environment.** One make target writes `.env` and a fresh, random
`EXECUTOR_TOKEN` (the Executor refuses to start without one). Pick the profile:

```bash
make init             # .env.example.production (mock backend) + a random EXECUTOR_TOKEN
# OR, for the real model on the instance:
make init-service     # .env.example.service (MODEL_BACKEND=service) + a random EXECUTOR_TOKEN
```

`make init` refuses to clobber an existing `.env`. To do it by hand instead:

```bash
cp .env.example.production .env                          # or .env.example.service
echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env    # REQUIRED
```

Both profiles ship `SCAN_STORE=sqlite` + `DATA_DIR=/data` (durable store on the `ono_data`
volume) and `MODEL_BACKEND` as above. TLS is on by default (section (c)); for a real DNS
name set `ONO_DOMAIN` and `ONO_TLS_MODE=<your-acme-email>` in `.env` for a public cert.

For the `service` backend, make sure the host Ollama listens beyond loopback so the
container can reach it (the container's own `localhost` is itself):

```bash
sudo systemctl edit ollama                # add: Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
ollama list                               # qwen2.5-coder:7b must be present
```

Keep port `11434` **closed** in the Jetstream security group — `host.docker.internal`
reaches it inside the box, nothing outside needs to.

**(c) Start the stack (TLS by default).**

```bash
docker compose up -d --build
docker compose ps
```

*You should see:* `ono-app`, `ono-executor` and `ono-caddy` listed and, after
`start_period`, `State: running (healthy)`. Caddy publishes 80/443; the app's `:8080` is on
`127.0.0.1` only. If `ono-executor` is `unhealthy`, its `/health` reports `docker:false` —
the socket mount or the daemon is the problem (see troubleshooting). `ono-app` waits for the
Executor to be healthy before it starts (`depends_on: condition: service_healthy`).

For plain HTTP during local dev (no Caddy), start only the two core services:

```bash
docker compose up -d --build app executor        # app on 127.0.0.1:8080, no TLS
ONO_APP_BIND=0.0.0.0 docker compose up -d app executor   # ... reachable off-box
```

**(d) Confirm it is alive.**

```bash
# Via Caddy (the public path). Bare IP uses Caddy's internal CA, so -k skips the warning:
curl -sk https://localhost/health                          # {"status":"ok"}
# The app directly on loopback (in-box only; it is not on the public interface):
curl -s http://localhost:8080/health                       # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -m json.tool  # model_backend etc., no secrets
# the Executor has no published port and the image has no curl, so check it from inside:
docker compose exec executor python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/health').read().decode())"  # {"status":"ok","docker":true,...}
```

*You should see:* `{"status":"ok"}` from both the Caddy and the loopback probe; `/info`
shows the expected `model_backend`; the Executor reports `docker:true`. The UI is then at
`https://<FLOATING-IP>/ui/`.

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

There are two supported paths. **Prefer the registry path** (deploy the exact bytes CI built
and smoke-tested), and fall back to build-from-source when you need to.

### 2a. Registry path (recommended): release → pull by digest → deploy

CI publishes the image to **GitHub Container Registry** on a version tag (`.github/workflows/ci.yml`,
the `ono-release` job): it builds, pushes `ghcr.io/<owner>/ono:<git-sha>` **and** `:<tag>`, then
pulls the image *back by digest* and smoke-tests `/health` before the build is trusted.

```bash
# (on your laptop) cut a release: tag the commit and push the tag; CI does the rest.
cd ~/6700-team-project && git tag v0.2.0 && git push origin v0.2.0
```

Then on the instance, from `~/6700-team-project/final-project`, deploy a published image with
`scripts/deploy.sh`. It pulls the ref, resolves its immutable **digest**, tags it locally as
`ono:prototype` (what `compose.yml` runs), starts the stack with `--no-build`, health-checks
`/health`, and appends the digest + git sha to `deploy.log`:

```bash
# by commit SHA (any pushed build):
scripts/deploy.sh ghcr.io/<owner>/ono:<git-sha>
# by digest (reproducible; what deploy.log records and what you roll back to):
scripts/deploy.sh ghcr.io/<owner>/ono@sha256:<digest>
```

> `scripts/deploy.sh` needs the instance logged in to GHCR for a private package
> (`echo <PAT> | docker login ghcr.io -u <user> --password-stdin`); public packages pull
> without login. Caddy and the Executor use the same `ono:prototype` tag, so one deploy moves
> the whole stack. The default health probe is `http://localhost:8080/health` (the app's
> loopback publish); set `ONO_HEALTH_URL` to override.

*You should see:* `deploy: OK - healthy; recorded in deploy.log`, then `docker compose ps`
shows all three services healthy and `/info` reports the commit you deployed.

### 2b. Build-from-source path (no registry access / local hotfix)

```bash
git fetch origin
git checkout main && git pull            # or: git checkout <branch> && git pull
docker compose up -d --build             # rebuilds the image (incl. the React UI) and restarts
docker compose ps                        # wait for app + executor + caddy "healthy"
curl -s http://localhost:8080/health     # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -c 'import sys,json;print(json.load(sys.stdin).get("git_commit"))'
```

*You should see:* all three services `healthy`, `/health` ok, and `/info`'s build badge (or
the UI's bottom-left badge) showing the commit you just deployed. `docker compose up -d`
recreates only the containers whose image or config changed, so an unchanged Executor is left
running. TLS is on by default — Caddy comes up with the stack, no profile needed; confirm the
public path with `curl -sk https://$ONO_DOMAIN/health` (or `https://<IP>/health` for a bare IP).

For the socket-proxy hardened variant: `make compose-up-proxied` (brings up
`ono-docker-socket-proxy`, drops the Executor's root and raw socket — see
[executor-hardening.md](executor-hardening.md)).

---

## 3. Roll back to the previous version

Rolling back is the **same `scripts/deploy.sh` command with the previous digest** — the one
`deploy.log` recorded the last time a good build was deployed (section 2a). This repoints the
`ono:prototype` tag at the old image and restarts, no rebuild:

```bash
tail -n 5 deploy.log                      # find the last DEPLOYED line's digest=...
scripts/deploy.sh ghcr.io/<owner>/ono@sha256:<previous-digest>
docker compose ps                         # app + executor + caddy healthy
curl -s http://localhost:8080/health      # {"status":"ok"}
curl -s http://localhost:8080/info | python3 -c 'import sys,json;print(json.load(sys.stdin).get("git_commit"))'
```

If you deployed from source (section 2b) rather than from the registry, roll back by checking
out the last-good commit and rebuilding instead:

```bash
git rev-parse --short HEAD                # write this down — the version you're leaving
git fetch origin
git checkout <last-good-commit-or-tag>    # e.g. the merge commit before the bad deploy
docker compose up -d --build
```

*You should see:* `/info` / the UI badge now showing the rolled-back commit, all three
services healthy. **The scan store is durable now** (`SCAN_STORE=sqlite` on the `ono_data`
volume), so completed scans survive the rollback; only a scan that was *in flight* when the
container was recreated is lost (its worker thread and tmpfs workspace are gone). To return to
the newest build: `scripts/deploy.sh ghcr.io/<owner>/ono:<newer-sha>` (or `git checkout main
&& git pull && docker compose up -d --build`).

---

## 4. Back up

The scan store is **durable by default** now (`SCAN_STORE=sqlite` on the `ono_data` volume at
`/data`), so it is the main thing to back up, alongside the secrets and the Caddy certs:

| What | Where | Why it matters |
|---|---|---|
| Durable scan store | `ono_data` volume → `/data/scans.sqlite3` (+ `knowledge.sqlite3` if learning is on) | scan history + the learning-loop substrate |
| `.env` (secrets) | `final-project/.env` | `EXECUTOR_TOKEN`, auth secrets, OAuth client secret — **not** in git |
| Caddy certificates / ACME account | the `caddy_data` Docker volume | lose it and (for a public cert) you re-issue and can hit Let's Encrypt rate limits |
| Agent trajectories (only if `AGENT_TRAJECTORY_DIR` set) | that directory | observability / learning data |

**Back up the SQLite store with the online `.backup` API, never `cp`** — copying a live
database file can capture a torn write or miss the `-wal`/`-shm` sidecars and produce a corrupt
copy. `scripts/backup.sh` does the transactionally-consistent snapshot, runs an integrity
check, and prints the `scp` line to copy it off the box. The store lives in the `ono_data`
Docker volume, so point `ONO_DB` at that volume's host mount (the script then reads the live
file directly — the online `.backup` is safe while the app is running):

```bash
cd ~/6700-team-project/final-project
db="$(docker volume inspect -f '{{.Mountpoint}}' final-project_ono_data)/scans.sqlite3"
sudo ONO_DB="$db" scripts/backup.sh ~/ono-backups       # writes scans-<ts>.sqlite3 + integrity check
```

Alternatively, run the backup inside the app container (the image now ships the `sqlite3` CLI),
then copy it out:

```bash
ts=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec app sqlite3 /data/scans.sqlite3 ".backup '/data/scans-$ts.sqlite3'"
docker compose cp app:/data/scans-$ts.sqlite3 ~/ono-backups/      # copy off the container
```

And the secrets + Caddy certs:

```bash
STAMP=$(date +%Y%m%d-%H%M%S); mkdir -p ~/ono-backups/$STAMP
cp .env ~/ono-backups/$STAMP/env.bak && chmod 600 ~/ono-backups/$STAMP/env.bak
docker run --rm -v final-project_caddy_data:/data -v ~/ono-backups/$STAMP:/out \
  alpine tar czf /out/caddy_data.tgz -C /data .
ls -lh ~/ono-backups ~/ono-backups/$STAMP
```

*You should see:* `backup: OK (<size>)` from `scripts/backup.sh` plus a `scp` suggestion;
`env.bak` (mode `600`); a non-empty `caddy_data.tgz`. **Copy the backup OFF the instance** (it
contains secrets and scan data). Confirm the volume names with `docker volume ls | grep -E
'ono_data|caddy'` — Compose prefixes them with the project directory name (`final-project_`).

---

## 5. Restore

Stop the app first so nothing writes mid-restore, restore the durable pieces, then start again.
`scripts/restore.sh` uses SQLite's `.restore` (integrity-checks the backup, moves the current DB
aside to `<db>.pre-restore-<ts>` so the restore is itself undoable):

```bash
cd ~/6700-team-project/final-project
docker compose stop app                                  # stop writers; keep the volume

# 1. the scan store — restore into the ono_data volume's host mount
db="$(docker volume inspect -f '{{.Mountpoint}}' final-project_ono_data)/scans.sqlite3"
sudo ONO_DB="$db" scripts/restore.sh ~/ono-backups/scans-<ts>.sqlite3

# 2. secrets (if restoring onto a clean box)
cp ~/ono-backups/<STAMP>/env.bak .env && chmod 600 .env

# 3. Caddy data (optional) — recreate the named volume then unpack into it
docker volume create final-project_caddy_data
docker run --rm -v final-project_caddy_data:/data -v ~/ono-backups/<STAMP>:/in \
  alpine sh -c "tar xzf /in/caddy_data.tgz -C /data"

docker compose up -d
docker compose ps
curl -s http://localhost:8080/health     # {"status":"ok"}
```

*You should see:* `restore: OK` from the script, all three services `healthy`, and the
restored scans visible again via the API/UI. With TLS, `curl -sk https://$ONO_DOMAIN/health`
(or `https://<IP>/health`) succeeds and, if you restored `caddy_data`, the Caddy logs show
**no** new certificate issuance (`docker compose logs caddy | grep -i certificate`). If you did
not restore `caddy_data`, Caddy re-signs on first start (instant for the internal CA; for a
public cert, fine once but watch the rate limit if you redeploy a lot).

**Actual observed result (2026-12-01).** On the instance: the backup ran via SQLite's
online `.backup` (`PRAGMA integrity_check` → `ok`, 24K file copied to `~/ono-backups`),
then `docker compose stop app`, a `.restore` into the `ono_data` volume, and
`docker compose up -d` brought `ono-app`, `ono-executor`, `ono-caddy` back `healthy`
with `GET /health` → `{"status":"ok"}`. Restore verified end to end.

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
character-for-character), and the links teammates use. Re-check the security group allows
inbound `80`/`443` (Caddy, the public surface); `8080` no longer needs to be open externally —
it is bound to `127.0.0.1` and reached only in-box or via Caddy.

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

### 6d. Plain reboot (`sudo reboot`) — what comes back on its own

A clean reboot (not an unshelve) is the simple case: `restart: unless-stopped` on every
service means Docker starts the stack again when the daemon comes up, and the **named volumes
persist across the reboot**, so the durable scan store (`ono_data`) and the Caddy certs
(`caddy_data`) survive. The model server (Ollama) comes back via its own systemd unit.

**Exact command (run on the instance):**

```bash
sudo reboot
# wait ~30-60s, reconnect, then verify WITHOUT touching docker compose:
ssh exouser@<ip>
cd ~/6700-team-project/final-project
docker compose ps                         # app + executor + caddy, all "healthy"
curl -s http://localhost:8080/health      # {"status":"ok"}   (app on loopback)
curl -sk https://localhost/health         # {"status":"ok"}   (through Caddy)
docker compose exec executor python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/health').read().decode())"
systemctl is-active docker ollama         # both: active
# confirm the store persisted (a scan from before the reboot is still there):
curl -s http://localhost:8080/scans | python3 -c 'import sys,json;d=json.load(sys.stdin);print("scans retained:",len(d))'
```

**Expected result (template — what *should* happen):**

| Check | Expected |
|---|---|
| `docker compose ps` | `ono-app`, `ono-executor`, `ono-caddy` all `running (healthy)` with no manual `up` |
| `GET /health` (loopback + via Caddy) | `{"status":"ok"}` on both |
| Executor `/health` | `{"status":"ok","docker":true,...}` |
| `systemctl is-active docker ollama` | `active` / `active` |
| Durable store | scans created before the reboot are still listed (SQLite on `ono_data` persisted) |
| Published ports | still only 80/443 externally (`sudo ss -ltnp | grep -E ':(80|443|8080)'` → 80/443 on `0.0.0.0`, 8080 on `127.0.0.1`) |

**Actual observed result (2026-12-01, on the Jetstream2 instance):** after `sudo reboot`
and reconnecting, `docker compose ps` showed all three containers back up **without any
manual `docker compose up`** — `ono-app Up 21 seconds (healthy)` on `127.0.0.1:8080`,
`ono-caddy Up 21 seconds` on `0.0.0.0:80/443`, `ono-executor Up 21 seconds (healthy)` —
and `curl -s http://localhost:8080/health` returned `{"status":"ok"}`. Docker is enabled
on boot (`systemctl enable docker`), so `restart: unless-stopped` brings the full stack,
Caddy included, back on its own. (Known caveat:
if the stack was last started with the plain-HTTP dev command `docker compose up -d app
executor`, Caddy was never created and will not come back on reboot — start the full stack with
`docker compose up -d` so `ono-caddy` exists and `restart: unless-stopped` applies to it too.)

---

## Troubleshooting quick reference

| Symptom | Likely cause | Fix |
|---|---|---|
| `/ui` returns 404 | the React UI was never built | run section 1a's `npm ci && npm run build`, or rebuild the image (its `frontend` stage does it) |
| `docker compose up` fails: `EXECUTOR_TOKEN must be set` | no token in `.env` | `make init` (fresh clone) or `echo "EXECUTOR_TOKEN=$(openssl rand -hex 32)" >> .env` |
| `ono-caddy` won't start / `:443` already in use | another listener on 80/443, or wrong `ONO_DOMAIN` | free the port, or for plain-HTTP dev run `docker compose up -d app executor` (no Caddy) |
| HTTPS shows a certificate warning | bare-IP deployment uses Caddy's internal CA (self-signed) | expected — accept once, `curl -k`, or set a real `ONO_DOMAIN` + `ONO_TLS_MODE=<email>` for a public cert |
| `ono-executor` `unhealthy`, `/health` says `docker:false` | daemon/socket not reachable | check `docker ps` works on the host; `docker compose restart executor` |
| scans fail: `executor unreachable at …` | Executor down or wrong `EXECUTOR_URL` | `docker compose ps`; under Compose `EXECUTOR_URL=http://executor:8081` is already set |
| `service` scans fail: `connection refused` to the model | Ollama bound to loopback only | set `OLLAMA_HOST=0.0.0.0`, restart Ollama (section 1b) |
| build fails/hangs after an unshelve | corrupted BuildKit cache | `docker builder prune -af` then `docker compose build --no-cache` (section 6b) |
| `ssh` host-key changed | IP reassigned to a new VM | confirm in Exosphere; `ssh-keygen -R <old-ip>`; reconnect (section 6a) |

Logs for any of the above: `docker compose logs -f app` (or `executor`, `caddy`); Ctrl-C
to stop following.
