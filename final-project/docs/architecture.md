# Architecture

Two views of ONO **as actually built**, both rendered with Mermaid (GitHub renders these
inline). The [Deliverable 2 write-up](deliverable2.md) has the earlier process / execution
/ state tables; this page is the current system, with the real control flow, the two
stores, and every timeout labelled where it sits.

> **Scope note.** ONO scans code *snapshots*, not live sites. The analyst and prover agents
> run one frozen `qwen2.5-coder:14b`; the deterministic verifier, the orchestrator, the SAST
> shortlist, the threat map and the SCA are plain code. Everything that runs untrusted
> target code does so inside a jailed, network-less Docker container spawned by the
> Executor. Only the app port (`:8080`) is ever published.

---

## (a) Solution architecture — process, execution, and state

The request path from the browser through the analysis pipeline to the two stores, with
the timeout that bounds each stage. Green is the only internet-facing surface; red is where
untrusted code runs.

```mermaid
flowchart TB
    USER["Analyst / user<br/>(browser)"]

    subgraph EDGE["Edge (public)"]
        CADDY["Caddy — HTTPS 80/443<br/>TLS · HSTS · security headers<br/>(opt-in tls profile)"]
    end

    subgraph APP["FastAPI app (:8080) — one process"]
        API["API + Gradio/React UI<br/>/scans /findings /targets /docs /ui"]
        GATE{"Allowlist / source gate<br/>known target_id or public GitHub repo?"}
        LIM["Per-IP rate limit + auth<br/>(POST /scans, /sources/check)"]
        POOL["Background worker pool<br/>MAX_ACTIVE_SCANS threads · MAX_QUEUED_SCANS queued"]
    end

    subgraph PIPE["Analysis pipeline (per scan, service backend)"]
        PRE["preflight<br/>Executor /health + model /models reachable"]
        ING["1 · ingest<br/>shallow clone, strip .git<br/>⏱ CLONE_TIMEOUT_S=120s · ≤ MAX_CLONE_MB=200"]
        SAST["2 · SAST shortlist<br/>Semgrep → Candidate queue (regex fallback)<br/>capped at MAX_CANDIDATES=20"]
        TMAP["3 · threat map (plan stage)<br/>entry points + 1-hop taint, re-ranks queue<br/>deterministic · ⏱ threat_map_timeout_s"]
        ANALYZE["4 · analyze — planner + analyst agents<br/>bounded ReAct over jail read-tools<br/>⏱ AGENT_CANDIDATE_TIMEOUT_S=300s/candidate · ANALYST_MAX_STEPS=8"]
        VERIFY["5 · verify — graded verifier (plain code)<br/>prover PoC → rung 3 · fixer patch + tests → rung 4<br/>⏱ MAX_VERIFIER_RETRIES=3 self-correction"]
    end

    SCA["SCA — declared deps vs OSV.dev<br/>CVE/GHSA + malicious (MAL-), KEV/EPSS priority<br/>folded into results · never raises"]
    MODEL["Model server (Ollama, host)<br/>qwen2.5-coder:14b · internal only"]

    subgraph JAIL["🔒 Executor-spawned jail (per scan) — network_mode=none"]
        SBX["read-only PoC + patch + tests<br/>⏱ SANDBOX_CMD_TIMEOUT_S=300s/run · TTL 1800s"]
        DEPS["ephemeral dep-builder (has network for pip)<br/>installs declared deps → shipped read-only into jail<br/>⏱ SANDBOX_DEPS_TIMEOUT_S=300s · ≤ SANDBOX_DEPS_MAX_MB=256"]
    end

    STORE[("Scan store<br/>InMemory (default) or SqliteScanStore<br/>scans + findings, live records")]
    OSV["osv.dev<br/>(batched HTTPS query)"]

    USER -->|HTTPS 443| CADDY -->|proxy| API
    USER -.->|plain HTTP :8080 if no TLS| API
    API --> LIM --> GATE
    GATE -->|"✗ unknown id → 403 · bad repo → 422"| REJECT["error, nothing runs"]
    GATE -->|"✓"| POOL --> PRE --> ING --> SAST --> TMAP --> ANALYZE --> VERIFY --> STORE
    ANALYZE -. inference .-> MODEL
    VERIFY -. inference (prover/fixer) .-> MODEL
    ANALYZE -. read-only tools .-> SBX
    VERIFY -. run PoC / apply patch / tests .-> SBX
    DEPS -.->|read-only /deps| SBX
    SAST --> SCA -. batched .-> OSV
    SCA --> STORE
    STORE --> API

    classDef edge fill:#e9f9ee,stroke:#1e7f44;
    classDef danger fill:#ffe9e9,stroke:#c0392b;
    classDef model fill:#eef2ff,stroke:#4f46e5;
    class CADDY edge;
    class JAIL,SBX,DEPS danger;
    class MODEL,OSV model;
```

**Process (the use lifecycle).** A user submits an *authorized* target — an allowlisted
practice app / snippet, or a public GitHub repo URL they attest to. The gate rejects
anything else (`403`/`422`) before any work runs. The scan is accepted (`202`), runs on a
background worker, and the UI **polls** the live record (`queued → running → done|failed`)
so the browser never holds a long request. The user reviews findings as cards and
accepts/rejects.

**Execution.** Only on `MODEL_BACKEND=service` does the full pipeline run; `mock` returns
deterministic representative findings in milliseconds. The analyst reads target code *only*
through the jail, and the verifier is the honesty gate: a finding it proves reachable is
rung 3, one whose fix also applies+passes tests is rung 4 (`verified=true`); one it cannot
prove keeps its analyst rung (≤ 2) with `verified=false` and a record of which check
stopped it. It is never silently dropped or falsely marked verified.

**State.** Scans and findings are the only persisted artifacts. By default they live in the
in-process `InMemoryScanStore` (bounded by cap + TTL, issue #115) and vanish on restart;
`SCAN_STORE=sqlite` swaps in the durable single-file `SqliteScanStore`. Cloned code is
written to a per-scan workspace and deleted when the scan ends. Secrets live only in `.env`
(`SecretStr`, never logged or returned by `/info`). TLS certificates live in the
`caddy_data` volume.

---

## (b) Technical architecture — containers, Compose, and the trust boundary

The same system as **deployed**: Compose services, which networks they sit on, where the
one privilege (the Docker socket) is, and what is published.

```mermaid
flowchart TB
    USER["Users (browser)"]
    OSV["osv.dev (HTTPS)"]
    OLLAMA["Ollama :11434<br/>host service · qwen2.5-coder:14b<br/>reached via host.docker.internal<br/>NOT in the security group"]

    subgraph HOST["🖥️ One Jetstream2 instance — security group allows :8080 (and 80/443 with TLS)"]

        subgraph DEFNET["Compose network: default"]
            CADDY["ono-caddy (opt-in, --profile tls)<br/>publishes :80 / :443 · TLS + HSTS<br/>cap_drop ALL except NET_BIND_SERVICE"]
            APP["ono-app<br/>FastAPI + UI · publishes :8080<br/>(ONO_APP_BIND=127.0.0.1 behind Caddy)<br/>read_only rootfs · cap_drop ALL · non-root"]
            PROM["ono-prometheus (opt-in --profile observability)<br/>scrapes app /metrics every 15s<br/>:9090 bound to 127.0.0.1"]
            GRAF["ono-grafana (opt-in)<br/>:3000 bound to 127.0.0.1"]
        end

        subgraph INTNET["Compose network: internal (internal: true — NO route out)"]
            EXEC["ono-executor<br/>PRIVILEGED — mounts /var/run/docker.sock (= root on host)<br/>no ports: · bearer-token auth · tiny + audited<br/>runs nothing untrusted itself"]
        end

        subgraph APINET["docker-api (internal) — only with the socket-proxy override"]
            PROXY["ono-docker-socket-proxy<br/>HAProxy allow-list: containers/exec/images/start<br/>socket mounted read-only HERE only → Executor drops root"]
        end

        SOCK["/var/run/docker.sock"]

        subgraph JAILS["Executor-spawned containers (ephemeral, per scan)"]
            JAIL["🔒 target jail<br/>network_mode=none · read_only · cap_drop ALL<br/>no-new-privileges · hardened seccomp · uid 10001/10002<br/>mem/cpu/pids caps · no volumes · never the socket"]
            BLD["dep-builder (ephemeral)<br/>jail in every way EXCEPT a bridge network for pip<br/>output validated + shipped read-only into the jail"]
        end

        VOLS[("Volumes<br/>caddy_data (certs/ACME) · caddy_config<br/>prometheus-data · grafana-data<br/>+ optional SQLite store / trajectory dir")]
    end

    USER -->|HTTPS 443| CADDY -->|proxy| APP
    USER -.->|:8080 if no TLS| APP
    APP -->|"bearer, internal net"| EXEC
    APP -. OpenAI-compatible HTTP .-> OLLAMA
    APP -. batched SCA .-> OSV
    EXEC -->|docker API| SOCK
    EXEC -. "with override: via" .-> PROXY -->|read-only| SOCK
    SOCK --> JAIL
    SOCK --> BLD
    BLD -. "pip index (bridge net)" .-> OSV
    PROM -.scrape.-> APP
    GRAF -.-> PROM
    CADDY --- VOLS

    classDef danger fill:#ffe9e9,stroke:#c0392b;
    classDef edge fill:#e9f9ee,stroke:#1e7f44;
    class EXEC,JAIL,BLD,SOCK danger;
    class CADDY edge;
```

**Reading it.** `ono-app` is the only service with a published port. `ono-executor` holds
the one privilege in the stack — the host Docker socket, equivalent to root on the host —
so it sits alone on an `internal: true` network with **no `ports:`**, is reachable only by
`ono-app`, authenticates every call with a bearer token, and runs nothing untrusted itself.
The untrusted code runs in the jails it spawns: `network_mode=none`, read-only rootfs, all
capabilities dropped, hardened seccomp, non-root, and never the socket. The **dependency
builder** is the one container with a network (so `pip` can fetch the target's declared
packages); its output is size-capped, archive-validated, and shipped *read-only* into the
network-less jail, so the inmate can import the packages but not modify them.

**Optional profiles.** `--profile tls` adds Caddy (80/443, the app binds to loopback);
`--profile observability` adds Prometheus + Grafana (both bound to `127.0.0.1` — in-box or
over an SSH tunnel). The socket-proxy override (`make compose-up-proxied`) inserts
`ono-docker-socket-proxy` so the Executor loses the raw socket and its root. **None of
these widen the published surface:** it stays `:8080` (plus 80/443 under TLS).

### Where the time limits sit

| Stage / component | Limit | Setting |
|---|---|---|
| ingest (shallow clone) | 120 s wall-clock, ≤ 200 MB snapshot | `CLONE_TIMEOUT_S`, `MAX_CLONE_MB` |
| SAST | candidate queue capped | `MAX_CANDIDATES=20` |
| threat map (plan stage) | best-effort deadline; never costs the scan | `threat_map_timeout_s` |
| analyze (per candidate) | 300 s wall-clock; ≤ 8 model calls | `AGENT_CANDIDATE_TIMEOUT_S`, `ANALYST_MAX_STEPS` |
| scan-wide model calls | hard counter `MAX_CANDIDATES × (ANALYST_MAX_STEPS + 1 + planner)` | enforced in the orchestrator |
| verify self-correction | ≤ 3 prover/fixer retries, then "unproven" | `MAX_VERIFIER_RETRIES` |
| any `run()` / `run_tests()` in a jail | 300 s hard kill | `SANDBOX_CMD_TIMEOUT_S` |
| dependency build | 300 s, ≤ 256 MB installed | `SANDBOX_DEPS_TIMEOUT_S`, `SANDBOX_DEPS_MAX_MB` |
| jail lifetime | force-removed after 1800 s (sweeper) | `SANDBOX_TTL_S` |
| scan concurrency / backlog | 2 active, 8 queued, then `429` | `MAX_ACTIVE_SCANS`, `MAX_QUEUED_SCANS` |

Defaults shown; all are config, validated at startup. See the README's configuration table
for the full list and valid ranges.
