# Running more than one replica: what would break, and why

ONO deploys today as a **single app process** (one `ono-app` container) with a single
`ono-executor` beside it. That is deliberate and, for the current design, correct. This
note describes — it does **not** implement — what would go wrong if we put two copies of
the app behind one load-balanced address (a Kubernetes `Deployment` with `replicas: 2`, or
two Compose stacks behind a shared proxy), and how the state would have to move out of the
process first. The short version: ONO keeps almost all of its running state *inside the
app process*, so a second replica does not share that state — it forks it.

## What is in-process today

**1. The scan store.** By default scans and findings live in the `InMemoryScanStore` — three
dicts in the app process's memory (bounded by cap + TTL). A scan started on replica A
creates a record only A can see. A user who submits a scan (hits A), then polls
`GET /scans/{id}` and is routed to **B**, gets a `404` for a scan that is running fine on A.
The UI's whole submit-then-poll loop breaks the moment polling lands on a different replica
than the one that owns the scan. Findings reads (`GET /findings/{id}`) have the same
problem. `SqliteScanStore` is durable but is a **single file local to one container** — two
replicas each open their own file, so it shares nothing across them either.

**2. The job queue and worker pool.** Each process runs its own background worker pool
(`MAX_ACTIVE_SCANS` threads) and its own bounded queue (`MAX_QUEUED_SCANS`). With two
replicas the effective concurrency and backlog **double unpredictably** — the box's real
limits (model sessions, sandboxes, memory) are sized for one pool, not two, and the `429`
"busy" backpressure is computed per-process, so the cluster can accept 2× what the hardware
can serve. There is no cross-replica notion of "how many scans are running right now".

**3. The per-scan sandbox lifecycle.** A scan holds one jailed Docker container for its
lifetime, opened and torn down by the *orchestrator running inside that app process* (via
the Executor). That lifecycle is request-scoped and in-process: the Python context manager
that owns the sandbox lives on the worker thread that started the scan. A second app replica
has no handle to a sandbox the first replica opened; it cannot reset it, read through it, or
tear it down. If a replica dies mid-scan, only the Executor's TTL sweeper cleans up — the
other replica cannot adopt the orphaned work.

**4. The per-IP rate limiter.** The limiter is an in-process token bucket (`auth.py`), and
`auth.md` already flags this: with N replicas each enforces the limit independently, so a
client gets N× the budget, and a restart resets the counters. It is exact for exactly one
container.

**5. Smaller per-process state.** The Prometheus registry is per-process (two replicas emit
two independent metric streams that a scrape must aggregate, and gauges like
`ono_active_scans` are per-replica); the OAuth `state`-cookie flow is fine across replicas
only because the session cookie is **stateless** (HMAC-signed, no server session store) —
that part already scales; the build-info badge is per-process and cosmetic.

## How you would move the state out of the process

The codebase is built with these seams in mind — the point is that each piece of state
needs an **external, shared** home before a second replica is safe.

- **Scan store → a shared database.** Replace the in-process store with one every replica
  talks to. `store.py` already defines a `ScanStore` protocol with two implementations
  (`InMemoryScanStore`, `SqliteScanStore`); a `PostgresScanStore` behind the same protocol
  is the intended upgrade — the plan calls the store "the seam for the internal findings
  database". With scans in Postgres, any replica can serve `GET /scans/{id}` regardless of
  which one started it, and the live-record updates (`update_scan`) become row updates with
  proper concurrency (optimistic version / `SELECT … FOR UPDATE`) instead of a dict mutation
  under a thread lock.

- **Job queue → a shared queue + workers.** Move scan admission and execution off the
  in-process thread pool onto a shared broker (Redis/RQ, Celery, or a DB-backed queue):
  the API enqueues a job, a pool of **worker pods** (separate from the API pods) pulls work,
  and concurrency/backpressure (`MAX_ACTIVE_SCANS`, the `429`) is enforced against the
  *cluster* total, not per-process. This also lets the API scale independently of the heavy
  scan work.

- **Sandboxes → externalized, not tied to the requesting process.** The Executor is already
  a *separate service* reached over the network with a token — that is most of the way
  there. What remains is making sandbox ownership **addressable** rather than held in a
  worker thread's local context: the owning record (which worker/pod drives which
  `scan_id`'s jail) goes in the shared store, so a worker pod can attach to or tear down a
  sandbox it did not open, and a crashed worker's sandboxes are reclaimed by another (not
  only by the TTL sweeper). The jails themselves already carry `ono.scan_id` labels, which
  is the hook for this.

- **Rate limiter → a shared store.** Swap the in-process token bucket for a Redis-backed
  limiter so the per-IP budget is one number across all replicas. `auth.md` names the
  `RateLimiter` class as exactly this seam.

- **Metrics → aggregate across replicas.** Scrape each pod and sum in Prometheus (counters
  sum cleanly; per-replica gauges like `ono_active_scans` are summed or labelled by pod),
  so the dashboards describe the cluster, not one lucky replica.

## The practical sequencing

You cannot add `replicas: 2` and fix these afterward — the scan store and the rate limiter
break *immediately* and visibly (404s on poll, N× rate budget). The order that keeps the
app correct at every step is: **(1)** move the scan store to Postgres, **(2)** move the rate
limiter to Redis, **(3)** split scan execution onto a shared queue + worker pods, **(4)**
make sandbox ownership addressable through the shared store. Only after (1) and (2) is a
second *stateless* API replica even safe; (3) and (4) are what let the heavy work scale
horizontally rather than just the HTTP front. Until then, one app replica is the supported
and correct topology — and the Executor's "root-on-the-host" trust boundary (it must stay on
an `internal` network, never published) is an additional reason not to multiply the surface
casually.
