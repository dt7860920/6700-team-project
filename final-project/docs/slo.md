# Service Level Objective — the scan route

One SLO, for the operation that is the product: starting a scan. It is measured from the
Prometheus metrics the app already exposes at `/metrics` (see `observability/README.md`) and
shown on the Grafana dashboard (`observability/grafana/dashboards/ono.json`).

## The route

`POST /scans` — accept a scan request and admit it to the worker pool. This is the request a
user (or the UI) makes to begin work; everything after it is asynchronous and polled via
`GET /scans/{id}`, so the latency SLO is deliberately about *admission*, not about how long a
scan takes to finish (a full agentic scan legitimately runs for minutes — that is tracked
separately by `ono_scan_duration_seconds`, not promised here).

## What counts as a good request

A request to `POST /scans` is **good** when **both** hold:

- **Correct outcome.** The response is any status the contract defines for the request as
  sent — `202` (admitted), or a deliberate client/limit response: `403` (target not
  allowlisted), `422` (repository check failed), `429` (rate limited, or the pool and queue
  are full). These mean the service did its job. A request is **bad** only when the service
  failed to do its job: a `5xx`, a dropped connection, or no answer.
- **Fast enough.** The response is returned in **≤ 1 second** (admission does validation, the
  allowlist check and a store write — no model or clone work happens on this path).

In short: good = *not a server error* **and** *answered within 1 s*. The `429` "busy" answer
is a correct, protective response and is **not** counted against the SLO; shedding load is the
service working as designed, not failing.

## The target

> **99.0%** of `POST /scans` requests are good over a rolling **30-day** window.

That allows roughly **0.9%** of requests to be bad (an error budget of ~7.2 hours of
"all bad" per 30 days). Burning the budget is the signal to stop shipping ops changes and
stabilise.

## How it is measured

Availability (the dominant term) comes straight from the scan-outcome and request metrics:

```promql
# Success ratio over the window ($range = 30d for the SLO, shorter for alerting):
  sum(increase(ono_scans_total{status="done"}[$range]))
/ clamp_min(sum(increase(ono_scans_total[$range])), 1)
```

`ono_scans_total` is labelled by final `status` (`done` | `failed`); `done` over total is the
proxy for "the service did its job". For the admission-latency half of the objective, add a
per-route request histogram if/when one is introduced; until then latency is watched on the
dashboard's request panels and the 1 s bound is enforced by the thinness of the admission path
(no I/O beyond one store write).

## When it is at risk

- Error rate climbs (`ono_scans_total{status="failed"}` rising) — a dependency (model endpoint
  or Executor) is flaky; `GET /ready` will be reporting it, and the clients are already
  retrying ephemeral failures with backoff.
- Sustained `429`s — not an SLO breach, but a capacity signal: raise `MAX_ACTIVE_SCANS` /
  `MAX_QUEUED_SCANS` or add a worker.
