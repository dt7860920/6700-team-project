# Postmortem: the verifier proved nothing on real apps (0% prove-rate)

**Status:** resolved · **Severity:** high (the product's headline claim was unmet) ·
**Area:** verifier (step 3b-2), sandbox Executor, dependency provisioning

ONO's entire value proposition is the output-strength ladder: not just *flagging* a bug but
**proving it is reachable** (rung 3) and **proving the fix works** (rung 4). When the graded
verifier first ran against real repositories, it proved **zero** findings. Every candidate
that the analyst confirmed came back `verified=false`. The product looked, from the
outside, like a slightly fancier static scanner — exactly the thing the plan set out to
beat.

This is a single-team project with no external users; "users" below means the team running
the `service` backend on the Jetstream2 instance and reading its own scan results.

---

## What operators saw

Running a real target (`vulpy`, PyGoat, and a FastAPI example) end to end on the instance:

- The scan completed normally: `status: done`, findings present, sensible CWEs, correct
  `file:line`, plausible source→sink traces.
- But **every** finding card showed **⚠ not verified**, rung ≤ 2, and no patch — even for
  textbook SQL injection the analyst had confidently confirmed.
- The `verify` stage summary and each finding's `verification` record pointed at the same
  wall: the proof-of-concept failed at the very first step, before it could even reach the
  sink. The recorded reason was an import error — the PoC died on `import flask` /
  `import fastapi` inside the jail.
- The prove-rate on the verifier fixture suite was a flat **0 of 2** on the real framework
  apps.

So the symptom was not a crash and not a wrong answer — it was **honest failure at scale**:
the verifier correctly refused to claim a proof it could not produce, which is the right
behavior, but it could never produce one, which made rung 3/4 unreachable for any real app.

## How it was detected

Two ways, both intentional:

1. **The verifier fixture suite** (`tests/test_verifier_fixtures_docker.py`) was written to
   measure prove-rate on *real* apps — a Flask app with SQLi behind a login
   (`requirements.txt`) and a FastAPI app with command injection behind a token header
   (`pyproject.toml`). On first run it reported **0/2 proven**, with both PoCs failing at
   import. That number was the alarm: the suite existed precisely so "does the proof
   machinery actually work on real code" was a measured value, not an assumption.
2. **The finding records were honest.** Because the verifier writes *which check stopped a
   finding* into `verification`, the failure was legible on sight: "PoC did not reach the
   sink — `ModuleNotFoundError: flask`". We did not have to guess; the record named the
   wall.

## Timeline

*Approximate, during the Deliverable-3 build window (weeks 5–7).*

- **T0 — verifier lands (step 3b-2).** The graded verifier, prover, and fixer are wired in.
  Unit tests (scripted model, fake sandbox) pass. On the mock/snippet path everything looks
  right.
- **T0 + hours — first real run.** Against `vulpy`/PyGoat on the instance, every finding
  comes back unverified. The fixture suite reports 0/2.
- **T0 + 1 day — diagnosis.** Reading the `verification` records and the jail logs shows the
  PoC never reaches the sink: it dies at `import flask`. Root cause identified as
  environment, not logic — the jail is `network_mode=none` by design, the stock
  `python:3.13-slim` image has only the standard library, and a real framework app cannot
  even be *imported* there, let alone exercised.
- **T0 + a few days — the builder phase.** The Executor gains a `provision()` step: an
  **ephemeral, hardened, network-enabled builder container** installs the target's declared
  Python dependencies and ships them read-only into the network-less jail's `/deps`.
  (branches `feat/verifier-dependency-provisioning`, then `feat/per-manifest-group-provisioning`.)
- **T0 + ~1 week — verified.** The fixture suite goes from **0/2 → 2/2 at rung 3**. A
  planted *parameterized* (safe) Flask route correctly stays unproven; precondition-skipping
  PoCs are still rejected. Dependency provisioning becomes a measured, honest stage.

## Root cause

**The jail was correct and the verifier was correct; the environment was empty.**

Proving a real finding requires *running* the target's code to carry a canary into the
sink. The jail is deliberately `network_mode=none` — no egress to anything — which is what
makes running untrusted PoC code safe. But that same isolation meant the jail had no way to
obtain the target's third-party dependencies, and the base image ships only the stdlib. So
every PoC against a Flask/Django/FastAPI app failed at `import` — upstream of any real
check. The verifier was doing its job (refusing to fake a proof); it was simply never given
an environment in which the proof *could* succeed.

The deeper cause was a **planning gap**: the design treated "run a read-only PoC in the
sandbox" as a solved primitive once the jail existed, and did not account for the fact that
real apps need their dependencies present *inside a network-less jail* — two requirements
that are in direct tension and need an explicit mechanism to reconcile.

## Resolution

Dependency provisioning — "the builder phase":

- On opening the verify jail, the Executor detects manifests in the snapshot
  (`requirements*.txt` at the root or one level down, `pyproject.toml` PEP 621 / poetry,
  `setup.cfg`, `setup.py`, `Pipfile`) and starts a **builder** container that is the jail in
  every respect but one: it is on the default bridge network so `pip` can reach the index.
- It installs **per manifest group** (`pip install --target`): the whole file first, then
  one requirement at a time, then a failed pin relaxed to its bare name — so one bad line
  does not sink the whole install, and the report says exactly which lines did not ship.
- The install target is tarred out, **validated like a workspace upload** (no `..`, no
  symlinks, size-capped), and extracted into the jail's `/deps` as the keeper uid — so the
  inmate can *import* the packages but never modify them. The jail itself is untouched:
  still `network_mode=none`, still cap-dropped and read-only.
- The outcome (`provisioned` / `skipped` / `disabled` / `failed`, with the reason) is
  recorded on every finding's `verification.dependencies`. Anything but `provisioned` falls
  back to the stdlib-only jail — honestly, not silently.

## What went well

- **The verifier failed honestly.** It never fabricated a proof to make the number look
  good. A 0% prove-rate is a bad result but a *trustworthy* one; the alternative (false
  "verified" badges) would have been far worse and much harder to detect.
- **Findings carried their own diagnosis.** Because each `verification` record names the
  check that stopped it, root-causing took reading, not guessing.
- **The failure was measured, not stumbled into.** A fixture suite built to report
  prove-rate on real apps turned a vague "verification seems weak" into a hard 0/2 that
  pointed straight at imports.
- **The fix stayed inside the security model.** Dependencies are built in a separate,
  hostile-by-assumption container and shipped read-only; the jail's isolation never
  loosened to accommodate them.

## What changed to prevent recurrence

- **Prove-rate on real apps is now a tracked test** (`tests/test_verifier_fixtures_docker.py`),
  run against a Docker daemon. A regression that re-breaks imports shows up as the number
  dropping, not as a quietly worse demo.
- **Provisioning status is first-class and honest.** `skipped` / `disabled` / `failed`
  (with the reason) is recorded per finding and falls back to the no-deps jail, so a future
  provisioning failure degrades visibly instead of silently re-creating the 0% state.
- **The builder's limits are written down** rather than discovered in a demo: Python only;
  C-extension-only sdists do not build (the slim image has no compiler — that line is
  skipped and reported, the rest still install); `setup.py`-only projects go through
  `pip --dry-run --report` metadata, which fails for exotic build backends; lock files
  (`poetry.lock`, `Pipfile.lock`, `uv.lock`) are not consulted, so resolution is pip's.
  Operators know the edges up front (see [executor-hardening.md §5](executor-hardening.md)).
- **Design lesson, recorded:** a safety primitive (network-less jail) and a capability
  requirement (import real dependencies) that are in tension need an explicit reconciling
  mechanism designed *with* the primitive, not assumed to fall out of it.
