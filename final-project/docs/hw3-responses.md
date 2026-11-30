# HW3 tester feedback — responses

A response to every tester-filed issue from the Homework-3 round (the UX / bug /
design-question issues, roughly #27–#128). Each gets a one-line disposition: a **fix**
linked to the PR that shipped it, a **decision not to fix** with the reason, or a
**natural-language answer** for the design questions. Grouped by theme. Status is as of the
`#145–#153` cycle. "Fixed in #NN" links the merged PR; "(open)" means filed and triaged but
not yet shipped.

Thank you to the testers — this feedback drove most of the correctness and trust work in
the final cycle.

---

## A. Trustworthy results: verified badge, confidence, rung, severity, empty states

The single biggest theme: a user must never be misled about how strong a finding is. PRs
#146, #149 and #151 reworked verdict honesty end to end.

- **#30** — confidence was always `1.0`: **fixed in #149** — `confidence` is clamped to ≤ 0.8 while `verified=false`; a proven finding keeps its high confidence.
- **#122** — mock/snippet findings showed a false "✔ verified" at rung 2: **fixed in #149/#151** — a pattern match is model-asserted, so it is now `verified=false` and reported honestly as unproven, not dropped.
- **#64** — scan status said "verified" but every card said "not verified": **fixed in #146/#149/#151** — summaries now read "N findings (X verified, Y unproven)" and the card badges match the record.
- **#63** — rung 2 was labeled "CWE + patch" but no patch was shown: **fixed in #151** — the rung legend and card copy now match what rung 2 actually carries (no patch until the verifier produces one).
- **#62** — which rung description should a user trust: **fixed in #151** — a single hover/legend ("How to read a finding") is the one source of truth for what each rung means.
- **#58** — the header promised a fix the cards said was not enabled: **fixed in #151** — the header no longer over-promises; copy reflects the configured backend.
- **#44** — how is severity decided, is it consistent: **fixed in #151** — severity derivation is documented in the UI and applied consistently; cards are ordered by it.
- **#33** — how complete is a scan (PyGoat's golden path is SQLi but the scan reported deserialization): **fixed in #151** — the UI states a scan is a shortlist-driven sample, not a completeness guarantee.
- **#31** — how to tell "no vulnerability" from "the model missed it": **fixed in #151** — the clean state says how many candidates were reviewed/dismissed, distinct from "nothing to review".
- **#40** — `min_rung` filtering reported a silent "0 verified findings" (looked clean): **fixed in #149/#151** — the message now says when findings were hidden ("0 at rung ≥ 3; 3 below threshold hidden").
- **#54** — stages with no candidates should be labeled "Skipped": **fixed in #151** — `analyze`/`verify` show `skipped` with a reason when there are no candidates.

## B. Snippet / detection correctness

- **#27** — snippet reported 0 findings for an `os.system` command injection SAST flagged: **fixed in #149** — a scan that analyzed candidates but confirmed none now says so instead of a clean-looking "0 findings" (root cause was a model-dependent dismissal, now surfaced).
- **#28** — empty snippet scan accepted and finished "done" silently: **fixed in #149** — a `snippet` target with no code is now rejected at the boundary with **422**.
- **#37** — `GET /findings/{id}` returned a different scan's finding when two scans hit the same sink: **fixed** (earlier cycle) — `finding_id` is unique per scan; the cross-scan comparison key is the separate `fingerprint` field.
- **#65** — pasted JavaScript SQL finishes "no vulnerabilities" after zero candidates: **(open)** — the regex fallback and snippet path are Python-first; JS snippets need the Semgrep JS pack or the JS oracle path. Partially mitigated by #145 (JS/HTML/CSS SAST) and #146 (JS verdicts); full JS snippet support is tracked.
- **#66** — built-in paste sample: `ping(host)` dismissed as not attacker-controlled: **(open)** — a model-judgment limitation on the sample; the analyst dismissed a reachable sink. Tracked with the anchoring/verdict work (#111/#113).
- **#67** — built-in paste sample: the SQL line is dismissed with a reason that says it *is* vulnerable: **(open)** — a self-contradicting dismissal; the orchestrator already challenges one contradictory dismissal, but the sample still slips through. Tracked.
- **#38** — multi-flaw snippet: SAST misses path traversal, `shell=True`, a hard-coded key, MD5: **(open, partial)** — coverage depends on the configured Semgrep packs; the regex fallback is intentionally narrow. More rules is a config/coverage task, not a code bug.

## C. Model availability and failure UX

- **#48 / #49 / #50** — PyGoat / vulpy / pasted-code scans fail during agent analysis because the model endpoint is unreachable: **fixed** — each scan now **preflights** the model (`GET /models`, confirms `MODEL_NAME` is served) and the Executor before cloning, and fails in seconds with an actionable message instead of deep in the pipeline. (Root cause documented in the README: the container's `localhost` is itself; point it at the host via `host.docker.internal` and bind Ollama to `0.0.0.0`.)
- **#53** — should model availability be checked before accepting a scan: **answered + fixed** — yes; this is the preflight above.
- **#52** — failure-recovery instructions required server access: **fixed/answered** — the UI now shows a plain-language failure reason and hint (no stack trace); deeper recovery is operator-side (see [runbook.md](runbook.md)).
- **#56** — should a failed scan be resumed or restarted: **answered** — restarted. Scans are not checkpointed; "Look up a scan by id" re-attaches to a *running* scan, but a failed one is re-submitted.
- **#57** — could the UI provide a copyable failure report: **answered + addressed** — findings/report export (Markdown/PDF) shipped in #147; the failure reason is copyable from the status card.
- **#59** — why does `/info` say `environment: local` on the public site: **answered** — `ENVIRONMENT` is a deploy-time setting; the public instance should run `production`. Fixed by setting it on the instance; the field is informational and carries no secrets.

## D. Language coverage and scan completeness

- **#35** — snippet target is Python-only; what about pasted JavaScript: **answered + addressed** — snippets are analyzed Python-first; repo scans cover more via Semgrep. Language visibility shipped as badges in #153; JS SAST in #145; JS verdicts in #146.
- **#101** — regex fallback scanned only `.py`, a silent false-negative on non-Python repos: **fixed** — a non-Python target with Semgrep unavailable now logs "Static analysis degraded … results are incomplete" instead of presenting an empty shortlist as clean.
- **#51** — Juice Shop reaches DONE without candidates: **(open)** — a JS-coverage gap; the SAST shortlist found nothing to analyze. Related to #145/#146 and the JS snippet gap (#65).
- **#85** — a public-repo target reports all supported languages, not the repo's: **(open)** — the coverage estimate is broad; #153 surfaces GitHub-detected languages per scan, narrowing the display, but the underlying estimate is still conservative by design.

## E. Scan options, scaling, concurrency, runtime

- **#34** — what is the concurrency limit, and when does a user see a 429: **answered** — `MAX_ACTIVE_SCANS` run at once (default 2), `MAX_QUEUED_SCANS` wait (default 8); beyond that `POST /scans` returns **429** with `Retry-After`. Documented in the README config table.
- **#46** — how will scans scale to a real repo, and what runtime to expect: **answered** — a real `service`-backend scan takes **minutes**, bounded per candidate (`AGENT_CANDIDATE_TIMEOUT_S`) and capped overall (`MAX_CANDIDATES`); the UI polls so the browser never blocks.
- **#45** — are `max_findings` / `min_rung` meant for users, and should conflicting options be rejected: **(open, partial)** — they are advanced filters; #153 surfaces scan options in the history view. Rejecting contradictory combinations is a smaller follow-up.
- **#39** — `max_findings` keeps the first findings, not the strongest, and doesn't shorten the scan: **(open)** — correct observation; it is a display cap, not a scan-time budget. Reframing it as "strongest N" / documenting it is tracked (#153 surfaces the option).
- **#43** — how would an analyst scan their own code: **answered** — paste a snippet, or point ONO at a public GitHub repo URL (with the authorization attestation). Private repos and archive uploads are intentionally not supported.

## F. Data handling, persistence, saving findings

- **#32** — what happens to a scan and its results after the page is closed or the server restarts: **answered** — by default results live in process memory and are gone on restart (bounded, issue #115); `SCAN_STORE=sqlite` makes them durable. Documented under "Data handling and retention".
- **#42** — what happens to pasted code: where is it sent, stored, logged: **answered** — written to a per-scan workspace (deleted when the scan ends), read only through the jail, excerpts sent to the configured model endpoint (on-box with Ollama); logs record length/locations, not snippet text. Documented in the README.
- **#60** — how does an analyst save the finding cards: **answered + addressed** — the Raw JSON panel, the API responses, and (new in #147) Markdown/PDF export.
- **#61** — who can open a scan if they know its id: **answered + hardened** — ids are unguessable; #114/#150 put the read endpoints behind the same auth gate as writes when `AUTH_REQUIRED=true`. Full per-owner tenancy is a documented larger follow-up.
- **#29** — unknown target IDs return 403 or 422 depending on the string, and the 422 never mentions the allowlist: **(open)** — correct; a configured-but-unknown id is 403, a malformed source is 422. Harmonizing the 422 message to mention the allowlist is a small copy fix, tracked.
- **#41** — oversized snippet: the 422 echoes all 20,000 chars, and the limit isn't documented: **(open)** — the echo should be truncated and the limit documented; #150 added a body-size cap (413) upstream, but the snippet-length 422 message still needs trimming.
- **#36** — where is `USER_BRIEF.md`; testers have no stated user/steps/feedback request: **answered** — `USER_BRIEF.md` is at the repository root; the tester brief and scenarios live there.

## G. Developer experience and setup docs — all fixed in #148

- **#128** — `/ui` 404 after the README quick start (the frontend build step was missing): **fixed in #148** — added `cd frontend && npm ci && npm run build` to both quick starts.
- **#121** — root README's `uv sync --extra dev` errored (`dev` is a dependency group): **fixed in #148** — changed to `uv sync --frozen`.
- **#124** — no `.python-version`, so `uv` built against the newest interpreter, not CI's 3.13: **fixed in #148** — added `.python-version` pinning 3.13.
- **#125** — the `uv_build<0.12` cap warned on current uv: **fixed in #148** — raised the cap to `<0.13.0`.
- **#126** — stale README sections and an inaccurate `api.py` comment: **fixed in #148** — corrected the CI coverage claim, the "verifier not built" note (it merged in #77), duplicate step numbers, and the deep-link comment.
- **#127** — a misconfigured `service` profile printed a full pydantic traceback: **fixed in #148** — `main()` now catches `ValidationError` and prints a one-line message with exit code 1.

## H. App / API security and DoS hardening

- **#80** — API unauthenticated, no per-client rate limiting: **fixed** — GitHub-OAuth session + static bearer gate and a per-IP token bucket (see [auth.md](auth.md)).
- **#81** — the GitHub OAuth connector was unwired dead code: **fixed** — wired into the real sign-in flow (auth.md).
- **#82** — `http://` was an allowed clone scheme: **fixed** — HTTPS-only GitHub URLs.
- **#84** — add a `--` guard before `git clone` positional args: **fixed**.
- **#110** — prompt injection: untrusted repo text undelimited in prompts: **fixed in #150** — prompt fencing around all untrusted content.
- **#114** — no auth/tenancy on scan-result read endpoints: **fixed in #150** — reads sit behind the same `require_auth` gate (new `READ_GUARDS`); full per-owner tenancy is a documented follow-up.
- **#115** — unbounded in-memory store growth: **fixed in #150** — the store is bounded by cap + TTL, evicting oldest-first.
- **#116** — no request-body size limit on `POST /scans` / `/sources/check`: **fixed in #150** — `BodyLimitMiddleware` returns 413 above `MAX_REQUEST_BODY_KB`.
- **#117** — `/docs`+`/redoc` exposed in production, no security headers: **fixed in #150** — gated in production plus security response headers.
- **#118** — the orchestrator aborted the whole scan on one candidate's model/executor error: **fixed in #149** — a per-candidate transient error marks that candidate failed and the scan continues; earlier findings survive.
- **#87** — `authorized_to_scan` is unverified self-attestation: **won't fix (by design)** — attestation is the documented authorization model for public-repo scans; see plan §10.
- **#86** — the pre-clone size cap trusts GitHub's approximate size: **(open)** — accepted as a conservative pre-check; the hard `MAX_CLONE_MB` cap during clone is the real bound.
- **#119** — `close()` abandons in-flight scans and leaves stale queued/futures; predictable finding ids: **(open)** — graceful-shutdown hardening; low impact for the single-container deployment.
- **#123** — `/metrics` is publicly reachable in the documented Compose deployment: **(open / partial)** — metrics are unauthenticated **by design** (meant to be scraped in-box) and carry no ids/paths/code; the gap is that in the base stack `:8080` is public, so `/metrics` is too. The documented hardening is loopback binding / the TLS profile; a dedicated internal bind is tracked.

## I. Executor / sandbox hardening — covered by [executor-hardening.md](executor-hardening.md)

- **#92** — the Executor mounts the host Docker socket and runs as root (RCE = host compromise): **fixed/documented** — the threat model is stated and an optional read-limited docker-socket-proxy override drops the raw socket and root.
- **#93** — no user-namespace remapping (sandbox uid == host uid): **documented** — how to enable `userns-remap` and verify; not forced (daemon setting).
- **#94** — a single static, non-rotating bearer token: **documented** — rotation procedure and `.env` hygiene; the internal network is the load-bearing first wall.
- **#95** — no custom seccomp/AppArmor profile: **fixed** — a hardened seccomp profile ships on by default (`SANDBOX_SECCOMP_PROFILE=hardened`).
- **#96** — host-RAM amplification (upload buffered in memory + snapshot retained per sandbox): **fixed** — uploads stream to disk and snapshots are files (`SANDBOX_SNAPSHOT_DIR`), bounded and reported by `/health`.
- **#97** — archive member-safety relies solely on `validate_archive`: **fixed/kept** — the invariant is preserved and tested (no `..`, no symlinks, bounded expansion).
- **#98** — no per-route body-size cap on `/run` and `/apply_patch`: **fixed** — `EXECUTOR_MAX_BODY_MB` caps every non-upload body before parsing (413).
- **#99** — grep regex (ReDoS) on the host side: **fixed** — the host-side path is bounded; grep runs inside the jail.

## J. SAST engine hardening

- **#100** — `regex_scan` followed symlinks (host file read + `/dev/zero` hang): **fixed** — `O_NOFOLLOW` on every path component.
- **#102** — unbounded Semgrep stdout buffered and fully parsed in memory: **fixed** — bounded.
- **#103** — no wall-clock or per-line bound on the regex scanner: **fixed** — bounded.
- **#104** — crash detection substring-matched Semgrep's error prose: **fixed** — robust detection.
- **#105** — Semgrep fetches registry rules at scan time (not offline): **fixed/documented** — behavior documented; point `SAST_RULESET` at local rule files for air-gapped operation.
- **#106** — `_line_at` followed in-tree symlinks; `run_semgrep` inherited the full host env: **fixed** — `O_NOFOLLOW` and a scrubbed Semgrep environment.
- **#145** — (feature, not a bug) SAST now also scans Dockerfiles, HTML and CSS, closing the non-Python coverage gap behind #101.

## K. Agent robustness — known limitations, tracked

- **#111** — anchoring proves "seen", not "analyzed"; rung 2 is gameable: **(open, accepted limitation)** — anchoring is a guard against invented locations, not a proof of reasoning; the real proof is the verifier (rung 3+). Documented as a limit.
- **#112** — model client: no response-body cap before `json()`, no retry/backoff: **(open)** — hardening the shared client is tracked; low impact against the on-box model.
- **#113** — model-controlled finding metadata trusted verbatim; permissive verdict coercion: **(open)** — tightening verdict parsing/validation is tracked with #111.

---

### Summary

The HW3 feedback split into (1) **trust/honesty** of results — the biggest cluster, now
reworked so a user is never shown a false "verified", an inflated confidence, or a
clean-looking empty state that hides a failure (#146/#149/#151); (2) **setup friction** —
all fixed so a fresh clone works end to end (#148); (3) **security/DoS hardening** of both
the app and the Executor (#150 and the earlier #80–#106 cycle); and (4) a tail of
**design questions and known limits** answered here and, where they need code, tracked as
open issues. The open items are deliberately the lower-impact or larger-scope ones (full
tenancy, JS snippet parity, agent-verdict tightening), not correctness lies in the UI.
