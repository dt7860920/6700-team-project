"""The analysis pipeline.

The pipeline is shaped like the real system from the project plan:

    ingest -> SAST shortlist -> plan -> analyze -> verify

Each stage is a method on :class:`BaseAnalyzer`, so the Deliverable-2
:class:`MockAnalyzer` and the future real backends share one skeleton. The mock
returns **deterministic, representative** findings per target so the API, UI,
container, and tests exercise the full request/response contract without a GPU.

Where the real system slots in (Deliverable 3):

* ``plan``    - the frozen Qwen2.5-Coder *planner* role emits a per-target scaffold.
* ``analyze`` - the Qwen *analyst* role (LangGraph ReAct loop with read_file /
                callers / grep / retrieve_cwe tools) produces candidate findings.
* ``verify``  - the deterministic verifier (plain code, no LLM) gates each
                finding and feeds failure reasons back for a bounded retry.

Both ``local`` (in-box vLLM) and ``service`` (remote OpenAI-compatible endpoint)
backends reuse the same stages; only the model client differs.

:class:`ServiceAnalyzer` is at Deliverable 3, step 3b-1: real ``ingest`` (shallow clone
into a per-scan workspace, :mod:`ono.ingest`), a real Semgrep ``sast_shortlist``
(:mod:`ono.sast`), and an ``analyze`` stage run by the deterministic
:class:`~ono.orchestrator.DetectionOrchestrator`: one jailed sandbox per scan, then per
candidate the *planner* agent and the *analyst* ReAct loop (:mod:`ono.agents`) reading
the code through the Executor. ``verify`` is still a pass-through (step 3b-2).
"""

from __future__ import annotations

import logging
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from ono import ingest, sast
from ono.agents.model import ChatModel, ModelClient, ModelError
from ono.config import Settings
from ono.errors import PipelineError
from ono.executor.client import ExecutorClient
from ono.learning import KnowledgeMemory
from ono.metrics import Metrics
from ono.models import (
    Finding,
    ScanOptions,
    Severity,
    StageName,
    StageResult,
    TraceStep,
    finding_id_for,
    fingerprint_for,
)
from ono.orchestrator import DetectionOrchestrator, DetectionReport, ExecutorProvider
from ono.planning import ThreatMap, threat_map
from ono.progress import NullProgress, ProgressSink
from ono.sast import PATTERN_RULES, Candidate, scan_text
from ono.sca import ScaReport, scan_dependencies
from ono.targets import Target
from ono.verifier import GradedVerifier, VerifyReport

__all__ = [
    "AnalysisResult",
    "BaseAnalyzer",
    "Candidate",
    "Plan",
    "ServiceAnalyzer",
    "build_analyzer",
    "finding_id_for",
]

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Pipeline plumbing
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Plan:
    """The adaptive per-target scaffold the planner emits (Fugu-inspired, see plan §1.5).

    ``queue`` is the candidate order ``analyze`` walks when the plan stage re-ranked or
    extended the SAST shortlist (the threat-mapping stage); empty means "the SAST order".
    """

    steps: list[str]
    queue: list[Candidate] = field(default_factory=list)
    summary: str = ""


@dataclass(slots=True)
class AnalysisResult:
    """What a pipeline run produces: verified findings plus per-stage telemetry."""

    findings: list[Finding]
    stages: list[StageResult] = field(default_factory=list)
    # What the verify stage did with the raw findings (feeds ono_verifier_results_total):
    # proven, a verifier check failed, or not attempted (see metrics.VerifierResult).
    verifier_passed: int = 0
    verifier_failed: int = 0
    verifier_skipped: int = 0
    candidate_count: int | None = None
    # Findings the pipeline produced but hid because their rung is below options.min_rung,
    # and the threshold that hid them. A silent "0 findings" over a filtered result reads
    # like a clean repo (issue #40), so the summary must say when results were filtered.
    hidden_below_rung: int = 0
    min_rung: int = 1
    # Dependency (SCA) report folded into the scan result (issue #138). Set by the service
    # backend after the pipeline, best-effort, over the still-present clone workspace; None for
    # snippet scans, when SCA is disabled, or on the mock backend (which clones nothing).
    sca: ScaReport | None = None

    @property
    def summary(self) -> str:
        """Human-readable one-liner: counts proven vs. unproven, and rung-hidden findings."""
        n = len(self.findings)
        if self.candidate_count == 0:
            return (
                "0 findings: static analysis and threat mapping found no candidates; "
                "model analysis and verification were skipped"
            )
        # "verified" means the graded verifier PROVED it (rung >= 3); everything else is
        # model-asserted. Calling every finding "verified" contradicted the per-finding
        # "unproven" lines the verify stage had just logged.
        proven = sum(1 for f in self.findings if f.verified)
        noun = f"finding{'s' if n != 1 else ''}"
        hidden = self.hidden_below_rung
        if n == 0:
            if hidden > 0:
                # Issue #40: findings existed but were below the min_rung threshold. Say so,
                # so the user does not read the empty list as "the code is clean".
                hidden_noun = f"finding{'s' if hidden != 1 else ''}"
                return (
                    f"0 findings at rung >= {self.min_rung} "
                    f"({hidden} {hidden_noun} below threshold hidden)"
                )
            if self.candidate_count:
                # Issue #27: candidates were analyzed but none could be confirmed. This is
                # not the same as "no candidates" - surface the work so a dismissed flaw does
                # not read as a clean repo.
                return (
                    f"0 findings: {self.candidate_count} candidate(s) analyzed, "
                    "none could be confirmed"
                )
            return "0 findings"
        if proven == n:
            base = f"{n} verified {noun}"
        else:
            base = f"{n} {noun} ({proven} verified, {n - proven} unproven)"
        if hidden > 0:
            hidden_noun = f"finding{'s' if hidden != 1 else ''}"
            base += f"; {hidden} more {hidden_noun} below rung {self.min_rung} hidden"
        return base


_NULL_PROGRESS = NullProgress()


class BaseAnalyzer(ABC):
    """Shared pipeline skeleton. Subclasses implement the five stages.

    Progress: ``run(..., progress=sink)`` binds a :class:`~ono.progress.ProgressSink` to
    the *calling thread* for the duration of the run (one analyzer instance serves
    concurrent scans on different worker threads), so any stage can call
    :meth:`report` without threading a callback through every signature.
    """

    backend: str = "base"

    def __init__(self, settings: Settings) -> None:
        """Store settings and set up the per-thread progress-sink slot."""
        self.settings = settings
        self._progress_local = threading.local()

    # -- Progress ---------------------------------------------------------
    @property
    def _progress(self) -> ProgressSink:
        """The sink bound to the calling thread, or a no-op sink if none is bound."""
        sink: ProgressSink | None = getattr(self._progress_local, "sink", None)
        return sink if sink is not None else _NULL_PROGRESS

    @contextmanager
    def _bound_progress(self, sink: ProgressSink | None) -> Iterator[None]:
        """Bind ``sink`` to this thread for the block; restore the previous sink after."""
        previous: ProgressSink | None = getattr(self._progress_local, "sink", None)
        # A nested bind (ServiceAnalyzer.run -> BaseAnalyzer.run) keeps the outer sink.
        self._progress_local.sink = sink if sink is not None else previous
        try:
            yield
        finally:
            self._progress_local.sink = previous

    def report(self, message: str) -> None:
        """Tell whoever is watching what the pipeline is doing right now."""
        self._progress.step(message)

    # -- Orchestration ----------------------------------------------------
    def run(
        self,
        scan_id: str,
        target: Target,
        options: ScanOptions,
        *,
        progress: ProgressSink | None = None,
    ) -> AnalysisResult:
        """Bind ``progress`` for this thread and run the ingest->verify pipeline."""
        with self._bound_progress(progress):
            return self._run_stages(scan_id, target, options)

    def _run_stages(self, scan_id: str, target: Target, options: ScanOptions) -> AnalysisResult:
        """Run each stage in order, record per-stage timing, and assemble the result."""
        stages: list[StageResult] = []

        with self._timed("ingest", stages) as note:
            self.report(
                "Preparing the pasted snippet"
                if target.kind == "snippet"
                else f"Fetching the target snapshot ({target.name})"
            )
            snapshot = self.ingest(target, options)
            note(f"snapshot {snapshot}")

        with self._timed("sast", stages) as note:
            self.report("Static analysis: building the candidate shortlist")
            candidates = self.sast_shortlist(target, options)
            note(f"{len(candidates)} candidate(s)")

        # The plan stage always runs: the threat map can add reachable sinks the pattern
        # scanners missed, so an empty SAST shortlist is not yet "nothing to analyze".
        with self._timed("plan", stages) as note:
            self.report(f"Planning the investigation of {len(candidates)} candidate(s)")
            plan = self.plan(target, candidates)
            note(plan.summary or (" -> ".join(plan.steps) if plan.steps else "no steps"))
        queue = plan.queue or candidates

        if not queue:
            reason = "no candidates from static analysis or threat mapping"
            for stage in ("analyze", "verify"):
                skipped = StageResult(stage=stage, status="skipped", duration_ms=0, summary=reason)
                stages.append(skipped)
                self._progress.stage(skipped)
            return AnalysisResult(findings=[], stages=stages, candidate_count=0)

        with self._timed("analyze", stages) as note:
            self.report(f"Analyzing {len(queue)} candidate(s)")
            raw = self.analyze(scan_id, target, queue, plan)
            note(f"{len(raw)} raw finding(s)")

        with self._timed("verify", stages) as note:
            self.report(f"Verifying {len(raw)} raw finding(s)")
            verified = self.verify(target, raw)
            proven = sum(1 for f in verified if f.verified)
            note(f"{proven} of {len(raw)} proven; {len(verified)} kept")

        kept_by_rung = [f for f in verified if f.rung >= options.min_rung]
        hidden_below_rung = len(verified) - len(kept_by_rung)
        findings = kept_by_rung[: options.max_findings]
        # The graded verifier keeps every finding and records what stopped it, so the
        # metric is read from each finding's verdict, not from how many were dropped:
        # pass = proven; fail = a check failed; skip = the verifier could not attempt it.
        n_passed = n_failed = n_skipped = 0
        for f in verified:
            if f.verified:
                n_passed += 1
            elif f.verification and any(c.status == "failed" for c in f.verification.checks):
                n_failed += 1
            else:
                n_skipped += 1
        return AnalysisResult(
            findings=findings,
            stages=stages,
            candidate_count=len(queue),
            verifier_passed=n_passed,
            verifier_failed=n_failed,
            verifier_skipped=n_skipped,
            hidden_below_rung=hidden_below_rung,
            min_rung=options.min_rung,
        )

    @contextmanager
    def _timed(self, stage: StageName, sink: list[StageResult]) -> Iterator[Callable[[str], None]]:
        """Time a stage block, append its :class:`StageResult` to ``sink``, and report it.

        Yields a ``note(text)`` callback the caller can use to set the result's summary; a
        raised exception is recorded as a failed stage and re-raised.
        """
        summary = ""

        def note(text: str) -> None:
            """Set the stage's summary text."""
            nonlocal summary
            summary = text

        start = time.perf_counter()
        try:
            yield note
        except Exception as exc:
            elapsed = (time.perf_counter() - start) * 1000
            failed = StageResult(
                stage=stage, status="failed", duration_ms=elapsed, summary=str(exc)
            )
            sink.append(failed)
            self._progress.stage(failed)
            raise
        elapsed = (time.perf_counter() - start) * 1000
        result = StageResult(stage=stage, duration_ms=elapsed, summary=summary)
        sink.append(result)
        self._progress.stage(result)

    # -- Stages (override in backends) -----------------------------------
    @abstractmethod
    def ingest(self, target: Target, options: ScanOptions) -> str:
        """Materialize the target snapshot; return a snapshot reference."""

    @abstractmethod
    def sast_shortlist(self, target: Target, options: ScanOptions) -> list[Candidate]:
        """Run static analysis and return the deduplicated candidate queue."""

    @abstractmethod
    def plan(self, target: Target, candidates: list[Candidate]) -> Plan:
        """Devise the per-target scaffold; may re-rank / extend the queue via ``Plan.queue``."""

    @abstractmethod
    def analyze(
        self, scan_id: str, target: Target, candidates: list[Candidate], plan: Plan
    ) -> list[Finding]:
        """Reason over candidates and produce raw (unverified) findings."""

    @abstractmethod
    def verify(self, target: Target, findings: list[Finding]) -> list[Finding]:
        """Deterministically gate findings; return only those that pass."""


# ---------------------------------------------------------------------------
# Mock backend (Deliverable 2)
# ---------------------------------------------------------------------------

# Representative findings per target. Line numbers are plausible for the named
# projects but are illustrative: the real verifier will assert they exist.
_PYGOAT_SQLI_PATCH = """\
--- a/introduction/views.py
+++ b/introduction/views.py
@@ -207,9 +207,8 @@ def sql_lab(request):
     if request.method == "POST":
         name = request.POST.get("name")
         password = request.POST.get("pass")
-        sql_query = "SELECT * FROM introduction_login WHERE user='%s' AND password='%s'" % (name, password)
-        val = login.objects.raw(sql_query)
+        val = login.objects.filter(user=name, password=password)
         if val:
             return render(request, "Lab/SQL/sql_lab.html", {"user1": val[0].user})
"""  # noqa: E501 - verbatim diff hunk

_PYGOAT_CMDI_PATCH = """\
--- a/introduction/views.py
+++ b/introduction/views.py
@@ -468,8 +468,10 @@ def cmd_lab(request):
     if request.method == "POST":
         domain = request.POST.get("domain")
-        command = "nslookup {}".format(domain)
-        output = subprocess.check_output(command, shell=True, encoding="UTF-8")
+        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", domain or ""):
+            return render(request, "Lab/CMD/cmd_lab.html", {"output": "invalid domain"})
+        output = subprocess.check_output(["nslookup", domain], encoding="UTF-8")
         return render(request, "Lab/CMD/cmd_lab.html", {"output": output})
"""

_JUICE_SQLI_PATCH = """\
--- a/routes/login.ts
+++ b/routes/login.ts
@@ -34,9 +34,10 @@ module.exports = function login () {
     const email = req.body.email || ''
     const password = req.body.password || ''
-    models.sequelize.query(
-      `SELECT * FROM Users WHERE email = '${email}' AND password = '${security.hash(password)}' AND deletedAt IS NULL`,
-      { model: UserModel, plain: true })
+    models.sequelize.query(
+      'SELECT * FROM Users WHERE email = $email AND password = $password AND deletedAt IS NULL',
+      { bind: { email, password: security.hash(password) }, model: UserModel, plain: true })
       .then((authenticatedUser: { data: User }) => {
"""  # noqa: E501 - verbatim diff hunk

_JUICE_SQLI_RULE = """\
rules:
  - id: ono-juice-shop-login-sqli
    message: Template-literal SQL with request-controlled input reaches sequelize.query
    languages: [typescript, javascript]
    severity: ERROR
    metadata: { cwe: "CWE-89", ono_rung: 5 }
    patterns:
      - pattern: $DB.sequelize.query(`...${$INPUT}...`, ...)
      - metavariable-pattern:
          metavariable: $INPUT
          pattern-either:
            - pattern: req.body.$X
            - pattern: req.query.$X
"""

_VULPY_SQLI_PATCH = """\
--- a/bad/libuser.py
+++ b/bad/libuser.py
@@ -9,7 +9,10 @@ def login(username, password):
     conn.row_factory = sqlite3.Row
     c = conn.cursor()

-    user = c.execute("SELECT * FROM users WHERE username = '{}' and password = '{}'".format(username, password)).fetchone()
+    user = c.execute(
+        "SELECT * FROM users WHERE username = ? and password = ?",
+        (username, password),
+    ).fetchone()

     if user:
         return user['username']
"""  # noqa: E501 - verbatim diff hunk


class MockAnalyzer(BaseAnalyzer):
    """Deterministic analyzer used for Deliverable 2 and for CI.

    No model is called and nothing is executed. Practice-app / repo targets
    return canned, realistic findings; the ``snippet`` pseudo-target runs a
    tiny regex-based "SAST" over the pasted code so the demo responds to the
    analyst's actual input.
    """

    backend = "mock"

    # -- Stage 1 ------------------------------------------------------------
    def ingest(self, target: Target, options: ScanOptions) -> str:
        """Return a snapshot reference; no cloning happens on the mock backend."""
        # TODO(D3): clone the pinned snapshot into the egress-blocked sandbox,
        # strip .git / CVE strings, parse with tree-sitter, build the call graph.
        if target.kind == "snippet":
            size = len(options.snippet or "")
            return f"inline snippet ({size} chars)"
        return target.snapshot

    # -- Stage 2 ------------------------------------------------------------
    def sast_shortlist(self, target: Target, options: ScanOptions) -> list[Candidate]:
        """Regex-scan a pasted snippet, or derive candidates from the target's canned findings."""
        # TODO(D3): Semgrep + CodeQL -> SARIF -> normalized Candidate queue.
        if target.kind == "snippet":
            return _scan_snippet(options.snippet or "")
        return [
            Candidate(file=f.file, line=f.line_range[0], cwe_hint=f.cwe, rule="mock")
            for f in _canned_findings(target.target_id, scan_id="")
        ]

    # -- Stage 3 ------------------------------------------------------------
    def plan(self, target: Target, candidates: list[Candidate]) -> Plan:
        """Build a canned per-candidate scaffold; does not re-rank the queue."""
        # TODO(D3): prompt the frozen Qwen planner role to emit the scaffold.
        if not candidates:
            return Plan(steps=["ANALYZE entry-points", "REPORT none"])
        steps = [f"ANALYZE {c.file}:{c.line} ({c.cwe_hint})" for c in candidates]
        return Plan(steps=[*steps, "CHECK taint source->sink", "VERIFY patch"])

    # -- Stage 4 ------------------------------------------------------------
    def analyze(
        self, scan_id: str, target: Target, candidates: list[Candidate], plan: Plan
    ) -> list[Finding]:
        """Build findings from snippet candidates, or return the target's canned findings."""
        # TODO(D3): LangGraph ReAct loop over the Qwen analyst role with a hard
        # tool-call budget, backed by vLLM (local) or a remote endpoint (service).
        if target.kind == "snippet":
            return [
                _finding_from_snippet_candidate(scan_id, target.target_id, c) for c in candidates
            ]
        return _canned_findings(target.target_id, scan_id)

    # -- Stage 5 ------------------------------------------------------------
    def verify(self, target: Target, findings: list[Finding]) -> list[Finding]:
        """No-op: return findings unchanged (the mock cannot prove anything)."""
        # TODO(D3): deterministic checks - line/symbol exists, PoC reaches the
        # sink, patch applies, PoC no longer fires, tests still pass - with a
        # bounded (settings.max_verifier_retries) self-correction loop.
        # The mock cannot prove anything, so it keeps every finding with the rung and
        # `verified` flag it arrived with (like the graded verifier, which never drops a
        # finding - it only records what stopped it). An unproven rung-2 finding is still
        # reported, just honestly marked verified=False (issue #122).
        return findings


# ---------------------------------------------------------------------------
# Mock data
# ---------------------------------------------------------------------------


def _canned_findings(target_id: str, scan_id: str) -> list[Finding]:
    """Representative findings for the registry's non-snippet targets."""

    def make(
        *,
        title: str,
        cwe: str,
        severity: Severity,
        file: str,
        line_range: tuple[int, int],
        trace: list[TraceStep],
        confidence: float,
        rung: int,
        verified: bool,
        description: str,
        patch_diff: str,
        detection_rule: str | None = None,
    ) -> Finding:
        """Build one canned ``Finding`` with ids derived from ``scan_id``/``target_id``."""
        return Finding(
            finding_id=finding_id_for(scan_id, target_id, file, line_range[0], cwe),
            fingerprint=fingerprint_for(target_id, file, line_range[0], cwe),
            scan_id=scan_id,
            target_id=target_id,
            title=title,
            cwe=cwe,
            severity=severity,
            file=file,
            line_range=line_range,
            trace=trace,
            confidence=confidence,
            rung=rung,
            verified=verified,
            description=description,
            patch_diff=patch_diff,
            detection_rule=detection_rule,
        )

    if target_id == "pygoat":
        return [
            make(
                title="SQL injection in the SQLi lab login handler",
                cwe="CWE-89",
                severity="critical",
                file="introduction/views.py",
                line_range=(210, 211),
                trace=[
                    TraceStep(
                        file="introduction/views.py",
                        line=208,
                        symbol='request.POST.get("name")',
                        note="attacker-controlled source",
                    ),
                    TraceStep(
                        file="introduction/views.py",
                        line=210,
                        symbol="sql_query (string % formatting)",
                        note="tainted value interpolated into SQL text",
                    ),
                    TraceStep(
                        file="introduction/views.py",
                        line=211,
                        symbol="login.objects.raw(sql_query)",
                        note="sink: raw SQL executed",
                    ),
                ],
                confidence=0.94,
                rung=4,
                verified=True,
                description=(
                    "User input from the login form is formatted directly into a raw SQL "
                    "string. A read-only PoC (`' OR '1'='1`) reaches the sink and returns "
                    "the first user row; after the patch the PoC no longer authenticates and "
                    "the app's tests pass."
                ),
                patch_diff=_PYGOAT_SQLI_PATCH,
            ),
            make(
                title="OS command injection in the command-injection lab",
                cwe="CWE-78",
                severity="high",
                file="introduction/views.py",
                line_range=(470, 471),
                trace=[
                    TraceStep(
                        file="introduction/views.py",
                        line=469,
                        symbol='request.POST.get("domain")',
                        note="attacker-controlled source",
                    ),
                    TraceStep(
                        file="introduction/views.py",
                        line=471,
                        symbol="subprocess.check_output(command, shell=True)",
                        note="sink: shell command built from tainted string",
                    ),
                ],
                confidence=0.88,
                rung=3,
                verified=True,
                description=(
                    "The domain field is concatenated into a shell command. PoC "
                    "`example.com; id` reaches the sink (read-only demonstration in the "
                    "sandbox). Patch validates the domain and drops shell=True."
                ),
                patch_diff=_PYGOAT_CMDI_PATCH,
            ),
        ]

    if target_id == "juice-shop":
        return [
            make(
                title="SQL injection in the login route (template-literal query)",
                cwe="CWE-89",
                severity="critical",
                file="routes/login.ts",
                line_range=(36, 38),
                trace=[
                    TraceStep(
                        file="routes/login.ts",
                        line=34,
                        symbol="req.body.email",
                        note="attacker-controlled source",
                    ),
                    TraceStep(
                        file="routes/login.ts",
                        line=37,
                        symbol="`SELECT * FROM Users WHERE email = '${email}' ...`",
                        note="tainted value interpolated into SQL",
                    ),
                    TraceStep(
                        file="routes/login.ts",
                        line=36,
                        symbol="models.sequelize.query(...)",
                        note="sink: raw query executed",
                    ),
                ],
                confidence=0.96,
                rung=5,
                verified=True,
                description=(
                    "Classic authentication bypass (`' OR 1=1--`). Patch switches to bound "
                    "parameters; a Semgrep rule is bundled to catch the pattern elsewhere."
                ),
                patch_diff=_JUICE_SQLI_PATCH,
                detection_rule=_JUICE_SQLI_RULE,
            ),
        ]

    if target_id == "vulpy":
        return [
            make(
                title="SQL injection in the login helper (str.format into SQL)",
                cwe="CWE-89",
                severity="critical",
                file="bad/libuser.py",
                line_range=(12, 12),
                trace=[
                    TraceStep(
                        file="bad/mod_user.py",
                        line=16,
                        symbol="request.form.get('username')",
                        note="attacker-controlled source",
                    ),
                    TraceStep(
                        file="bad/mod_user.py",
                        line=20,
                        symbol="libuser.login(username, password)",
                        note="tainted values passed through unchanged",
                    ),
                    TraceStep(
                        file="bad/libuser.py",
                        line=12,
                        symbol="c.execute(\"SELECT ... '{}'\".format(username, password))",
                        note="sink: SQL text built with str.format and executed",
                    ),
                ],
                confidence=0.93,
                rung=4,
                verified=True,
                description=(
                    "The login form's username and password are formatted straight into a "
                    "sqlite query. PoC `' OR '1'='1` authenticates as the first user; after "
                    "the patch (bound parameters) the PoC no longer logs in."
                ),
                patch_diff=_VULPY_SQLI_PATCH,
            ),
        ]

    return []


# ---------------------------------------------------------------------------
# Snippet pseudo-target: a tiny deterministic "SAST" so the demo reacts to input
# ---------------------------------------------------------------------------

# The pattern table lives in ono.sast so the service backend's regex fallback and
# the mock's snippet scanner stay one and the same.
_SNIPPET_RULES = PATTERN_RULES

_SNIPPET_TITLES = {
    "CWE-89": "SQL built from a dynamic string",
    "CWE-78": "Shell command built from a string",
    "CWE-95": "Dynamic code evaluation",
    "CWE-502": "Unsafe deserialization",
}

_SNIPPET_FIXES = {
    "CWE-89": "use a parameterized query: cursor.execute(sql, (param,))",
    "CWE-78": "pass an argument list and drop shell=True",
    "CWE-95": "replace eval/exec with ast.literal_eval or an explicit dispatch table",
    "CWE-502": "use json / yaml.safe_load instead of pickle or yaml.load",
}


def _scan_snippet(code: str) -> list[Candidate]:
    """Run the shared regex pattern table over a pasted snippet."""
    return scan_text(code, "snippet.py")


def _finding_from_snippet_candidate(scan_id: str, target_id: str, c: Candidate) -> Finding:
    """Turn one regex-matched snippet candidate into an unverified, rung-2 ``Finding``."""
    severity = next(sev for cwe, _p, _r, sev in _SNIPPET_RULES if cwe == c.cwe_hint)
    patch = (
        f"--- a/{c.file}\n+++ b/{c.file}\n"
        f"@@ -{c.line},1 +{c.line},1 @@\n"
        f"-{c.excerpt}\n"
        f"+{_indent_of(c.excerpt)}# TODO: {_SNIPPET_FIXES[c.cwe_hint]}\n"
    )
    return Finding(
        finding_id=finding_id_for(scan_id, target_id, c.file, c.line, c.cwe_hint),
        fingerprint=fingerprint_for(target_id, c.file, c.line, c.cwe_hint),
        scan_id=scan_id,
        target_id=target_id,
        title=_SNIPPET_TITLES[c.cwe_hint],
        cwe=c.cwe_hint,
        severity=severity,
        file=c.file,
        line_range=(c.line, c.line),
        trace=[
            TraceStep(
                file=c.file, line=c.line, symbol=c.excerpt.strip(), note=f"matched rule {c.rule}"
            )
        ],
        confidence=0.6,
        rung=2,  # mock SAST: finding + CWE + suggested patch, no proof yet
        # Issue #122: a pattern match at rung 2 is model-asserted, NOT proven. `verified`
        # means the graded verifier reached the sink (rung >= 3); a line that merely exists
        # is not proof, so the UI must not show "verified" for it.
        verified=False,
        description=(
            f"Pattern `{c.rule}` matched on line {c.line}. Suggested fix: "
            f"{_SNIPPET_FIXES[c.cwe_hint]}."
        ),
        patch_diff=patch,
    )


def _indent_of(line: str) -> str:
    """The leading whitespace of ``line``, for indenting the suggested-fix patch comment."""
    return line[: len(line) - len(line.lstrip())]


# ---------------------------------------------------------------------------
# Service backend (Deliverable 3, step 3b-1: the agentic detection core)
# ---------------------------------------------------------------------------
#
# The model is called through an OpenAI-compatible ``/chat/completions`` endpoint
# (the team runs Ollama at http://localhost:11434/v1 with ``qwen2.5-coder:7b``).
# Shape of a run:
#
#   preflight - the Executor must answer /health (and see Docker) or the scan fails
#               with an actionable message before anything is cloned
#   ingest    - clone / copy / write the target into <workspace_dir>/<scan_id>/ (host)
#   sast      - Semgrep (regex fallback) over that directory -> bounded Candidate queue
#   plan      - the threat-mapping stage (ono.planning): entry points + one-hop data flow
#               over the workspace re-rank the SAST queue by reachability and union in
#               reachable sinks the scanners missed; deterministic, no model call (the LLM
#               planner still runs per candidate inside ``analyze``, now with the trace)
#   analyze   - ``DetectionOrchestrator.detect``: ONE jailed sandbox for the scan, then
#               per candidate planner -> analyst ReAct loop (read-only sandbox tools) ->
#               anchored Finding or dismissal. All target-code reads go through the jail.
#   verify    - pass-through (the graded verifier is step 3b-2)
#
# The workspace is removed when the run ends, success or failure.


class ServiceAnalyzer(BaseAnalyzer):
    """Planner + analyst + graded verifier on a remote OpenAI-compatible endpoint.

    ``analyze`` produces model-asserted findings (rung 1-2, ``verified=False``) through the
    read-only detection jail; ``verify`` then opens a fresh jail and tries to PROVE each one
    (rung 3: a read-only PoC reaches the sink; rung 4: a patch applies, the PoC no longer
    fires and the tests pass) via the bounded prover/fixer self-correction loop. Findings
    that cannot be proven keep their analyst rung and ``verified=False`` with a
    :class:`~ono.models.Verification` record; none is ever falsely marked verified.
    """

    backend = "service"

    def __init__(
        self,
        settings: Settings,
        *,
        model: ChatModel | None = None,
        executor: ExecutorProvider | None = None,
        memory: KnowledgeMemory | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        """Wire up the model client, Executor, orchestrator and graded verifier."""
        super().__init__(settings)
        if not settings.model_service_url:  # Settings already validates this; be explicit.
            msg = "ServiceAnalyzer requires settings.model_service_url"
            raise ValueError(msg)
        self.base_url = settings.model_service_url.rstrip("/")
        # Only the real client reports model latency/tokens; an injected ChatModel (tests,
        # a future in-box vLLM client) is left as given.
        self.model: ChatModel = (
            model if model is not None else ModelClient(settings, metrics=metrics)
        )
        if executor is None:
            if settings.executor_token is None or not settings.executor_token.get_secret_value():
                msg = (
                    "ServiceAnalyzer requires settings.executor_token: the agents read target "
                    "code only through the Executor sandbox (set EXECUTOR_TOKEN)"
                )
                raise ValueError(msg)
            executor = ExecutorClient(
                settings.executor_url,
                settings.executor_token.get_secret_value(),
                max_archive_bytes=settings.max_clone_mb * 1_000_000,
            )
        self.executor: ExecutorProvider = executor
        self.orchestrator = DetectionOrchestrator(settings, model=self.model, executor=executor)
        # The learning loop's knowledge memory (None unless enabled). Persistent across scans.
        self.memory = memory
        if self.memory is None and settings.learning_enabled:
            self.memory = KnowledgeMemory(settings.knowledge_path)
        # The graded verifier reuses the same model and jail provider (the real ExecutorClient
        # satisfies both the orchestrator's read-only Protocol and the verifier's mutating one).
        self.verifier = GradedVerifier(
            settings, model=self.model, executor=executor, memory=self.memory
        )
        self.verifier_active = settings.verifier_enabled
        self.last_report: DetectionReport | None = None
        self.last_threat_map: ThreatMap | None = None
        self.last_verify_report: VerifyReport | None = None
        # ``run`` executes all stages on one thread, so the workspace path can travel
        # from ``ingest`` to ``analyze`` in a thread-local without cross-scan leakage.
        self._local = threading.local()

    # -- Orchestration ----------------------------------------------------
    def run(
        self,
        scan_id: str,
        target: Target,
        options: ScanOptions,
        *,
        progress: ProgressSink | None = None,
    ) -> AnalysisResult:
        """Preflight the Executor and model, run the pipeline, fold in SCA, then clean up.

        The clone workspace is removed in a ``finally`` whether or not the run succeeds.
        """
        self._local.workspace = ingest.workspace_path(self.settings.workspace_dir, scan_id)
        self._local.scan_id = scan_id
        try:
            with self._bound_progress(progress):
                # Fail fast: an unreachable Executor fails the scan *before* cloning
                # anything, with a message the API surfaces - never a silent fallback to
                # host reads.
                self.report("Checking the sandbox Executor and the model endpoint")
                health = self.orchestrator.preflight()
                self._check_model()
                log.info(
                    "service backend: executor ok (%d active sandbox(es)); model %s via %s",
                    health.active_sandboxes,
                    self.settings.model_name,
                    self.base_url,
                )
                result = super().run(scan_id, target, options)
                # Fold the dependency (SCA) scan into the result while the clone is still
                # on disk (issue #138). Best-effort: it runs after the pipeline, never on
                # its critical path, and a failure/timeout only leaves result.sca unset.
                result.sca = self._maybe_scan_dependencies(scan_id, target)
                return result
        finally:
            # The clone is a copy we never keep: remove it whether or not the run succeeded.
            ingest.cleanup_workspace(self._local.workspace)
            self._local.workspace = None
            self._local.scan_id = None

    def _maybe_scan_dependencies(self, scan_id: str, target: Target) -> ScaReport | None:
        """Run the OSV SCA over the clone workspace, best-effort (issue #138).

        Returns the :class:`~ono.sca.ScaReport` to attach to the scan, or ``None`` when SCA
        should not run here: a snippet target (no dependency manifests to scan), SCA disabled
        globally (``sca_enabled``) or the per-scan fold switched off (``sca_scan_enabled``).

        Cost: one batched OSV.dev request (plus the optional KEV/EPSS feeds), each bounded by
        ``sca_timeout_s`` and degrading rather than aborting. It is deliberately *after* the
        analyze/verify stages, so it only ever adds latency to the tail of a scan, and it is
        wrapped so a crash in the SCA layer can never fail the scan - the scan simply carries
        no dependency section. ``scan_dependencies`` itself never raises; the guard is belt
        and braces against an unexpected failure in its (network-touching) internals.
        """
        if target.kind == "snippet":
            return None
        if not (self.settings.sca_enabled and self.settings.sca_scan_enabled):
            return None
        try:
            self.report("Scanning declared dependencies against OSV.dev")
            return scan_dependencies(self._workspace, settings=self.settings)
        except Exception:
            log.exception("scan %s: dependency (SCA) scan failed; continuing without it", scan_id)
            return None

    def _check_model(self) -> None:
        """Fail before cloning if the model endpoint is down (it used to fail mid-analysis)."""
        probe = getattr(self.model, "health", None)  # test doubles may not implement it
        if not callable(probe):
            return
        try:
            probe()
        except ModelError as exc:
            msg = f"the model service is not available ({exc}); no stage was run"
            raise PipelineError(msg) from exc

    @property
    def _workspace(self) -> Path:
        """The current scan's clone directory; raises if a stage runs outside ``run()``."""
        workspace: Path | None = getattr(self._local, "workspace", None)
        if workspace is None:  # a stage was called outside ``run``
            msg = "ServiceAnalyzer stages must run via run(); no workspace is set"
            raise RuntimeError(msg)
        return workspace

    # -- Stage 1 ------------------------------------------------------------
    def ingest(self, target: Target, options: ScanOptions) -> str:
        """Shallow-clone (or write) the target into the scan's workspace; return its path."""
        # TODO(D3): run the clone inside the egress-blocked sandbox container and strip
        # CVE strings; tree-sitter parse + call graph. For now: shallow clone into the
        # local workspace, .git removed, nothing executed.
        root = ingest.ingest_target(
            target,
            options,
            workspace=self._workspace,
            clone_timeout_s=self.settings.clone_timeout_s,
            max_clone_mb=self.settings.max_clone_mb,
        )
        return str(root)

    # -- Stage 2 ------------------------------------------------------------
    def sast_shortlist(self, target: Target, options: ScanOptions) -> list[Candidate]:
        """Run Semgrep (or the regex fallback) over the workspace to build the candidate queue."""
        # TODO(D3): add CodeQL -> SARIF alongside Semgrep; union with entry points.
        result = sast.shortlist(
            self._workspace,
            rulesets=self.settings.sast_ruleset.split(","),
            languages=target.languages,
            max_candidates=self.settings.max_candidates,
        )
        log.info(
            "service backend: sast engine=%s (%s) -> %d candidate(s) for %s",
            result.engine,
            result.note,
            len(result.candidates),
            target.target_id,
        )
        if result.degraded:
            # Issue #101: a fallback that cannot see the target's languages must not read as
            # "clean" - say so where the UI shows it (the scan's live activity log) and in
            # the server log, so an empty or short queue is understood as incomplete.
            log.warning(
                "service backend: static analysis degraded for %s - %s",
                target.target_id,
                result.degraded,
            )
            self.report(f"Static analysis degraded: {result.degraded}")
        return result.candidates

    # -- Stage 3 ------------------------------------------------------------
    def plan(self, target: Target, candidates: list[Candidate]) -> Plan:
        """The threat-mapping stage: a deterministic per-target scaffold, no model call.

        Entry points and one-hop data flow (:func:`ono.planning.threat_map`) re-rank the
        SAST shortlist so sinks reachable from a real entry point are analyzed first, add
        reachable sinks the scanners missed, and cap the result at ``max_candidates``. The
        LLM *planner agent* still runs per candidate inside ``analyze`` - now seeded with the
        source->sink trace found here.
        """
        self.last_threat_map = None
        if not self.settings.threat_map_enabled:
            return self._sast_order_plan(candidates)
        self.report("Threat mapping: entry points, data flow and reachable sinks")
        try:
            result = threat_map(
                self._workspace,
                candidates,
                max_candidates=self.settings.max_candidates,
                deadline_s=self.settings.threat_map_timeout_s,
            )
        except Exception as exc:
            # The threat map improves the queue; it must never cost the scan. Keep the
            # SAST order and say so in the stage summary.
            log.exception("service backend: threat map failed; keeping the SAST order")
            plan = self._sast_order_plan(candidates)
            plan.summary = f"threat map failed ({type(exc).__name__}: {exc}); SAST order kept"
            return plan
        self.last_threat_map = result
        log.info("service backend: %s", result.summary())
        return Plan(steps=result.steps(), queue=result.queue, summary=result.summary())

    def _sast_order_plan(self, candidates: list[Candidate]) -> Plan:
        """The pre-threat-map plan: walk the SAST shortlist in its own order."""
        if not candidates:
            return Plan(steps=["REPORT none (no SAST candidates)"])
        mode = "planner+analyst" if self.settings.planner_enabled else "analyst"
        queue = candidates[: self.settings.max_candidates]
        return Plan(steps=[f"{mode} {c.file}:{c.line} ({c.cwe_hint})" for c in queue])

    # -- Stage 4 ------------------------------------------------------------
    def analyze(
        self, scan_id: str, target: Target, candidates: list[Candidate], plan: Plan
    ) -> list[Finding]:
        """Run the detection orchestrator's planner+analyst loop over the candidate queue."""
        report = self.orchestrator.detect(
            scan_id, target.target_id, self._workspace, candidates, progress=self.report
        )
        self.last_report = report
        log.info("service backend: %s", report.summary)
        return report.findings

    # -- Stage 5 ------------------------------------------------------------
    def verify(self, target: Target, findings: list[Finding]) -> list[Finding]:
        """The graded verifier (step 3b-2): prove each finding in a fresh jail.

        Opens one sandbox for the stage (separate from the detection sandbox, which is
        already torn down), runs the prover's read-only PoC under the sink oracle to lift a
        finding to rung 3, then the fixer's patch to lift it to rung 4 - a bounded
        self-correction loop per finding. Returns every finding, annotated: proven ones get
        ``verified=True`` and a higher rung, the rest keep their analyst rung with a
        :class:`~ono.models.Verification` record of which check stopped them. Nothing is
        dropped here; ``min_rung`` filtering happens in the shared pipeline.
        """
        if not self.verifier_active or not findings:
            self.last_verify_report = None
            return findings
        report = self.verifier.verify(
            self._scan_id, self._workspace, findings, progress=self.report
        )
        self.last_verify_report = report
        log.info("service backend: verify %s", report.summary)
        return report.findings

    @property
    def _scan_id(self) -> str:
        """The current scan's id; raises if ``verify`` runs outside ``run()``."""
        scan_id: str | None = getattr(self._local, "scan_id", None)
        if scan_id is None:
            msg = "ServiceAnalyzer.verify must run via run(); no scan id is set"
            raise RuntimeError(msg)
        return scan_id


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_analyzer(settings: Settings, *, metrics: Metrics | None = None) -> BaseAnalyzer:
    """Select the analyzer backend from settings.

    ``metrics`` (when collection is enabled) reaches the shared model client so it can
    report request latency and token counts; the mock backend makes no model calls.
    """
    if settings.model_backend == "mock":
        return MockAnalyzer(settings)
    if settings.model_backend == "service":
        return ServiceAnalyzer(settings, metrics=metrics)
    # TODO(D3): LocalAnalyzer - the same pipeline against an in-box vLLM.
    msg = (
        f"model_backend={settings.model_backend!r} is not implemented yet; "
        "set MODEL_BACKEND=mock or MODEL_BACKEND=service"
    )
    raise NotImplementedError(msg)
