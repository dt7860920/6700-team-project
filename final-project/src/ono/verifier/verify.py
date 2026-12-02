"""The graded verifier (step 3b-2): plain code, no LLM of its own.

It takes the analyst's model-asserted findings and tries to PROVE them, climbing the
output-strength ladder (plan section 1):

    anchor            the flagged file:line still exists and is not blank         (gate)
    poc_reaches_sink  a read-only PoC carried a canary into the flagged sink      -> rung 3
    patch_applies     the fixer's diff applies cleanly in the jail
    poc_no_longer_fires  the same PoC no longer reaches the sink after the patch
    tests_pass        the project's test suite still passes                        -> rung 4

The prover and the fixer are the only LLM calls; everything that decides *true/false* is
deterministic. On a failed check the specific reason is fed back and the agent revises, a
**bounded** loop (``settings.max_verifier_retries``) - the verifier-in-the-loop
self-correction cycle. A finding that never reaches rung 3 keeps its analyst rung (<= 2)
with ``verified=False`` and a :class:`~ono.models.Verification` record saying which check
stopped it; it is never silently dropped and never falsely marked verified.

One jail is opened for the whole verify stage and reset between findings so a patch from
one never leaks into the next. Right after it opens, the target's declared third-party
dependencies are **provisioned** (``sandbox.provision()``: built by the Executor in an
ephemeral, hardened, network-enabled builder and shipped read-only into the network-less
jail) so a PoC can import a real Flask/Django/FastAPI app instead of dying at ``import``.
Provisioning is best-effort and honest: ``skipped`` (no manifest), ``disabled``, or
``failed`` all fall back to the no-deps jail, and every finding's
:class:`~ono.models.Verification` records which it was.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ono.agents.definitions import FIXER, PROVER, AgentDefinition
from ono.agents.fixer import Patch, run_fixer
from ono.agents.model import BudgetExhaustedError, CallBudget, ChatModel, ModelError, ToolCall
from ono.agents.prover import Poc, run_prover
from ono.agents.tools import SandboxExecutor, ToolBox
from ono.agents.trajectory import Trajectory, TrajectoryWriter
from ono.config import Settings
from ono.errors import PipelineError
from ono.executor._builder import nearest_manifests, nearest_node_manifest
from ono.executor.client import (
    ExecutorAuthError,
    ExecutorError,
    ExecutorRequestError,
    ExecutorUnavailableError,
    SandboxNotFoundError,
)
from ono.executor.models import RUNTIME_PATTERN, ProvisionResult
from ono.learning.harvest import harvest_report
from ono.learning.memory import KnowledgeMemory
from ono.models import Finding, Verification, VerificationCheck
from ono.progress import ProgressCallback
from ono.verifier.django_project import DjangoProject, find_django_project
from ono.verifier.oracle import (
    OracleResult,
    SinkOracle,
    SinkOracleProtocol,
    explain,
    language_of,
    new_canary,
    oracle_supports,
    summarize,
)
from ono.verifier.oracle_js import JsSinkOracle
from ono.verifier.oracle_php import PhpSinkOracle
from ono.verifier.python_version import target_python

__all__ = [
    "ExecutorProvider",
    "GradedVerifier",
    "VerifyReport",
    "environment_note",
    "verify_anchor",
]

log = logging.getLogger(__name__)

RUNG_REACHABLE = 3
RUNG_FIXED = 4


class ExecutorProvider(Protocol):
    """The slice of the Executor the verifier needs: one resettable sandbox per stage."""

    def sandbox(
        self, scan_id: str, workspace_dir: Path, *, runtime: str = "python"
    ) -> AbstractContextManager[SandboxExecutor]: ...


def _no_progress(message: str) -> None:
    return None


@dataclass(slots=True)
class VerifyReport:
    """What the verify stage did across all findings."""

    findings: list[Finding] = field(default_factory=list)
    reachable: int = 0  # reached rung 3
    fixed: int = 0  # reached rung 4
    model_calls: int = 0
    budget_limit: int = 0
    stopped_early: str = ""
    harvested: int = 0  # verified solutions written into the knowledge memory
    dependencies: ProvisionResult | None = None  # what provisioning did for the jail

    @property
    def summary(self) -> str:
        n = len(self.findings)
        text = (
            f"{self.reachable}/{n} proven reachable (rung 3), {self.fixed} fixed (rung 4); "
            f"{self.model_calls}/{self.budget_limit} model call(s)"
        )
        if self.dependencies is not None:
            text += f"; dependencies {self.dependencies.summary}"
        if self.harvested:
            text += f"; harvested {self.harvested} into knowledge memory"
        if self.stopped_early:
            text += f"; stopped early: {self.stopped_early}"
        return text


def environment_note(result: ProvisionResult | None, language: str = "python") -> str:
    """What the prover is told about third-party packages in the jail (technique, not a key).

    Names the packages that ARE importable (so the prover imports the real app instead of
    stubbing its framework) and the ones that are not (so it stubs exactly those). It never
    carries a payload or the canary. ``language`` only changes which stubbing idiom is
    suggested (Python's ``unittest.mock`` vs. Node's ``require.cache`` / module-object
    monkeypatching vs. PHP's define-the-constant / set the superglobal before include); the
    dependency facts themselves are language-agnostic.
    """
    if language == "javascript":
        stub_hint = (
            "stub any other require() by overwriting its exported object/functions, or "
            "require.cache[require.resolve('<module>')] = {exports: {...}}, before requiring "
            "the app"
        )
    elif language == "php":
        stub_hint = (
            "satisfy an import-time dependency before include: define() a required constant, "
            "set the getenv/$_ENV value (putenv) or the $_GET/$_POST/$_SERVER superglobal the "
            "app reads at load time - no composer packages are provisioned in the jail yet"
        )
    else:
        stub_hint = (
            "stub any other import with unittest.mock (sys.modules[...] = MagicMock()) "
            "before importing the app"
        )
    if result is None or result.status != "provisioned":
        why = result.summary if result is not None else "provisioning did not run"
        return (
            "Sandbox environment: NO third-party packages are installed "
            f"({why}). Only the standard library/builtins and the repository's own modules "
            f"import; {stub_hint}."
        )
    packages = ", ".join(result.installed[:40]) + (" ..." if len(result.installed) > 40 else "")
    text = (
        "Sandbox environment: the repository's declared third-party packages ARE installed "
        f"(from {', '.join(result.installed_from)}): {packages}. Import/require the "
        "application normally and drive it with its real framework (test client); do not "
        "stub these."
    )
    if result.failed:
        missing = ", ".join(f.split(" (", 1)[0] for f in result.failed[:10])
        text += (
            f" NOT installed (build failed): {missing} - if the app imports one of "
            f"them, {stub_hint}."
        )
    return text


def verify_anchor(finding: Finding, sandbox: SandboxExecutor) -> VerificationCheck:
    """The flagged sink line still exists in the workspace and is not blank/comment."""
    try:
        content = sandbox.read_lines(finding.file, finding.line_range[0], finding.line_range[1])
    except ExecutorError as exc:
        return VerificationCheck(name="anchor", status="failed", detail=f"cannot read sink: {exc}")
    body = content.content.strip()
    if not body:
        return VerificationCheck(
            name="anchor", status="failed", detail=f"{finding.location} is blank or out of range"
        )
    comment = all(
        ln.strip().startswith("#") or not ln.strip() for ln in content.content.splitlines()
    )
    if comment:
        return VerificationCheck(
            name="anchor", status="failed", detail=f"{finding.location} is only a comment"
        )
    return VerificationCheck(name="anchor", status="passed", detail=f"{finding.location} present")


class GradedVerifier:
    """Proves findings in one jail. Re-entrant; one instance per scan is fine."""

    def __init__(
        self,
        settings: Settings,
        *,
        model: ChatModel,
        executor: ExecutorProvider,
        trajectories: TrajectoryWriter | None = None,
        memory: KnowledgeMemory | None = None,
    ) -> None:
        self.settings = settings
        self.model = model
        self.executor = executor
        self.trajectories = trajectories or TrajectoryWriter(settings.agent_trajectory_dir)
        # The knowledge memory (learning loop): seeds the prover with prior verified PoCs and
        # harvests new ones. None = no learning (the default; behaviour unchanged).
        self.memory = memory
        self.prover: AgentDefinition = PROVER.with_budget(
            max_steps=settings.prover_max_steps, temperature=settings.agent_temperature
        )
        self.fixer: AgentDefinition = FIXER.with_budget(
            max_steps=settings.fixer_max_steps, temperature=settings.agent_temperature
        )

    def verify(
        self,
        scan_id: str,
        workspace: Path,
        findings: Sequence[Finding],
        *,
        progress: ProgressCallback | None = None,
    ) -> VerifyReport:
        """Prove each finding in turn, resetting the jail between them."""
        report_progress: ProgressCallback = progress if progress is not None else _no_progress
        items = list(findings)
        # Budget: each finding may spend (prover + fixer) model calls per attempt.
        per_finding = (
            self.prover.max_steps + self.fixer.max_steps
        ) * self.settings.max_verifier_retries
        budget = CallBudget(limit=len(items) * per_finding)
        report = VerifyReport(findings=list(items), budget_limit=budget.limit)
        if not items:
            return report
        total = len(items)
        # One jail for the whole scan, and one base image for it. The image is chosen by
        # priority - node if ANY finding is JS/TS, else php if ANY is PHP, else python - so the
        # common single-language scan always gets the right runtime. Every image carries
        # python3 (the in-jail read/tree/grep guest helper always runs `python3`), so Python
        # findings verify in any of the three. The KNOWN LIMITATION is a scan that MIXES JS/TS
        # and PHP findings: node wins, the node image has no `php`, and those PHP findings come
        # back with "php is not available in this sandbox image" (rung <= 2, honestly unproven,
        # never falsely failed) - and symmetrically a php+... mix would lack `node`. A
        # single-language PHP scan (the targeted case) gets the php image and the uopz oracle.
        # A JS finding picks node only when a package.json above it makes it part of a Node
        # app: a vendored browser library in a Python app's static/ must not take the jail
        # away from the app's own Python (it has no server-side runtime to prove on anyway).
        if any(
            language_of(f.file) == "javascript" and nearest_node_manifest(str(workspace), f.file)
            for f in items
        ):
            runtime = "node"
        elif any(language_of(f.file) == "php" for f in items):
            runtime = "php"
        else:
            # The target's own Python, so its pins build and import (see python_version.py).
            version = target_python(workspace, era=self.settings.verifier_python_era)
            runtime = f"python{version}" if version else "python"
            if not re.fullmatch(RUNTIME_PATTERN, runtime):
                report.stopped_early = f"the executor does not support Python {version}"
                report_progress(f"Skipping verification because {report.stopped_early}")
                return report
        report_progress(f"Opening the verifier sandbox for {total} finding(s) ({runtime} jail)")
        # Group findings by the dependency manifest NEAREST each sink, then provision + verify
        # one group at a time. A repo that bundles several independent apps (each with its own
        # requirements.txt / package.json pinning its own framework) cannot be served by one
        # shared /deps - flattening them produces an incoherent environment (e.g. two labs
        # pinning different Werkzeug versions). Each group gets its own coherent build; the
        # common single-app repo is one group, i.e. exactly the previous behaviour.
        groups = _group_by_manifest(workspace, items)
        try:
            with self.executor.sandbox(scan_id, workspace, runtime=runtime) as sandbox:
                proven_by_id: dict[str, Finding] = {}
                main_dep: ProvisionResult | None = None
                main_size = -1
                done = 0
                stopped = False
                for group in groups:
                    near = _dedupe([finding.file for finding in group])
                    dep = self._provision(scan_id, sandbox, report_progress, near)
                    if len(group) > main_size:  # the scan-level summary names the main app
                        main_dep, main_size = dep, len(group)
                    for finding in group:
                        if done:
                            sandbox.reset()  # fresh copy + this group's deps: no leaks between
                        done += 1
                        report_progress(
                            f"Verifying finding {done} of {total} - {finding.location} "
                            f"({finding.cwe})"
                        )
                        try:
                            proven = self._verify_one(
                                scan_id,
                                sandbox,
                                finding,
                                budget,
                                dep,
                                django=_django_for(workspace, finding),
                            )
                        except BudgetExhaustedError as exc:
                            report.stopped_early = str(exc)
                            stopped = True
                            break
                        proven_by_id[finding.finding_id] = proven
                        if proven.rung >= RUNG_REACHABLE:
                            report.reachable += 1
                        if proven.rung >= RUNG_FIXED:
                            report.fixed += 1
                        report_progress(f"Finding {done} of {total}: {_outcome(proven)}")
                    if stopped:
                        break
                report.dependencies = main_dep
                items = [proven_by_id.get(f.finding_id, f) for f in items]
        except ExecutorAuthError as exc:
            raise PipelineError(f"executor rejected EXECUTOR_TOKEN during verify: {exc}") from exc
        except ExecutorUnavailableError as exc:
            raise PipelineError(f"executor became unreachable during verify: {exc}") from exc
        except ExecutorError as exc:
            raise PipelineError(f"verifier sandbox failure: {exc}") from exc
        except ModelError as exc:
            raise PipelineError(f"the model service failed during verify ({exc})") from exc
        report.findings = items
        report.model_calls = budget.used
        if self.memory is not None:
            report.harvested = harvest_report(report, self.memory)
        log.info("verifier[%s]: %s", scan_id, report.summary)
        return report

    # -- dependency provisioning ---------------------------------------------------------
    def _provision(
        self,
        scan_id: str,
        sandbox: SandboxExecutor,
        report_progress: ProgressCallback,
        near: list[str],
    ) -> ProvisionResult:
        """Ask the Executor to build + ship the target's dependencies. ``near`` lists the
        findings' sink files so the builder provisions from the manifest NEAREST each one
        (union with the root manifest). Never fails the stage: any outcome other than
        ``provisioned`` means the jail stays stdlib-only."""
        if not self.settings.sandbox_deps_enabled:
            result = ProvisionResult(
                status="disabled",
                detail="dependency provisioning is off (SANDBOX_DEPS_ENABLED=false)",
            )
        else:
            report_progress("Provisioning the target's declared dependencies for the verifier")
            try:
                result = sandbox.provision(
                    timeout_s=self.settings.sandbox_deps_timeout_s, near=near
                )
            except (ExecutorRequestError, SandboxNotFoundError) as exc:
                # A 404 right after a successful create is an Executor without the route
                # (older build); any other 4xx/5xx is a provisioning failure. Either way the
                # jail is still there and the no-deps path is the honest fallback.
                result = ProvisionResult(
                    status="failed", detail=f"the Executor could not provision: {exc}"
                )
        if result.status == "provisioned":
            log.info("verifier[%s]: dependencies %s", scan_id, result.summary)
        else:
            log.warning(
                "verifier[%s]: no third-party packages in the jail (%s)", scan_id, result.summary
            )
        report_progress(f"Dependencies: {result.summary[:300]}")
        return result

    # -- one finding ------------------------------------------------------------------
    def _verify_one(
        self,
        scan_id: str,
        sandbox: SandboxExecutor,
        finding: Finding,
        budget: CallBudget,
        dependencies: ProvisionResult | None = None,
        *,
        django: DjangoProject | None = None,
    ) -> Finding:
        v = Verification()
        if dependencies is not None:
            v.dependencies = dependencies.summary[:500]
        deadline = time.monotonic() + self.settings.verifier_finding_timeout_s
        toolbox = ToolBox(sandbox, max_output_chars=self.settings.agent_tool_output_chars)

        anchor = verify_anchor(finding, sandbox)
        v.checks.append(anchor)
        if anchor.status != "passed":
            return _apply(finding, finding.rung, verified=False, verification=v)

        window = self._window(toolbox, finding)
        unsupported = oracle_supports(finding)
        if unsupported:
            v.checks.append(
                VerificationCheck(name="poc_reaches_sink", status="skipped", detail=unsupported)
            )
            return _apply(finding, finding.rung, verified=False, verification=v)

        # Rung 3: prove the sink is reachable with a read-only PoC. The learning loop seeds the
        # prover with a prior verified PoC for this sink class, when the memory has one. The
        # environment note is per-finding (not per-scan): it names the same provisioned/missing
        # packages for every finding, but the stubbing idiom it suggests is language-specific.
        memory_hint = self.memory.seed_for(finding) if self.memory is not None else ""
        v.seeded = bool(memory_hint)
        note = environment_note(dependencies, language_of(finding.file)) + self._handler_note(
            toolbox, finding
        )
        oracle = _oracle_for(
            finding,
            sandbox,
            timeout_s=self.settings.verifier_poc_timeout_s,
            extra_config=_django_config(django),
        )
        canary = new_canary(finding.cwe)
        poc, poc_check = self._prove_reachable(
            scan_id,
            finding,
            window,
            toolbox,
            oracle,
            canary,
            budget,
            deadline,
            v,
            memory_hint,
            note,
            django_settings=django.settings_module if django else "",
        )
        v.checks.append(poc_check)
        if poc is not None:
            v.poc = poc.code  # kept even when it failed: shows WHY a finding stayed unproven
        if poc is None or poc_check.status != "passed":
            oracle.cleanup()
            return _apply(finding, finding.rung, verified=False, verification=v)
        rung = RUNG_REACHABLE

        # Rung 4: prove a fix works (applies, PoC no longer fires, tests pass).
        fixed = self._prove_fixed(
            scan_id, finding, window, poc, toolbox, oracle, canary, budget, deadline, v
        )
        oracle.cleanup()
        if fixed is not None:
            patch_diff, rung = fixed, RUNG_FIXED
            return _apply(finding, rung, verified=True, verification=v, patch_diff=patch_diff)
        return _apply(finding, rung, verified=True, verification=v)

    def _prove_reachable(
        self,
        scan_id: str,
        finding: Finding,
        window: str,
        toolbox: ToolBox,
        oracle: SinkOracleProtocol,
        canary: str,
        budget: CallBudget,
        deadline: float,
        v: Verification,
        memory_hint: str = "",
        note: str = "",
        *,
        django_settings: str = "",
    ) -> tuple[Poc | None, VerificationCheck]:
        previous: Poc | None = None
        failure = ""  # the full explanation, for the prover's next attempt
        summary = ""  # the short one (exception's last line, hint), for the record
        for attempt in range(1, self.settings.max_verifier_retries + 1):
            if time.monotonic() > deadline:
                return None, VerificationCheck(
                    name="poc_reaches_sink", status="failed", detail="time budget exhausted"
                )
            v.attempts = max(v.attempts, attempt)
            traj = Trajectory(scan_id=scan_id, role="prover", candidate=finding.location)
            outcome = run_prover(
                self.model,
                self.prover,
                finding=finding,
                window_text=window,
                toolbox=toolbox,
                budget=budget,
                deadline=deadline,
                trajectory=traj,
                previous=previous,
                failure=failure,
                memory_hint=memory_hint,
                environment_note=note,
                django_settings=django_settings,
            )
            v.model_calls += traj.model_calls
            self.trajectories.write(traj)
            if outcome.answer is None:
                failure = summary = f"no PoC was produced ({outcome.reason})"
                continue
            previous = outcome.answer
            result = oracle.run(finding, outcome.answer.code, canary)
            if result.fired:
                v.evidence = result.evidence
                v.poc_attempts = attempt
                return outcome.answer, VerificationCheck(
                    name="poc_reaches_sink",
                    status="passed",
                    detail=result.evidence or "payload reached the flagged sink",
                )
            failure = explain(result, finding)
            summary = summarize(result, finding)
            log.info(
                "verifier[%s]: PoC attempt %d did not fire: %s", scan_id, attempt, summary[:300]
            )
        return previous, VerificationCheck(
            name="poc_reaches_sink",
            status="failed",
            detail=f"no read-only PoC reached {finding.location} in "
            f"{self.settings.max_verifier_retries} attempt(s): {summary[:600]}",
        )

    def _prove_fixed(
        self,
        scan_id: str,
        finding: Finding,
        window: str,
        poc: Poc,
        toolbox: ToolBox,
        oracle: SinkOracleProtocol,
        canary: str,
        budget: CallBudget,
        deadline: float,
        v: Verification,
    ) -> str | None:
        """Return the proven patch diff, or None (leaving rung-3 checks on ``v``)."""
        previous: Patch | None = None
        failure = ""
        applied_check: VerificationCheck | None = None
        poc_check: VerificationCheck | None = None
        tests_check: VerificationCheck | None = None
        for attempt in range(1, self.settings.max_verifier_retries + 1):
            if time.monotonic() > deadline:
                break
            v.attempts = max(v.attempts, attempt)
            traj = Trajectory(scan_id=scan_id, role="fixer", candidate=finding.location)
            outcome = run_fixer(
                self.model,
                self.fixer,
                finding=finding,
                window_text=window,
                poc=poc.code,
                toolbox=toolbox,
                budget=budget,
                deadline=deadline,
                trajectory=traj,
                previous=previous,
                failure=failure,
            )
            v.model_calls += traj.model_calls
            self.trajectories.write(traj)
            if outcome.answer is None:
                failure = f"no patch was produced ({outcome.reason})"
                continue
            previous = outcome.answer
            applied_check, poc_check, tests_check, ok = self._check_patch(
                finding, outcome.answer, poc, oracle, canary
            )
            if ok:
                v.checks += [applied_check, poc_check, tests_check]
                v.tests = tests_check.detail
                return outcome.answer.diff
            failure = _patch_failure(applied_check, poc_check, tests_check)
            log.info("verifier[%s]: patch attempt %d rejected: %s", scan_id, attempt, failure[:200])
            try:
                oracle.sandbox.reset()  # undo a partially-useful patch before the next try
            except ExecutorError:
                break
        # Record the best (last) attempt's checks so the report explains what was missing.
        v.checks += [c for c in (applied_check, poc_check, tests_check) if c is not None]
        return None

    def _check_patch(
        self, finding: Finding, patch: Patch, poc: Poc, oracle: SinkOracleProtocol, canary: str
    ) -> tuple[VerificationCheck, VerificationCheck, VerificationCheck, bool]:
        """Re-stage the PoC, apply the diff, re-run that SAME PoC, run the tests. Re-running
        the exact PoC that fired at rung 3 against the patched code is the honest
        "same exploit no longer works" check."""
        stage_error = oracle.stage(poc.code)
        if stage_error:
            return (
                VerificationCheck(name="patch_applies", status="skipped", detail=stage_error),
                VerificationCheck(name="poc_no_longer_fires", status="skipped", detail=stage_error),
                VerificationCheck(name="tests_pass", status="skipped", detail=stage_error),
                False,
            )
        applied = oracle.sandbox.apply_patch(patch.diff)
        if not applied.applied:
            return (
                VerificationCheck(name="patch_applies", status="failed", detail=applied.reason),
                VerificationCheck(
                    name="poc_no_longer_fires", status="skipped", detail="patch did not apply"
                ),
                VerificationCheck(
                    name="tests_pass", status="skipped", detail="patch did not apply"
                ),
                False,
            )
        applied_check = VerificationCheck(
            name="patch_applies", status="passed", detail=f"changed {', '.join(applied.files)}"
        )
        rerun = _rerun_staged_poc(oracle, finding, canary)
        if not rerun.ok:
            return (
                applied_check,
                VerificationCheck(
                    name="poc_no_longer_fires",
                    status="skipped",
                    detail=f"could not re-run the PoC after the patch: {rerun.error}",
                ),
                VerificationCheck(name="tests_pass", status="skipped", detail="PoC re-run failed"),
                False,
            )
        if rerun.fired:
            return (
                applied_check,
                VerificationCheck(
                    name="poc_no_longer_fires",
                    status="failed",
                    detail="the PoC still reaches the sink after the patch",
                ),
                VerificationCheck(name="tests_pass", status="skipped", detail="PoC still fires"),
                False,
            )
        poc_check = VerificationCheck(
            name="poc_no_longer_fires",
            status="passed",
            detail="the PoC no longer reaches the sink",
        )
        tests_check = self._run_tests(oracle.sandbox)
        return applied_check, poc_check, tests_check, tests_check.status != "failed"

    def _run_tests(self, sandbox: SandboxExecutor) -> VerificationCheck:
        result = sandbox.run_tests(timeout_s=self.settings.verifier_tests_timeout_s)
        if not result.detected:
            return VerificationCheck(
                name="tests_pass", status="skipped", detail="no test suite found in the target"
            )
        if result.passed is True:
            return VerificationCheck(
                name="tests_pass", status="passed", detail=f"{result.runner}: {result.summary}"
            )
        if result.passed is None:
            return VerificationCheck(
                name="tests_pass",
                status="skipped",
                detail=f"{result.runner}: inconclusive ({result.summary})",
            )
        # Blame the patch only if the suite passes without it: many targets' suites fail in
        # the network-less jail (no database, no server), patched or not. The reset undoes
        # the patch; every caller resets or re-stages before using the jail again.
        try:
            sandbox.reset()
            baseline = sandbox.run_tests(timeout_s=self.settings.verifier_tests_timeout_s)
        except ExecutorError:
            baseline = None  # no baseline: keep the plain failure
        if baseline is not None and baseline.passed is not True:
            return VerificationCheck(
                name="tests_pass",
                status="skipped",
                detail=f"{result.runner}: inconclusive (the suite does not pass without the "
                f"patch either: {baseline.summary})",
            )
        return VerificationCheck(
            name="tests_pass", status="failed", detail=f"{result.runner}: {result.summary}"
        )

    def _handler_note(self, toolbox: ToolBox, finding: Finding) -> str:
        """For a JS sink: which function holds the flagged line, so the prover drives THAT one
        (live dvws-node scan: it mounted .export / updateBio instead of .get / exportProfileXml)."""
        if language_of(finding.file) != "javascript":
            return ""
        # Scan upward in small windows: one 150-line read is cut at the tool-output cap and
        # then names the function ABOVE the real one (dvws users.js:218 -> getLoginLogs).
        line, name, seen, below = finding.line_range[0], "", "", ""
        for end in range(line, max(0, line - 200), -25):
            chunk = toolbox.dispatch(
                ToolCall(
                    "read_lines", {"path": finding.file, "start": max(1, end - 24), "end": end}
                )
            ).text
            name, head = _enclosing(chunk)
            if name:
                seen = head + "\n" + below  # only the handler's own lines, head to sink
                break
            below = chunk + "\n" + below
        if not name:
            return ""
        module = "./" + finding.file.rsplit(".", 1)[0]
        note = (
            f"\nMOUNT THIS HANDLER: require('{module}').{name} - the flagged line is inside "
            f"`{name}`. Do not use another export of {finding.file} or start the whole app."
        )
        if "headers.authorization" in seen:  # the model never sent the token (dvws save/fetch)
            secret = re.search(r"jwt\.verify\([^,]+,\s*process\.env\.(\w+)", seen)
            note += (
                "\nIt reads req.headers.authorization first: send 'Authorization: Bearer <token>'"
            )
            if secret:
                note += (
                    f", setting process.env.{secret[1]} first and signing the token with "
                    f"require('jsonwebtoken').sign({{ user: 'u' }}, process.env.{secret[1]}, "
                    "<the options this file passes to jwt.verify, e.g. its issuer>)"
                )
            note += "."
        return note

    def _window(self, toolbox: ToolBox, finding: Finding) -> str:
        span = self.settings.context_lines
        start = max(1, finding.line_range[0] - span)
        end = finding.line_range[1] + span
        result = toolbox.dispatch(
            ToolCall("read_lines", {"path": finding.file, "start": start, "end": end})
        )
        return result.text


_JS_FUNCTION_HEAD = re.compile(
    r"^\s*(?:"
    r"(?P<prop>[A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>)"
    r"|(?:module\.)?exports\.(?P<export>[A-Za-z_$][\w$]*)\s*="
    r"|(?:async\s+)?function\s+(?P<fn>[A-Za-z_$][\w$]*)\s*\("
    r")"
)


def enclosing_js_function(numbered_lines: str) -> str:
    """Name of the innermost named function above the last line of a ``N | code`` listing
    (``get: async (req, res) =>``, ``exports.get =``, ``function get(``), or ""."""
    return _enclosing(numbered_lines)[0]


def _enclosing(numbered_lines: str) -> tuple[str, str]:
    """``(name, the listing from that function's head down)``, or ``("", "")``."""
    lines = numbered_lines.splitlines()
    for i in range(len(lines) - 1, -1, -1):
        match = _JS_FUNCTION_HEAD.match(re.sub(r"^\s*\d+\s*\|\s?", "", lines[i]))
        if match:
            return match["prop"] or match["export"] or match["fn"], "\n".join(lines[i:])
    return "", ""


def _oracle_for(
    finding: Finding,
    sandbox: SandboxExecutor,
    *,
    timeout_s: float,
    extra_config: dict[str, object] | None = None,
) -> SinkOracleProtocol:
    """Pick the Python or JS/TS sink oracle for ``finding``'s file (see ``oracle_supports``,
    which already refused anything that is neither before this is ever called)."""
    language = language_of(finding.file)
    if language == "javascript":
        return JsSinkOracle(sandbox, timeout_s=timeout_s)
    if language == "php":
        return PhpSinkOracle(sandbox, timeout_s=timeout_s)
    return SinkOracle(sandbox, timeout_s=timeout_s, extra_config=extra_config)


def _django_for(workspace: Path, finding: Finding) -> DjangoProject | None:
    """The Django project a Python finding belongs to (see django_project.py), else None."""
    if language_of(finding.file) != "python":
        return None
    return find_django_project(workspace, finding.file)


def _django_config(django: DjangoProject | None) -> dict[str, object]:
    """The oracle config for a Django finding: its project folder importable, its own
    settings loaded and its tables created before the PoC runs."""
    if django is None:
        return {}
    config: dict[str, object] = {
        "django_settings": django.settings_module,
        "django_migrate": True,
    }
    if django.project_dir:
        config["import_dirs"] = [django.project_dir]
    return config


def _dedupe(items: Sequence[str]) -> list[str]:
    """Order-preserving de-duplication (the findings' sink files for nearest-manifest)."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _group_by_manifest(workspace: Path, findings: Sequence[Finding]) -> list[list[Finding]]:
    """Group findings by the dependency manifest(s) NEAREST their sink, preserving order.

    Findings whose sinks resolve to the same nearest Python requirement/project manifest and
    the same nearest ``package.json`` share a dependency environment; findings in different
    bundled sub-apps do not. Sinks with no manifest above them fall into one shared group (no
    third-party deps anyway). Best-effort: if the workspace cannot be read the finding lands
    in the default group, so the whole scan degrades to a single provision (the old behaviour).
    """
    groups: dict[tuple[tuple[str, ...], str], list[Finding]] = {}
    order: list[tuple[tuple[str, ...], str]] = []
    root = str(workspace)
    for finding in findings:
        try:
            key = (
                tuple(nearest_manifests(root, finding.file)),
                nearest_node_manifest(root, finding.file) or "",
            )
        except OSError:
            key = ((), "")
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)
    return [groups[key] for key in order]


def _rerun_staged_poc(oracle: SinkOracleProtocol, finding: Finding, canary: str) -> OracleResult:
    """Re-run the PoC staged in ``.ono/poc.py`` against the (patched) workspace."""
    return oracle.run_staged(finding, canary)


def _patch_failure(
    applied: VerificationCheck, poc: VerificationCheck, tests: VerificationCheck
) -> str:
    if applied.status == "failed":
        return f"the patch did not apply: {applied.detail}"
    if poc.status == "failed":
        return poc.detail
    if tests.status == "failed":
        return f"the patch applied and closed the hole, but tests failed: {tests.detail}"
    return "unknown"


def _outcome(finding: Finding) -> str:
    """One progress line for a verified finding. A finding the oracle never TRIED (no oracle
    for its language/CWE, or the anchor is gone) says so instead of the bare "unproven",
    which read as a failed proof after zero seconds of work."""
    if finding.verified:
        return f"PROVEN rung {finding.rung}"
    checks = finding.verification.checks if finding.verification else []
    for check in checks:
        if check.status == "skipped":
            return f"not attempted (rung {finding.rung}): {check.detail[:160]}"
        if check.status == "failed":
            return f"unproven (rung {finding.rung}): {check.detail[:160]}"
    return f"unproven (rung {finding.rung})"


def _apply(
    finding: Finding,
    rung: int,
    *,
    verified: bool,
    verification: Verification,
    patch_diff: str | None = None,
) -> Finding:
    update: dict[str, object] = {
        "rung": rung,
        "verified": verified,
        "verification": verification,
    }
    if patch_diff is not None:
        update["patch_diff"] = patch_diff
    return finding.model_copy(update=update)
