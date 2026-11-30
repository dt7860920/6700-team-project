"""Mock analyzer: the Deliverable-2 'Analyzer E2E' smoke layer."""

from __future__ import annotations

import pytest

from ono.analyzer import MockAnalyzer, build_analyzer
from ono.config import Settings
from ono.models import Finding, ScanOptions, Verification, VerificationCheck
from ono.targets import Target, TargetRegistry, UnauthorizedTargetError, get_registry


@pytest.fixture
def analyzer(settings: Settings) -> MockAnalyzer:
    return MockAnalyzer(settings)


@pytest.fixture
def registry() -> TargetRegistry:
    return get_registry()


def test_build_analyzer_selects_mock(settings: Settings) -> None:
    assert isinstance(build_analyzer(settings), MockAnalyzer)


def test_unimplemented_backends_fail_loudly() -> None:
    s = Settings(_env_file=None, model_backend="local")
    with pytest.raises(NotImplementedError, match="MODEL_BACKEND=mock"):
        build_analyzer(s)


def test_pygoat_golden_path(analyzer: MockAnalyzer, registry: TargetRegistry) -> None:
    result = analyzer.run("scn_test", registry["pygoat"], ScanOptions())
    assert len(result.findings) >= 1
    assert [s.stage for s in result.stages] == ["ingest", "sast", "plan", "analyze", "verify"]
    assert all(s.status == "ok" for s in result.stages)

    sqli = next(f for f in result.findings if f.cwe == "CWE-89")
    assert sqli.scan_id == "scn_test"
    assert sqli.target_id == "pygoat"
    assert sqli.file.endswith(".py")
    assert sqli.line_range[0] >= 1 and sqli.line_range[0] <= sqli.line_range[1]
    assert sqli.location == "introduction/views.py:210-211"
    assert len(sqli.trace) >= 2
    assert 0.0 <= sqli.confidence <= 1.0
    assert sqli.rung == 4
    assert sqli.verified is True
    assert "+++ b/introduction/views.py" in sqli.patch_diff


def test_finding_ids_are_unique_per_scan_fingerprints_stable(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    a = analyzer.run("scn_a", registry["pygoat"], ScanOptions()).findings
    b = analyzer.run("scn_b", registry["pygoat"], ScanOptions()).findings
    again = analyzer.run("scn_a", registry["pygoat"], ScanOptions()).findings
    assert [f.fingerprint for f in a] == [f.fingerprint for f in b]
    assert not {f.finding_id for f in a} & {f.finding_id for f in b}
    assert [f.finding_id for f in a] == [f.finding_id for f in again]  # deterministic per scan


def test_options_filter_findings(analyzer: MockAnalyzer, registry: TargetRegistry) -> None:
    only_rung4 = analyzer.run("s", registry["pygoat"], ScanOptions(min_rung=4)).findings
    assert all(f.rung >= 4 for f in only_rung4)
    capped = analyzer.run("s", registry["pygoat"], ScanOptions(max_findings=1)).findings
    assert len(capped) == 1


def test_every_registered_target_runs_cleanly(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    for target in registry.all():
        result = analyzer.run("s", target, ScanOptions(snippet="x = eval(user_input)"))
        assert all(s.status == "ok" for s in result.stages), target.target_id


def test_snippet_sast_detects_shell_true_and_eval(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    code = "import subprocess\nsubprocess.run(cmd, shell=True)\nresult = eval(expr)\nx = 1\n"
    result = analyzer.run("s", registry["snippet"], ScanOptions(snippet=code))
    cwes = {f.cwe: f.line_range[0] for f in result.findings}
    assert cwes == {"CWE-78": 2, "CWE-95": 3}


def test_snippet_without_issues_returns_no_findings(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    result = analyzer.run("s", registry["snippet"], ScanOptions(snippet="print('hello')\n"))
    assert result.findings == []


def test_registry_is_an_exact_allowlist(registry: TargetRegistry) -> None:
    assert registry.is_authorized("pygoat")
    assert not registry.is_authorized("PyGoat")  # exact match, no normalization
    assert not registry.is_authorized("pygoat ")
    with pytest.raises(UnauthorizedTargetError):
        registry.require("nodegoat")


class _GradedVerifyAnalyzer(MockAnalyzer):
    """Mock pipeline whose verify stage keeps every finding, like the graded verifier."""

    def verify(self, target: Target, findings: list[Finding]) -> list[Finding]:
        base = findings[0]
        failed = Verification(
            checks=[
                VerificationCheck(name="anchor", status="passed"),
                VerificationCheck(name="poc_reaches_sink", status="failed"),
            ]
        )
        skipped = Verification(
            checks=[VerificationCheck(name="poc_reaches_sink", status="skipped")]
        )
        return [
            base,
            base.model_copy(update={"verified": False, "rung": 2, "verification": failed}),
            base.model_copy(update={"verified": False, "rung": 2, "verification": skipped}),
            base.model_copy(update={"verified": False, "rung": 2, "verification": None}),
        ]


def test_verifier_counts_come_from_each_findings_verdict(
    settings: Settings, registry: TargetRegistry
) -> None:
    result = _GradedVerifyAnalyzer(settings).run("scn_test", registry["pygoat"], ScanOptions())
    assert len(result.findings) == 4  # nothing is dropped
    assert (result.verifier_passed, result.verifier_failed, result.verifier_skipped) == (1, 1, 2)


def test_summary_counts_only_proven_findings_as_verified() -> None:
    """The scan's closing line must not call model-asserted findings "verified"."""
    from ono.analyzer import AnalysisResult
    from ono.models import Finding

    def f(i: int, verified: bool) -> Finding:
        return Finding(
            finding_id=f"f{i}",
            fingerprint=f"p{i}",
            scan_id="s",
            target_id="t",
            title="x",
            cwe="CWE-89",
            severity="high",
            file="a.py",
            line_range=(i, i),
            trace=[],
            confidence=0.9,
            rung=3 if verified else 2,
            verified=verified,
            description="",
            patch_diff="",
        )

    assert AnalysisResult(findings=[f(1, False), f(2, False)]).summary == (
        "2 findings (0 verified, 2 unproven)"
    )
    assert AnalysisResult(findings=[f(1, True), f(2, False)]).summary == (
        "2 findings (1 verified, 1 unproven)"
    )
    assert AnalysisResult(findings=[f(1, True)]).summary == "1 verified finding"


def test_snippet_finding_is_unverified_at_rung_two(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    """Issue #122: a pattern match (rung 2) is model-asserted, not proven.

    It must be reported (the UI still shows the flag) but with ``verified=False`` so the
    UI never shows a false "verified" tick for a line the verifier never reached.
    """
    code = 'import os\nos.system("ping " + host)\n'
    result = analyzer.run("s", registry["snippet"], ScanOptions(snippet=code))
    assert len(result.findings) == 1  # still reported, not dropped
    finding = result.findings[0]
    assert finding.cwe == "CWE-78"
    assert finding.rung == 2
    assert finding.verified is False
    # the closing line is honest about it, too
    assert result.summary == "1 finding (0 verified, 1 unproven)"


def test_unverified_finding_confidence_is_capped(registry: TargetRegistry) -> None:
    """Issue #30: an unproven finding may not report 1.0; a proven one may be high."""
    from ono.models import UNVERIFIED_CONFIDENCE_CAP, Finding

    def make(*, verified: bool, confidence: float) -> Finding:
        return Finding(
            finding_id="f1",
            fingerprint="p1",
            scan_id="s",
            target_id="t",
            title="x",
            cwe="CWE-89",
            severity="high",
            file="a.py",
            line_range=(1, 1),
            trace=[],
            confidence=confidence,
            rung=3 if verified else 2,
            verified=verified,
            description="",
            patch_diff="",
        )

    unverified = make(verified=False, confidence=1.0)
    assert unverified.confidence < 1.0
    assert unverified.confidence == UNVERIFIED_CONFIDENCE_CAP
    # a value already below the cap is left untouched
    assert make(verified=False, confidence=0.5).confidence == 0.5
    # a PROVEN finding keeps its high confidence
    assert make(verified=True, confidence=0.95).confidence == 0.95


def test_min_rung_filter_says_findings_were_hidden(
    analyzer: MockAnalyzer, registry: TargetRegistry
) -> None:
    """Issue #40: a filtered-away result must not read like a clean repo."""
    # pygoat's canned findings are rung 4 and rung 3; min_rung=5 hides both.
    result = analyzer.run("s", registry["pygoat"], ScanOptions(min_rung=5))
    assert result.findings == []
    assert result.summary == "0 findings at rung >= 5 (2 findings below threshold hidden)"

    # a mix: one finding kept, the lower one hidden.
    mixed = analyzer.run("s", registry["pygoat"], ScanOptions(min_rung=4))
    assert len(mixed.findings) == 1
    assert "1 more finding below rung 4 hidden" in mixed.summary
