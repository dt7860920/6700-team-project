"""Service backend end to end, offline: real ingest + regex SAST, the orchestrated
planner/analyst flow on a scripted model, and a fake Executor standing in for the jail.

Repo targets point at ``tests/fixtures/vuln_repo`` (a local directory, copied not
cloned). The real-jail variant of this flow is ``tests/test_orchestrator_docker.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from agentfakes import FakeExecutor, ScriptedModel, action, confirm_args
from ono import sast
from ono.agents.definitions import PLANNER
from ono.agents.model import ModelClient
from ono.analyzer import ServiceAnalyzer, build_analyzer
from ono.config import Settings
from ono.errors import PipelineError
from ono.executor.client import ExecutorClient
from ono.models import ScanOptions, ScanRequest
from ono.progress import RecordingProgress
from ono.service import ScanService
from ono.store import InMemoryScanStore
from ono.targets import Target, TargetRegistry, get_registry

FIXTURE_REPO = Path(__file__).parent / "fixtures" / "vuln_repo"
SNIPPET = 'import os\nos.system("ping " + host)\n'
TOKEN = SecretStr("unit-test-token-0123456789")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never run the Semgrep binary in the suite: the regex fallback is deterministic."""

    def unavailable(root: Path, rulesets: Any) -> dict[str, object]:
        raise sast.SemgrepUnavailableError("semgrep disabled in tests")

    monkeypatch.setattr(sast, "run_semgrep", unavailable)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    return tmp_path / "ws"


def _settings(workspace: Path, **overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "model_backend": "service",
        "model_service_url": "http://localhost:11434/v1/",  # trailing slash on purpose
        "model_name": "qwen2.5-coder:7b",
        "executor_token": TOKEN,
        "workspace_dir": workspace,
        "context_lines": 5,
        # These tests exercise the detection core; the graded verifier has its own suite
        # (test_verifier.py / the docker variant). Off here keeps findings model-asserted.
        "verifier_enabled": False,
    }
    return Settings(_env_file=None, **{**base, **overrides})


def _script(verdict_for: dict[str, str], *, grep_first: bool = True) -> Any:
    """Planner -> a plan; analyst -> (optionally one grep, then) the verdict for the sink."""

    def script(messages: list[dict[str, Any]], tools: Any) -> str:
        if messages[0]["content"] == PLANNER.system_prompt:
            return json.dumps({"hypothesis": "h", "source": "s", "sink": "k"})
        task = messages[1]["content"]
        key = next(
            k
            for k in verdict_for
            if f"file: {k.rsplit(':', 1)[0]}\n  line: {k.rsplit(':', 1)[1]}\n" in task
        )
        seen_result = any(
            m["role"] == "user" and m["content"].startswith("RESULT") for m in messages
        )
        if grep_first and not seen_result:
            return action("grep", pattern="request|host", path=".")
        return verdict_for[key]

    return script


def _confirm(file: str, line: int, cwe: str, **extra: Any) -> str:
    fields: dict[str, Any] = {
        "cwe": cwe,
        "file": file,
        "line_start": line,
        "line_end": line,
        "trace": [],
        **extra,
    }
    return action("confirm", **confirm_args(**fields))


@pytest.fixture
def registry() -> TargetRegistry:
    return get_registry()


@pytest.fixture
def snippet(registry: TargetRegistry) -> Target:
    return registry["snippet"]


@pytest.fixture
def repo() -> Target:
    """A ``repo`` target whose source is the local fixture directory (no network)."""
    return Target(
        target_id="fixture-repo",
        name="fixture",
        kind="repo",
        languages=["python"],
        source=str(FIXTURE_REPO),
        snapshot="fixture",
    )


def _analyzer(
    settings: Settings, model: ScriptedModel, executor: FakeExecutor | None = None
) -> ServiceAnalyzer:
    return ServiceAnalyzer(settings, model=model, executor=executor or FakeExecutor())


# -- Construction --------------------------------------------------------------


def test_build_analyzer_selects_service_with_real_clients(workspace: Path) -> None:
    analyzer = build_analyzer(_settings(workspace))
    assert isinstance(analyzer, ServiceAnalyzer)
    assert analyzer.backend == "service"
    assert analyzer.base_url == "http://localhost:11434/v1"
    assert isinstance(analyzer.model, ModelClient)
    assert isinstance(analyzer.executor, ExecutorClient)
    assert analyzer.executor.base_url == "http://127.0.0.1:8081"


def test_service_backend_requires_the_executor_token(workspace: Path) -> None:
    with pytest.raises(ValidationError, match="executor_token is required"):
        Settings(
            _env_file=None,
            model_backend="service",
            model_service_url="http://localhost:11434/v1",
            workspace_dir=workspace,
        )


def test_local_backend_still_unimplemented() -> None:
    with pytest.raises(NotImplementedError, match="MODEL_BACKEND=service"):
        build_analyzer(Settings(_env_file=None, model_backend="local"))


# -- Repo target: ingest -> SAST -> one sandbox -> planner + analyst per candidate ----


def test_repo_scan_end_to_end(repo: Target, workspace: Path) -> None:
    executor = FakeExecutor()
    model = ScriptedModel(
        script=_script(
            {
                "app/util.py:5": _confirm("app/util.py", 5, "CWE-502"),
                "app/views.py:16": _confirm(
                    "app/views.py",
                    16,
                    "CWE-89",
                    trace=[
                        {
                            "file": "app/views.py",
                            "line": 13,
                            "symbol": "request.args.get",
                            "note": "source",
                        },
                        {
                            "file": "app/views.py",
                            "line": 16,
                            "symbol": "cur.execute",
                            "note": "sink",
                        },
                    ],
                ),
                "app/views.py:23": action("dismiss", reason="host is validated upstream"),
            }
        )
    )
    analyzer = _analyzer(_settings(workspace), model, executor)

    result = analyzer.run("scn_repo", repo, ScanOptions())

    assert [s.stage for s in result.stages] == ["ingest", "sast", "plan", "analyze", "verify"]
    assert all(s.status == "ok" for s in result.stages), result.stages
    assert result.stages[0].summary == f"snapshot {workspace / 'scn_repo'}"
    assert result.stages[1].summary == "3 candidate(s)"
    # the plan stage is the threat map: both route sinks are reachable, the helper is not
    assert result.stages[2].summary.startswith(
        "threat map: 3 entry point(s) in 2 file(s) (2 python); 3 sink(s), 2 reachable "
        "(2 direct, 0 one-hop); queue 3 = 3 from SAST (3 mapped) + 0 added"
    )
    assert result.stages[3].summary == "2 raw finding(s)"
    # Verifier disabled here: findings stay model-asserted, nothing proven, nothing dropped.
    assert result.stages[4].summary == "0 of 2 proven; 2 kept"
    # one jail for the whole scan, opened after SAST with the ingested workspace, torn down after
    assert executor.events == ["create scn_repo", "destroy scn_repo"]
    assert executor.sandboxes[0].root == workspace / "scn_repo"
    assert not (workspace / "scn_repo").exists()  # workspace cleaned up after the run
    # all code reads went through the jail: window per candidate + the analyst's greps,
    # in threat-map order (entry-reachable sinks first, the parameter-only helper last)
    reads = [c for c in executor.sandboxes[0].calls if c[0] == "read_lines"]
    assert [c[1] for c in reads] == ["app/views.py", "app/views.py", "app/util.py"]
    assert sum(1 for c in executor.sandboxes[0].calls if c[0] == "grep") == 3
    # findings: anchored, unverified, rung 1-2, stable ids
    assert [(f.file, f.line_range, f.cwe, f.rung) for f in result.findings] == [
        ("app/views.py", (16, 16), "CWE-89", 2),
        ("app/util.py", (5, 5), "CWE-502", 1),
    ]
    assert all(
        f.verified is False and f.scan_id == "scn_repo" and f.patch_diff == ""
        for f in result.findings
    )
    assert [t.line for t in result.findings[0].trace] == [13, 16]
    assert model.n_calls == 3 * 3  # planner + grep + verdict per candidate
    # the per-candidate planner saw the threat map's trace for the reachable sink
    first_planner_prompt = model.calls[0]["messages"][1]["content"]
    assert (
        "Threat map (static entry-point / data-flow analysis): reach = direct"
        in first_planner_prompt
    )
    assert "entry point: ANY /user -> app/views.py:12 user()" in first_planner_prompt
    threat_map = analyzer.last_threat_map
    assert threat_map is not None and [c.reach for c in threat_map.queue] == [
        "direct",
        "direct",
        "param",
    ]
    report = analyzer.last_report
    assert report is not None and [o.state for o in report.outcomes] == [
        "confirmed",
        "dismissed",
        "confirmed",
    ]


def test_dismissed_candidates_produce_no_finding(repo: Target, workspace: Path) -> None:
    model = ScriptedModel(default=action("dismiss", reason="not reachable"))
    analyzer = _analyzer(_settings(workspace, planner_enabled=False), model)
    result = analyzer.run("s", repo, ScanOptions())
    assert result.findings == [] and model.n_calls == 3
    assert result.stages[3].summary == "0 raw finding(s)"


def test_max_candidates_bounds_model_calls(repo: Target, workspace: Path) -> None:
    model = ScriptedModel(default=action("dismiss", reason="no"))
    analyzer = _analyzer(_settings(workspace, max_candidates=2, planner_enabled=False), model)
    analyzer.run("s", repo, ScanOptions())
    assert model.n_calls == 2
    assert analyzer.last_report is not None and analyzer.last_report.budget_limit == 2 * 9


def test_semgrep_results_feed_the_orchestrator_when_available(
    repo: Target, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    canned = json.loads((FIXTURE_REPO.parent / "semgrep_output.json").read_text())
    monkeypatch.setattr(sast, "run_semgrep", lambda root, rulesets: canned)
    model = ScriptedModel(default=action("dismiss", reason="no"))
    analyzer = _analyzer(_settings(workspace, planner_enabled=False), model)
    analyzer.run("s", repo, ScanOptions())
    # 5 Semgrep results -> 4 unique candidates (one no-CWE rule dropped); the threat map
    # then adds the two sinks Semgrep did not anchor at the sink line: its taint rules report
    # the *source* line (views.py:13), so views.py:16 (CWE-89) and util.py:5 (CWE-502) are new.
    assert model.n_calls == 6
    prompts = [c["messages"][1]["content"] for c in model.calls]
    assert any("python.flask.security.injection.tainted-sql-string" in p for p in prompts)
    assert any("rule: ono.threatmap.sql-query-built-from-input" in p for p in prompts)


def _cut_order_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Target:
    """25 unreachable ERROR hits ranked ahead of 1 reachable WARNING hit (app.py:7)."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "consts.py").write_text("import os\n" + 'os.system("ls")\n' * 25)
    (src / "app.py").write_text(
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
        "@app.route('/ping')\ndef ping():\n"
        "    return os.system('ping ' + request.args['host'])\n"
    )

    def hit(path: str, line: int, rule: str, severity: str) -> dict[str, Any]:
        meta = {"cwe": "CWE-78: OS Command Injection"}
        return {
            "check_id": rule,
            "path": path,
            "start": {"line": line},
            "extra": {"severity": severity, "metadata": meta},
        }

    results = [hit("consts.py", n, "t.error-cmd", "ERROR") for n in range(2, 27)]
    results.append(hit("app.py", 7, "t.warning-cmd", "WARNING"))
    monkeypatch.setattr(sast, "run_semgrep", lambda root, rulesets: {"results": results})
    return Target(
        target_id="cut-order",
        name="cut-order",
        kind="repo",
        languages=["python"],
        source=str(src),
        snapshot="x",
    )


def test_reachable_warning_beats_unreachable_errors_for_the_max_candidates_cut(
    workspace: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one cut comes after the threat map: a reachable WARNING past position
    ``max_candidates`` in severity order still reaches the analyst, under its own rule."""
    target = _cut_order_repo(tmp_path, monkeypatch)
    model = ScriptedModel(default=action("dismiss", reason="no"))
    analyzer = _analyzer(_settings(workspace, max_candidates=20, planner_enabled=False), model)
    result = analyzer.run("s", target, ScanOptions())

    assert result.stages[1].summary == "26 candidate(s)"
    assert "6 cut by max_candidates" in result.stages[2].summary
    assert model.n_calls == 20
    assert "rule: t.warning-cmd" in model.calls[0]["messages"][1]["content"]


@pytest.mark.parametrize("how", ["disabled", "failed"])
def test_without_the_threat_map_the_sast_list_is_still_cut_by_severity(
    how: str, workspace: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _cut_order_repo(tmp_path, monkeypatch)
    if how == "failed":

        def boom(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("engine bug")

        monkeypatch.setattr("ono.analyzer.threat_map", boom)
    model = ScriptedModel(default=action("dismiss", reason="no"))
    settings = _settings(
        workspace, max_candidates=20, planner_enabled=False, threat_map_enabled=how != "disabled"
    )
    analyzer = _analyzer(settings, model)
    analyzer.run("s", target, ScanOptions())
    prompts = [c["messages"][1]["content"] for c in model.calls]
    assert model.n_calls == 20 and all("rule: t.error-cmd" in p for p in prompts)


# -- Snippet target goes through the jail too -----------------------------------------


def test_snippet_is_written_then_read_through_the_sandbox(snippet: Target, workspace: Path) -> None:
    executor = FakeExecutor()
    model = ScriptedModel(
        [
            json.dumps({"hypothesis": "shell injection"}),
            _confirm("snippet.py", 2, "CWE-78", severity="high"),
        ]
    )
    result = _analyzer(_settings(workspace), model, executor).run(
        "scn_svc", snippet, ScanOptions(snippet=SNIPPET)
    )
    assert len(result.findings) == 1
    f = result.findings[0]
    assert (f.target_id, f.cwe, f.file, f.line_range, f.verified) == (
        "snippet",
        "CWE-78",
        "snippet.py",
        (2, 2),
        False,
    )
    assert executor.sandboxes[0].calls[0] == ("read_lines", "snippet.py", "1", "7")
    assert "RESULT" not in model.calls[1]["messages"][-1]["content"]  # confirmed straight away
    assert not (workspace / "scn_svc").exists()


def test_clean_snippet_makes_no_model_call_and_opens_no_sandbox(
    snippet: Target, workspace: Path
) -> None:
    executor, model = FakeExecutor(), ScriptedModel()
    result = _analyzer(_settings(workspace), model, executor).run(
        "s", snippet, ScanOptions(snippet="print('hello')\n")
    )
    assert result.findings == [] and model.n_calls == 0 and executor.events == []
    assert result.candidate_count == 0
    assert "no candidates" in result.summary
    assert "model analysis and verification were skipped" in result.summary
    # the plan stage (threat map) still runs - it could add sinks SAST missed - and finds none
    assert [stage.status for stage in result.stages[2:]] == ["ok", "skipped", "skipped"]
    assert result.stages[2].summary.startswith("threat map: 0 entry point(s) in 1 file(s)")
    assert all(
        "no candidates from static analysis or threat mapping" in stage.summary
        for stage in result.stages[3:]
    )


# -- Failure modes: clear, never silent ------------------------------------------------


def test_unreachable_executor_fails_the_scan_before_ingest(repo: Target, workspace: Path) -> None:
    model = ScriptedModel()
    analyzer = _analyzer(_settings(workspace), model, FakeExecutor(unreachable=True))
    with pytest.raises(PipelineError, match=r"executor unreachable at http://127\.0\.0\.1:8081"):
        analyzer.run("scn_x", repo, ScanOptions())
    assert model.n_calls == 0 and not (workspace / "scn_x").exists()


def test_scan_service_reports_the_executor_failure_in_the_scan_message(
    repo: Target, workspace: Path
) -> None:
    settings = _settings(workspace)
    analyzer = _analyzer(settings, ScriptedModel(), FakeExecutor(unreachable=True))
    registry = TargetRegistry({"fixture-repo": repo})
    service = ScanService(settings, registry, analyzer, InMemoryScanStore())
    response = service.run_scan(ScanRequest(target_id="fixture-repo"))
    assert response.status == "failed" and response.findings == []
    assert "executor unreachable at http://127.0.0.1:8081" in response.message
    assert "make executor" in response.message
    assert response.progress == "" and response.completed_at is not None
    # the same failure is visible on the live record the API and UI poll
    live = service.get_scan(response.scan_id)
    assert live is not None and live.status == "failed" and live.message == response.message
    service.close()


def test_service_backend_reports_candidate_progress_live(repo: Target, workspace: Path) -> None:
    """The orchestrator's per-candidate loop shows up in the scan record's progress log."""
    model = ScriptedModel(default=action("dismiss", reason="not reachable"))
    settings = _settings(workspace, planner_enabled=False)
    analyzer = _analyzer(settings, model)
    service = ScanService(
        settings, TargetRegistry({"fixture-repo": repo}), analyzer, store := InMemoryScanStore()
    )
    response = service.run_scan(ScanRequest(target_id="fixture-repo"))
    assert response.status == "done"
    messages = [e.message for e in response.events]
    assert "Checking the sandbox Executor and the model endpoint" in messages
    assert "Threat mapping: entry points, data flow and reachable sinks" in messages
    assert any(m.startswith("Analyzing candidate 1 of 3 - app/views.py:16") for m in messages)
    assert any(
        m.startswith("Candidate 3 of 3 dismissed:") and "not reachable" in m for m in messages
    )
    assert [s.stage for s in response.pipeline] == ["ingest", "sast", "plan", "analyze", "verify"]
    assert store.get_findings(response.scan_id) == []
    service.close()


def _model_server(models: list[str], chat_status: int = 200) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": m} for m in models]})
        return httpx.Response(chat_status, text="loading")

    return httpx.MockTransport(handle)


def test_dead_model_endpoint_fails_before_anything_is_cloned(repo: Target, workspace: Path) -> None:
    """Issues #48-#50 / #53: a down model fails the scan in preflight, not after SAST."""
    settings = _settings(workspace)
    model = ModelClient(
        settings, transport=httpx.MockTransport(lambda r: httpx.Response(503, text="loading"))
    )
    executor = FakeExecutor()
    analyzer = ServiceAnalyzer(settings, model=model, executor=executor)
    with pytest.raises(PipelineError, match=r"model service is not available .*503"):
        analyzer.run("scn_fail", repo, ScanOptions())
    assert executor.events == []  # no jail opened
    assert not (workspace / "scn_fail").exists()  # nothing cloned


def test_unserved_model_name_fails_preflight(repo: Target, workspace: Path) -> None:
    settings = _settings(workspace)
    model = ModelClient(settings, transport=_model_server(["llama3:8b"]))
    analyzer = ServiceAnalyzer(settings, model=model, executor=FakeExecutor())
    with pytest.raises(PipelineError, match=r"'qwen2.5-coder:7b' is not served .*llama3:8b"):
        analyzer.run("scn_name", repo, ScanOptions())


def test_model_failure_mid_scan_fails_the_scan_and_cleans_up(repo: Target, workspace: Path) -> None:
    settings = _settings(workspace)
    model = ModelClient(settings, transport=_model_server(["qwen2.5-coder:7b"], chat_status=503))
    executor = FakeExecutor()
    analyzer = ServiceAnalyzer(settings, model=model, executor=executor)
    with pytest.raises(PipelineError, match=r"model service failed mid-scan .*503"):
        analyzer.run("scn_fail", repo, ScanOptions())
    assert executor.events == ["create scn_fail", "destroy scn_fail"]  # jail torn down on error
    assert not (workspace / "scn_fail").exists()


def test_ingest_failure_fails_the_scan_cleanly(workspace: Path) -> None:
    model = ScriptedModel()
    analyzer = _analyzer(_settings(workspace), model)
    missing = Target(
        target_id="gone", name="gone", kind="repo", source="/no/such/dir", snapshot="n/a"
    )
    with pytest.raises(Exception, match="unsupported target source"):
        analyzer.run("scn_gone", missing, ScanOptions())
    assert model.n_calls == 0 and not (workspace / "scn_gone").exists()


def test_stages_outside_run_fail_loudly(repo: Target, workspace: Path) -> None:
    analyzer = _analyzer(_settings(workspace), ScriptedModel())
    with pytest.raises(RuntimeError, match="must run via run"):
        analyzer.sast_shortlist(repo, ScanOptions())


def test_degraded_sast_fallback_on_non_python_target_is_reported(
    tmp_path: Path, workspace: Path
) -> None:
    """Issue #101: Semgrep down + a JS target must not read as a clean scan."""
    source = tmp_path / "js-src"
    source.mkdir()
    # Inert JS: no entry point/sink, so the threat-map adds no candidate and this
    # test isolates the #101 degraded-SAST signal (Semgrep down, JS not covered by
    # the Python-only regex fallback) rather than the #90 threat-mapping path.
    (source / "util.js").write_text("const version = '1.0.0';\nmodule.exports = { version };\n")
    js_repo = Target(
        target_id="fixture-js",
        name="js",
        kind="repo",
        languages=["javascript"],
        source=str(source),
        snapshot="fixture",
    )
    model = ScriptedModel()
    analyzer = _analyzer(_settings(workspace), model)
    progress = RecordingProgress()
    result = analyzer.run("scn_js", js_repo, ScanOptions(), progress=progress)

    assert result.findings == [] and result.candidate_count == 0
    degraded = [m for m in progress.steps if m.startswith("Static analysis degraded: ")]
    assert len(degraded) == 1
    assert "javascript source was not analyzed" in degraded[0]
    assert degraded[0].endswith("results are incomplete")
    assert model.n_calls == 0  # nothing to analyze; the signal is what the scan carries
