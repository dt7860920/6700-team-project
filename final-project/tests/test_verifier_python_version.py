"""The verifier jail runs the target's own Python: detection, era dating, image selection."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import SecretStr

from agentfakes import FakeExecExecutor, ScriptedModel, action
from ono.agents.definitions import FIXER, PROVER
from ono.config import Settings
from ono.executor import _builder
from ono.executor.models import RUNTIME_PATTERN
from ono.executor.sandbox import JailConfig, builder_image_for, select_image
from ono.models import Finding, finding_id_for, fingerprint_for
from ono.verifier import GradedVerifier
from ono.verifier import python_version as pv


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        (".python-version", "3.11.4\n", "3.11"),
        ("runtime.txt", "python-3.9.5\n", "3.9"),
        ("Pipfile", '[requires]\npython_version = "3.8"\n', "3.8"),
        ("Dockerfile", "FROM python:3.11-alpine as builder\nRUN pip install x\n", "3.11"),
        ("Dockerfile", "FROM --platform=linux/amd64 docker.io/library/python:3.7-slim\n", "3.7"),
        ("Dockerfile", "FROM node:20\n", None),
    ],
)
def test_declared_python(tmp_path: Path, name: str, text: str, expected: str | None) -> None:
    (tmp_path / name).write_text(text)
    assert pv.declared_python(tmp_path) == expected


def test_most_specific_declaration_wins(tmp_path: Path) -> None:
    (tmp_path / "runtime.txt").write_text("python-3.9.5\n")  # pygoat: both, 3.9 is the runtime
    (tmp_path / "Dockerfile").write_text("FROM python:3.11.0b1-buster\n")
    assert pv.declared_python(tmp_path) == "3.9"


@pytest.mark.parametrize(
    ("cutoff", "expected"),
    [("2023-02-09", "3.10"), ("2023-10-25", "3.11"), ("2026-12-01", "3.13"), ("2015-01-01", "3.6")],
)
def test_python_of_era_leaves_a_year_for_wheels(cutoff: str, expected: str) -> None:
    assert pv.python_of_era(cutoff) == expected


def test_era_dates_the_repo_by_its_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "requirements.txt").write_text("sqlalchemy==2.0.2\nflask\n")
    seen: list[list[str]] = []

    def fake_cutoff(lines: list[str], deadline: float) -> str:
        seen.append(lines)
        return "2023-02-09"

    monkeypatch.setattr(_builder, "era_cutoff", fake_cutoff)
    assert pv.target_python(tmp_path) == "3.10"
    assert seen == [["sqlalchemy==2.0.2", "flask"]]
    assert pv.target_python(tmp_path, era=False) is None  # the switch keeps PyPI out


def test_no_manifest_means_no_era_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_builder, "era_cutoff", lambda *a: pytest.fail("looked up PyPI"))
    assert pv.target_python(tmp_path) is None


@pytest.mark.parametrize(
    ("runtime", "jail", "builder"),
    [
        ("python", "python:3.13-slim", "ghcr.io/astral-sh/uv:python3.13-bookworm"),
        ("python3.11", "python:3.11-slim", "ghcr.io/astral-sh/uv:python3.11-bookworm"),
        ("python3.7", "python:3.9-slim", "ghcr.io/astral-sh/uv:python3.9-bookworm"),  # raised
        ("python3.14", "python:3.13-slim", "ghcr.io/astral-sh/uv:python3.13-bookworm"),  # above
    ],
)
def test_python_runtime_picks_a_configured_image(runtime: str, jail: str, builder: str) -> None:
    cfg = JailConfig()
    assert select_image(cfg, runtime) == jail
    assert builder_image_for(cfg, jail) == builder


def test_only_configured_versions_are_selectable() -> None:
    cfg = JailConfig(python_versions=("3.11",))
    assert select_image(cfg, "python3.9") == "python:3.11-slim"
    assert select_image(cfg, "python3.12") == cfg.image


@pytest.mark.parametrize("runtime", ["python", "python3.11", "node", "php"])
def test_runtime_pattern_accepts(runtime: str) -> None:
    assert re.match(RUNTIME_PATTERN, runtime)


@pytest.mark.parametrize("runtime", ["python2.7", "python3", "python3.11-slim", "ruby", "evil:1"])
def test_runtime_pattern_rejects(runtime: str) -> None:
    assert not re.match(RUNTIME_PATTERN, runtime)


def test_verifier_asks_for_the_targets_python(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("import os\nos.system('echo ' + input())\n")
    (ws / ".python-version").write_text("3.11\n")
    finding = Finding(
        finding_id=finding_id_for("scn_pyv", "t", "app.py", 2, "CWE-78"),
        fingerprint=fingerprint_for("t", "app.py", 2, "CWE-78"),
        scan_id="scn_pyv",
        target_id="t",
        title="command injection",
        cwe="CWE-78",
        severity="high",
        file="app.py",
        line_range=(2, 2),
        trace=[],
        confidence=0.8,
        rung=2,
        verified=False,
        description="x",
        patch_diff="",
    )

    def script(messages: list[dict[str, object]], tools: object) -> str:
        if messages[0]["content"] == PROVER.system_prompt:
            return action("submit_poc", code="print(1)\n", how="noop")
        assert messages[0]["content"] == FIXER.system_prompt
        return action("submit_patch", diff="", summary="noop")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        max_verifier_retries=1,
    )
    executor = FakeExecExecutor()
    GradedVerifier(settings, model=ScriptedModel(script=script), executor=executor).verify(
        "scn_pyv", ws, [finding]
    )
    assert executor.runtimes == ["python3.11"]


def _js_and_py_findings(ws: Path) -> list[Finding]:
    def make(path: str, cwe: str) -> Finding:
        return Finding(
            finding_id=finding_id_for("scn_rt", "t", path, 1, cwe),
            fingerprint=fingerprint_for("t", path, 1, cwe),
            scan_id="scn_rt",
            target_id="t",
            title="x",
            cwe=cwe,
            severity="high",
            file=path,
            line_range=(1, 1),
            trace=[],
            confidence=0.8,
            rung=2,
            verified=False,
            description="x",
            patch_diff="",
        )

    (ws / "sqli" / "static" / "js").mkdir(parents=True)
    (ws / "sqli" / "static" / "js" / "materialize.js").write_text("eval(location.hash)\n")
    (ws / "sqli" / "dao.py").write_text("x = 1\n")
    (ws / ".python-version").write_text("3.11\n")
    return [make("sqli/dao.py", "CWE-89"), make("sqli/static/js/materialize.js", "CWE-94")]


@pytest.mark.parametrize(("package_json", "expected"), [(False, "python3.11"), (True, "node")])
def test_only_a_node_app_js_finding_picks_the_node_jail(
    tmp_path: Path, package_json: bool, expected: str
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    findings = _js_and_py_findings(ws)
    if package_json:  # the JS file now belongs to a Node app
        (ws / "package.json").write_text("{}\n")

    def script(messages: list[dict[str, object]], tools: object) -> str:
        if messages[0]["content"] == PROVER.system_prompt:
            return action("submit_poc", code="print(1)\n", how="noop")
        return action("submit_patch", diff="", summary="noop")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        max_verifier_retries=1,
    )
    executor = FakeExecExecutor()
    GradedVerifier(settings, model=ScriptedModel(script=script), executor=executor).verify(
        "scn_rt", ws, findings
    )
    assert executor.runtimes == [expected]
