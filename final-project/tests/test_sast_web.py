"""Dockerfile / HTML / CSS coverage in the SAST stage.

These file types used to be invisible to Ono's own scanning: GitHub reported them as
unsupported languages, no Semgrep pack was appended for them (the registry has no HTML or
CSS pack at all), and the regex fallback walked ``.py`` files only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from ono import sast, sources
from ono.agents.definitions import ANALYST

DOCKERFILE = """\
FROM node:22
ENV DB_PASSWORD=hunter2
ADD https://example.com/tool.tgz /opt/
RUN curl -fsSL https://example.com/install.sh | sh
USER root
CMD ["node", "app.js"]
"""

HTML = """\
<html ng-app="dvws">
<script src="http://cdn.example.com/a.js"></script>
<script src="https://cdn.example.com/b.js"></script>
<script src="https://cdn.example.com/c.js" integrity="sha384-x"></script>
<script src="/local.js"></script>
<form action="http://example.com/login"></form>
<a href="https://x" target="_blank">bad</a>
<a href="https://x" target="_blank" rel="noopener">ok</a>
<div ng-bind-html="bio"></div>
<a href="javascript:alert(1)">x</a>
</html>
"""

CSS = """\
@import url("http://fonts.example.com/f.css");
body { background: url(http://img.example.com/x.png); }
div { width: expression(alert(1)); }
a { background: url(https://ok.example.com/x.png); }
"""


@pytest.fixture
def web_repo(tmp_path: Path) -> Path:
    (tmp_path / "Dockerfile").write_text(DOCKERFILE)
    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "index.html").write_text(HTML)
    (tmp_path / "public" / "s.css").write_text(CSS)
    return tmp_path


@pytest.fixture
def no_semgrep(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(root: Path, rulesets: Any) -> dict[str, object]:
        raise sast.SemgrepUnavailableError("semgrep is not installed")

    monkeypatch.setattr(sast, "run_semgrep", unavailable)


# -- Language detection + Semgrep configs ------------------------------------------------


def test_github_languages_for_docker_html_css_are_supported() -> None:
    assert {"Dockerfile", "HTML", "CSS"} <= sources.SUPPORTED_LANGUAGES


def test_public_github_targets_declare_the_new_languages() -> None:
    target = sources.target_from_public_github("https://github.com/owner/repo")
    assert {"dockerfile", "html", "css"} <= set(target.languages)


def test_language_packs_cover_docker_html_css() -> None:
    assert sast.LANGUAGE_PACKS["dockerfile"] == "p/dockerfile"
    for lang in ("html", "css"):
        path = Path(sast.LANGUAGE_PACKS[lang])
        assert path.is_file(), f"bundled {lang} rules missing at {path}"
        assert path.parent == sast.BUNDLED_RULES_DIR


def test_shortlist_appends_the_new_configs_to_semgrep(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[list[str]] = []

    def fake(root: Path, rulesets: Any) -> dict[str, object]:
        seen.append(list(rulesets))
        return {"results": [], "errors": []}

    monkeypatch.setattr(sast, "run_semgrep", fake)
    sast.shortlist(
        tmp_path,
        rulesets=["p/owasp-top-ten"],
        languages=["Dockerfile", "HTML", "CSS"],
        max_candidates=20,
    )
    assert seen == [
        [
            "p/owasp-top-ten",
            "p/dockerfile",
            sast.LANGUAGE_PACKS["html"],
            sast.LANGUAGE_PACKS["css"],
        ]
    ]


@pytest.mark.parametrize("name", ["html.yaml", "css.yaml"])
def test_bundled_rules_are_valid_and_every_rule_has_a_cwe(name: str) -> None:
    doc = yaml.safe_load((sast.BUNDLED_RULES_DIR / name).read_text())
    rules = doc["rules"]
    assert rules
    for rule in rules:
        assert rule["id"].startswith("ono.")
        assert rule["languages"] == ["generic"]
        assert rule["paths"]["include"]
        assert rule["severity"] in {"ERROR", "WARNING", "INFO"}
        # parse_semgrep_results drops results whose metadata has no CWE
        assert sast.normalize_cwe(rule["metadata"]["cwe"]) is not None
        re.compile(rule["pattern-regex"])


# -- Regex fallback ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["Dockerfile", "dockerfile", "Dockerfile.prod", "api.dockerfile", "Containerfile"],
)
def test_dockerfiles_are_recognised_by_name(name: str) -> None:
    assert sast.is_dockerfile(name)


@pytest.mark.parametrize("name", ["docker-compose.yml", "dockerfile_notes.md", "app.py"])
def test_other_files_are_not_dockerfiles(name: str) -> None:
    assert not sast.is_dockerfile(name)


def test_regex_fallback_scans_dockerfile_html_and_css(web_repo: Path) -> None:
    hits = {(c.file, c.line, c.cwe_hint) for c in sast.regex_scan(web_repo)}
    assert hits == {
        ("Dockerfile", 2, "CWE-798"),  # ENV DB_PASSWORD=...
        ("Dockerfile", 3, "CWE-829"),  # ADD https://...
        ("Dockerfile", 4, "CWE-494"),  # curl ... | sh
        ("Dockerfile", 5, "CWE-250"),  # USER root
        ("public/index.html", 2, "CWE-829"),  # script over http
        ("public/index.html", 3, "CWE-353"),  # no integrity
        ("public/index.html", 6, "CWE-319"),  # form over http
        ("public/index.html", 7, "CWE-1022"),  # target=_blank, no rel
        ("public/index.html", 9, "CWE-79"),  # ng-bind-html
        ("public/index.html", 10, "CWE-79"),  # javascript: URL
        ("public/s.css", 1, "CWE-829"),  # @import over http
        ("public/s.css", 2, "CWE-319"),  # url(http://...)
        ("public/s.css", 3, "CWE-79"),  # expression()
    }


def test_python_patterns_do_not_run_on_markup(tmp_path: Path) -> None:
    (tmp_path / "page.html").write_text("<p>os.system('ls ' + d)</p>\n")
    assert sast.regex_scan(tmp_path) == []


def test_fallback_with_only_docker_html_css_is_not_degraded(
    no_semgrep: None, web_repo: Path
) -> None:
    result = sast.shortlist(
        web_repo, rulesets=["p/x"], languages=["dockerfile", "html", "css"], max_candidates=50
    )
    assert result.engine == "regex"
    assert result.degraded == ""
    assert {c.file for c in result.candidates} == {
        "Dockerfile",
        "public/index.html",
        "public/s.css",
    }


# -- Analyst guidance --------------------------------------------------------------------


def test_analyst_prompt_explains_config_and_markup_files() -> None:
    prompt = ANALYST.system_prompt
    assert "Dockerfile, HTML, CSS" in prompt
    assert "no request input to trace" in prompt


# -- Real Semgrep over the bundled rules (offline: local rule files only) ----------------


@pytest.mark.skipif(sast.semgrep_executable() is None, reason="semgrep is not installed")
def test_bundled_rules_run_under_real_semgrep(web_repo: Path) -> None:
    data = sast.run_semgrep(web_repo, [sast.LANGUAGE_PACKS["html"], sast.LANGUAGE_PACKS["css"]])
    candidates, dropped = sast.parse_semgrep_results(data, web_repo)
    assert dropped == []
    got = {(c.file, c.line, c.rule.rsplit(".", 1)[-1]) for c in candidates}
    assert got == {
        ("public/index.html", 2, "script-src-plain-http"),
        ("public/index.html", 2, "external-script-missing-integrity"),
        ("public/index.html", 3, "external-script-missing-integrity"),
        ("public/index.html", 6, "form-action-plain-http"),
        ("public/index.html", 7, "target-blank-without-noopener"),
        ("public/index.html", 9, "raw-html-binding"),
        ("public/index.html", 10, "javascript-url"),
        ("public/s.css", 1, "import-plain-http"),
        ("public/s.css", 2, "url-plain-http"),
        ("public/s.css", 3, "script-in-style"),
    }


# -- The candidate cap: config / markup hits only fill slots code leaves free ------------


def _cands(files: list[str]) -> list[sast.Candidate]:
    return [sast.Candidate(file=f, line=1, cwe_hint="CWE-79", rule="r") for f in files]


def test_cap_queue_cuts_config_and_markup_before_code() -> None:
    # Non-code ranked first must still lose its slots to code ranked after it.
    queue = _cands(["Dockerfile", ".github/workflows/ci.yml", *[f"src/a{i}.js" for i in range(8)]])
    assert [c.file for c in sast.cap_queue(queue, 8)] == [f"src/a{i}.js" for i in range(8)]


def test_cap_queue_fills_leftover_slots_with_non_code_in_order() -> None:
    queue = _cands(["Dockerfile", "src/a.js", "public/a.html", "k8s/x.yaml", "src/b.py", "s.css"])
    # 2 code hits, 4 slots: the first 2 non-code hits fill the rest; original order kept.
    kept = [c.file for c in sast.cap_queue(queue, 4)]
    assert kept == ["Dockerfile", "src/a.js", "public/a.html", "src/b.py"]


@pytest.mark.parametrize(
    ("file", "non_code"),
    [
        ("Dockerfile", True),
        ("api.Dockerfile", True),
        ("public/index.html", True),
        ("templates.html", True),
        ("views/x.css", True),
        ("views/a.EJS", False),  # server-side templates compete with code
        ("app/Templates/b.HTML", False),
        ("templates/base.html", False),
        ("s.scss", True),
        (".github/workflows/ci.yml", True),
        ("compose.YAML", True),
        ("app.js", False),
        ("yml.py", False),
        ("Makefile", False),
    ],
)
def test_is_config_or_markup(file: str, non_code: bool) -> None:
    assert sast.is_config_or_markup(file) is non_code


def test_cap_queue_is_a_plain_slice_when_nothing_is_cut() -> None:
    queue = _cands(["a.js", "Dockerfile"])
    assert sast.cap_queue(queue, 5) == queue


def test_cap_queue_ranks_server_templates_with_code() -> None:
    queue = _cands(["index.html", "views/a.ejs", "templates/b.html", "src/a.js", "src/b.js"])
    assert [c.file for c in sast.cap_queue(queue, 3)] == [
        "views/a.ejs",
        "templates/b.html",
        "src/a.js",
    ]


def test_cap_queue_is_a_plain_slice_for_code_only_queues() -> None:
    queue = _cands([f"a{i}.py" for i in range(10)])
    assert [c.file for c in sast.cap_queue(queue, 4)] == ["a0.py", "a1.py", "a2.py", "a3.py"]


def test_threat_map_cut_drops_markup_before_code(tmp_path: Path) -> None:
    from ono.planning import threat_map

    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "index.html").write_text(HTML)
    sinks = "\n".join(f"exec(req.query.c{i});" for i in range(12))
    (tmp_path / "app.js").write_text(sinks + "\n")
    queue = [
        sast.Candidate(file="app.js", line=i + 1, cwe_hint="CWE-78", rule="js") for i in range(12)
    ]
    queue.append(sast.Candidate(file="public/index.html", line=9, cwe_hint="CWE-79", rule="html"))
    result = threat_map(tmp_path, queue, max_candidates=8, deadline_s=30)
    assert len(result.queue) == 8 and result.cut == 5
    assert "public/index.html" not in {c.file for c in result.queue}
    # ... but with room to spare it stays.
    roomy = threat_map(tmp_path, queue, max_candidates=13, deadline_s=30)
    assert "public/index.html" in {c.file for c in roomy.queue}
