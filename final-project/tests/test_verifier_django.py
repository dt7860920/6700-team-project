"""Django targets: the verifier finds the project's own settings module and makes it work.

The answer-sheet run lost every Django proof before it reached the app:
- the scaffold said ``"<project>.settings"`` and the model guessed the name (pygoat:
  ``introduction.settings`` / ``your_project``; the real one is ``pygoat.settings``);
- Tiredful-API keeps its project one folder down, so ``Tiredful_API`` was not importable;
- pygoat's one proof that got further died on ``no such table: auth_user``.

Plus one response-handling bug that hit any language: a fenced, malformed JSON tool call was
run as the PoC script itself.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from ono.agents.model import ModelReply
from ono.agents.protocol import ParseFailure, parse_reply
from ono.agents.prover import _bare_script
from ono.agents.scaffolds import scaffold_for
from ono.models import Finding, TraceStep
from ono.verifier._oracle import run_oracle
from ono.verifier.django_project import DjangoProject, find_django_project
from ono.verifier.verify import _django_config, _django_for

_MANAGE = (
    "import os, sys\n"
    "if __name__ == '__main__':\n"
    '    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "{module}")\n'
)


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _finding(file: str) -> Finding:
    return Finding(
        finding_id="fnd_x",
        fingerprint="fp",
        scan_id="s",
        target_id="t",
        title="SQL injection",
        cwe="CWE-89",
        severity="high",
        file=file,
        line_range=(5, 5),
        trace=[TraceStep(file=file, line=5, symbol="cursor.execute", note="sink")],
        confidence=0.8,
        rung=2,
        verified=False,
        description="request.GET flows into raw SQL in views.py",
        patch_diff="",
    )


# ---------------------------------------------------------------------------
# Finding the project
# ---------------------------------------------------------------------------


def test_root_project_like_pygoat(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "manage.py": _MANAGE.format(module="pygoat.settings"),
            "pygoat/__init__.py": "",
            "pygoat/settings.py": "",
            "introduction/views.py": "",
        },
    )
    assert find_django_project(tmp_path, "introduction/views.py") == DjangoProject(
        project_dir="", settings_module="pygoat.settings"
    )


def test_project_one_folder_down_like_tiredful_api(tmp_path: Path) -> None:
    # The sink's app folder sits BESIDE the project package, under the manage.py folder.
    _write(
        tmp_path,
        {
            "Tiredful-API/manage.py": _MANAGE.format(module="Tiredful_API.settings"),
            "Tiredful-API/Tiredful_API/__init__.py": "",
            "Tiredful-API/Tiredful_API/settings.py": "",
            "Tiredful-API/health/views.py": "",
        },
    )
    found = find_django_project(tmp_path, "Tiredful-API/health/views.py")
    assert found == DjangoProject(
        project_dir="Tiredful-API", settings_module="Tiredful_API.settings"
    )
    assert _django_config(found) == {
        "django_settings": "Tiredful_API.settings",
        "django_migrate": True,
        "import_dirs": ["Tiredful-API"],
    }


def test_sink_outside_the_project_folder_finds_the_shallowest(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "web/manage.py": _MANAGE.format(module="site.settings"),
            "web/site/settings/__init__.py": "",  # a settings package works too
            "libs/sql.py": "",
            "web/site/samples/demo/x/manage.py": _MANAGE.format(module="demo.settings"),
        },
    )
    found = find_django_project(tmp_path, "libs/sql.py")
    assert found == DjangoProject(project_dir="web", settings_module="site.settings")


def test_nearest_manage_py_wins(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "manage.py": _MANAGE.format(module="outer.settings"),
            "outer/settings.py": "",
            "labs/one/manage.py": _MANAGE.format(module="one.settings"),
            "labs/one/one/settings.py": "",
            "labs/one/app/views.py": "",
        },
    )
    found = find_django_project(tmp_path, "labs/one/app/views.py")
    assert found == DjangoProject(project_dir="labs/one", settings_module="one.settings")


def test_named_module_must_exist(tmp_path: Path) -> None:
    _write(tmp_path, {"manage.py": _MANAGE.format(module="ghost.settings"), "app/views.py": ""})
    assert find_django_project(tmp_path, "app/views.py") is None


def test_not_django(tmp_path: Path) -> None:
    _write(tmp_path, {"app.py": "import flask\n"})
    assert find_django_project(tmp_path, "app.py") is None
    assert _django_config(None) == {}


def test_only_python_findings_get_a_project(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {"manage.py": _MANAGE.format(module="p.settings"), "p/settings.py": "", "t/a.html": ""},
    )
    assert _django_for(tmp_path, _finding("t/a.html")) is None
    assert _django_for(tmp_path, _finding("p/settings.py")) is not None


# ---------------------------------------------------------------------------
# The prover is told the real name
# ---------------------------------------------------------------------------


def test_scaffold_names_the_real_settings_module() -> None:
    text = scaffold_for(_finding("introduction/views.py"), "", django_settings="pygoat.settings")
    assert '"DJANGO_SETTINGS_MODULE", "pygoat.settings"' in text
    assert "<project>.settings" not in text
    assert "settings.configure()" in text  # told not to reconfigure


def test_scaffold_keeps_the_placeholder_without_a_project() -> None:
    text = scaffold_for(_finding("introduction/views.py"), "from django.http import HttpResponse")
    assert "<project>.settings" in text


# ---------------------------------------------------------------------------
# The oracle: project folder importable, settings loaded, tables created
# ---------------------------------------------------------------------------


@pytest.fixture
def restore_interpreter() -> Iterator[None]:
    path, modules, cwd = list(sys.path), set(sys.modules), Path.cwd()
    env = os.environ.get("DJANGO_SETTINGS_MODULE")
    yield
    os.chdir(cwd)
    sys.path[:] = path
    for name in set(sys.modules) - modules:
        sys.modules.pop(name, None)
    if env is None:
        os.environ.pop("DJANGO_SETTINGS_MODULE", None)
    else:
        os.environ["DJANGO_SETTINGS_MODULE"] = env


def _fake_django(deps: Path, log: Path) -> None:
    """A stand-in for the provisioned Django: records setup / migrate / close_all."""
    _write(
        deps,
        {
            "django/__init__.py": (
                "import os\n"
                f"LOG = {str(log)!r}\n"
                "def setup():\n"
                "    __import__(os.environ['DJANGO_SETTINGS_MODULE'])\n"
                "    name = os.environ['DJANGO_SETTINGS_MODULE']\n"
                "    open(LOG, 'a').write('setup ' + name + '\\n')\n"
            ),
            "django/core/__init__.py": "",
            "django/core/management/__init__.py": (
                "import django\n"
                "def call_command(name, **kw):\n"
                "    open(django.LOG, 'a').write(name + ' ' + str(kw.get('run_syncdb')) + '\\n')\n"
            ),
            "django/db/__init__.py": (
                "import django\n"
                "class _C:\n"
                "    def close_all(self):\n"
                "        open(django.LOG, 'a').write('close_all\\n')\n"
                "connections = _C()\n"
            ),
        },
    )


def _config(root: Path, **extra: object) -> dict[str, object]:
    config: dict[str, object] = {
        "cwe": "CWE-89",
        "sink_file": "Tiredful-API/health/views.py",
        "line_start": 3,
        "line_end": 3,
        "canary": "ONOcafebabe",
        "poc": str(root / ".ono" / "poc.py"),
    }
    config.update(extra)
    return config


_TIREDFUL = {
    "Tiredful-API/manage.py": _MANAGE.format(module="Tiredful_API.settings"),
    "Tiredful-API/Tiredful_API/__init__.py": "",
    "Tiredful-API/Tiredful_API/settings.py": "DEBUG = True\n",
    "Tiredful-API/health/__init__.py": "",
    "Tiredful-API/health/views.py": (
        "import sqlite3\n"
        "def lookup(q):\n"
        "    return sqlite3.connect(':memory:').execute(\"SELECT '\" + q + \"'\").fetchall()\n"
    ),
}


@pytest.mark.usefixtures("restore_interpreter")
def test_oracle_imports_the_project_folder_and_migrates(tmp_path: Path) -> None:
    root, deps, log = tmp_path / "ws", tmp_path / "deps", tmp_path / "django.log"
    _write(root, _TIREDFUL)
    _fake_django(deps, log)
    # The PoC the model wrote on the live run: the project's own package, imported bare.
    (root / ".ono").mkdir()
    (root / ".ono" / "poc.py").write_text(
        "import os, django\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tiredful_API.settings")\n'
        "django.setup()\n"
        "import Tiredful_API.settings\n"
        "from health import views\n"
        "views.lookup(os.environ['ONO_PAYLOAD'])\n"
    )
    result = run_oracle(
        _config(
            root,
            sys_path=[str(deps)],
            import_dirs=["Tiredful-API"],
            django_settings="Tiredful_API.settings",
            django_migrate=True,
        ),
        str(root),
    )
    assert result["poc_error"] == "", result["poc_error"]
    assert result["fired"] is True
    assert result["setup"] == "DJANGO_SETTINGS_MODULE=Tiredful_API.settings; migrated"
    assert log.read_text().splitlines()[:3] == [
        "setup Tiredful_API.settings",
        "migrate True",
        "close_all",
    ]


@pytest.mark.usefixtures("restore_interpreter")
def test_without_the_project_folder_the_same_poc_fails(tmp_path: Path) -> None:
    root, deps, log = tmp_path / "ws", tmp_path / "deps", tmp_path / "django.log"
    _write(root, _TIREDFUL)
    _fake_django(deps, log)
    (root / ".ono").mkdir()
    (root / ".ono" / "poc.py").write_text("import Tiredful_API.settings\n")
    result = run_oracle(_config(root, sys_path=[str(deps)]), str(root))
    assert "No module named 'Tiredful_API'" in result["poc_error"]
    assert result["setup"] == ""


@pytest.mark.usefixtures("restore_interpreter")
def test_a_failing_migration_never_stops_the_poc(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    _write(root, _TIREDFUL)  # no django installed at all
    (root / ".ono").mkdir()
    (root / ".ono" / "poc.py").write_text("print('ran')\n")
    result = run_oracle(
        _config(
            root,
            import_dirs=["Tiredful-API", "../outside"],
            django_settings="Tiredful_API.settings",
            django_migrate=True,
        ),
        str(root),
    )
    assert result["poc_stdout"].strip() == "ran"
    assert result["setup"].startswith(
        "DJANGO_SETTINGS_MODULE=Tiredful_API.settings; migrate failed"
    )
    assert os.path.realpath(tmp_path / "outside") not in sys.path


@pytest.mark.usefixtures("restore_interpreter")
def test_settings_module_is_only_a_default(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    _write(root, _TIREDFUL)
    (root / ".ono").mkdir()
    (root / ".ono" / "poc.py").write_text(
        "import os\nprint(os.environ['DJANGO_SETTINGS_MODULE'])\n"
    )
    os.environ["DJANGO_SETTINGS_MODULE"] = "chosen.settings"
    result = run_oracle(_config(root, django_settings="Tiredful_API.settings"), str(root))
    assert result["poc_stdout"].strip() == "chosen.settings"


# ---------------------------------------------------------------------------
# A malformed JSON tool call is not a script
# ---------------------------------------------------------------------------

# Both shapes from the live run: a backtick string (dvws-node storage.js) and an
# unescaped double quote inside the code string (DVGA core/views.py).
_BROKEN = [
    '```json\n{\n  "tool": "submit_poc",\n  "args": {\n    "code": `\nconst x = 1;\n`\n  }\n}\n```',
    '```\n{\n  "tool": "submit_poc",\n  "args": {"code": "c.get(\'/q\', {\'q\': "a"})"}\n}\n```',
]


@pytest.mark.parametrize("reply", _BROKEN)
def test_malformed_json_action_is_sent_back_not_run(reply: str) -> None:
    parsed = parse_reply(ModelReply(text=reply))
    assert isinstance(parsed, ParseFailure)
    assert "not valid JSON" in parsed.hint and "backtick" in parsed.hint
    assert _bare_script(reply) is None


def test_a_plain_fenced_script_is_still_accepted() -> None:
    reply = "```python\nimport os\nprint(os.environ['ONO_PAYLOAD'])\n```"
    call = _bare_script(reply)
    assert call is not None and call.args["code"].startswith("import os")
    # and a script that merely contains a dict literal is not mistaken for a JSON action
    reply = '```python\nimport os\nd = {"name": os.environ["ONO_PAYLOAD"]}\n```'
    assert _bare_script(reply) is not None
