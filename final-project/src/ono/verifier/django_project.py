"""Find a Django finding's project: the folder holding ``manage.py`` and its settings module.

The prover used to be told ``DJANGO_SETTINGS_MODULE = "<project>.settings"`` and left to
guess ``<project>``. On the answer-sheet run it guessed wrong in 7 of pygoat's 10 findings
(``introduction.settings``, ``your_project``; the real one is ``pygoat.settings``) and in
django.nV (``django_nV``; the real one is ``taskManager.settings``). Every such proof died
at import time, however good the rest of the script was. The project's own ``manage.py``
names the module, so the verifier reads it and hands it to the prover and the oracle.

The folder holding ``manage.py`` also has to be importable. Tiredful-API keeps its project
one level down (``Tiredful-API/manage.py`` with the ``Tiredful_API`` settings package), and
with only the repository root and the sink's own folder on ``sys.path`` every proof failed
on ``No module named 'Tiredful_API'``.

Host-side and read-only: it only reads files in the scan's workspace.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

__all__ = ["DjangoProject", "find_django_project"]

# os.environ.setdefault("DJANGO_SETTINGS_MODULE", "x.settings")
# os.environ["DJANGO_SETTINGS_MODULE"] = "x.settings"
_SETTINGS = re.compile(r"""DJANGO_SETTINGS_MODULE['"]\s*(?:,|\]\s*=)\s*['"]([A-Za-z_][\w.]*)['"]""")
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "site-packages", "__pycache__"}
_MAX_DEPTH = 3  # a manage.py deeper than this is a sample/vendored project, not the app
_MAX_BYTES = 64_000


@dataclass(frozen=True, slots=True)
class DjangoProject:
    project_dir: str  # the folder holding manage.py, relative to the workspace ("" = root)
    settings_module: str  # e.g. "pygoat.settings"


def find_django_project(workspace: Path, sink_file: str) -> DjangoProject | None:
    """The Django project that ``sink_file`` belongs to, or None when there is none.

    The nearest ``manage.py`` above the sink wins (a repo bundling several projects gets the
    right one); failing that, the shallowest ``manage.py`` in the repository (a sink in an
    app folder beside the project folder, as in Tiredful-API's ``Tiredful-API/health``).
    The module it names must exist as a file or package under that folder.
    """
    try:
        root = workspace.resolve()
        sink_dir = (root / sink_file).resolve().parent
    except OSError:
        return None
    candidates: list[Path] = []
    if sink_dir == root or root in sink_dir.parents:
        cur = sink_dir
        while True:
            candidates.append(cur / "manage.py")
            if cur == root:
                break
            cur = cur.parent
    candidates.extend(_shallow_manage_files(root))
    seen: set[Path] = set()
    for manage in candidates:
        if manage in seen or not manage.is_file():
            continue
        seen.add(manage)
        project = _read(manage, root)
        if project is not None:
            return project
    return None


def _shallow_manage_files(root: Path) -> list[Path]:
    found: list[tuple[int, str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and depth < _MAX_DEPTH)
        if "manage.py" in filenames:
            found.append((depth, dirpath, Path(dirpath) / "manage.py"))
    return [path for _, _, path in sorted(found)]


def _read(manage: Path, root: Path) -> DjangoProject | None:
    try:
        text = manage.read_text(encoding="utf-8", errors="replace")[:_MAX_BYTES]
    except OSError:
        return None
    match = _SETTINGS.search(text)
    if match is None:
        return None
    module = match.group(1)
    folder = manage.parent
    as_path = folder.joinpath(*module.split("."))
    if not (as_path.with_suffix(".py").is_file() or (as_path / "__init__.py").is_file()):
        return None
    rel = folder.relative_to(root).as_posix()
    return DjangoProject(project_dir="" if rel == "." else rel, settings_module=module)
