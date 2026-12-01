"""Which Python a target repository runs on, so its pinned dependencies build and import.

An old app's exact pins are frozen to the Python of their day: on a newer interpreter they
may have no wheel and fail to compile (greenlet 2.0.2 on 3.13) or import and then crash
(SQLAlchemy 2.0.2 on 3.13). The verifier therefore asks the Executor for a jail running the
target's own Python (``runtime="pythonX.Y"``; the Executor maps it onto the versions it
allows). The version comes from what the repository declares, else from the era of its pins.
"""

from __future__ import annotations

import datetime as _dt
import re
import time
from pathlib import Path

from ono.executor import _builder

# (file at the repo root, pattern whose groups are major and minor), most specific first.
_DECLARED: tuple[tuple[str, re.Pattern[str]], ...] = (
    (".python-version", re.compile(r"^\s*(?:python-?)?(\d+)\.(\d+)", re.M)),
    ("runtime.txt", re.compile(r"^\s*python-(\d+)\.(\d+)", re.M)),
    ("Pipfile", re.compile(r"""^\s*python_(?:full_)?version\s*=\s*["'](\d+)\.(\d+)""", re.M)),
    (
        "Dockerfile",
        re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(?:\S+/)?python:(\d+)\.(\d+)", re.M | re.I),
    ),
)

# First-release dates of each CPython minor version.
_RELEASED: tuple[tuple[str, _dt.date], ...] = (
    ("3.6", _dt.date(2016, 12, 23)),
    ("3.7", _dt.date(2018, 6, 27)),
    ("3.8", _dt.date(2019, 10, 14)),
    ("3.9", _dt.date(2020, 10, 5)),
    ("3.10", _dt.date(2021, 10, 4)),
    ("3.11", _dt.date(2022, 10, 24)),
    ("3.12", _dt.date(2023, 10, 2)),
    ("3.13", _dt.date(2024, 10, 7)),
)
# Wheels for a new Python trail its release by months, so an app is matched to the newest
# Python that had been out this long when its newest pin was published.
_WHEEL_LAG = _dt.timedelta(days=365)
_ERA_BUDGET_S = 15.0


def declared_python(root: Path) -> str | None:
    """The ``X.Y`` the repository declares at its root, if any."""
    for name, pattern in _DECLARED:
        try:
            text = (root / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = pattern.search(text)
        if match:
            return f"{match[1]}.{match[2]}"
    return None


def python_of_era(cutoff: str) -> str:
    """The newest Python released at least ``_WHEEL_LAG`` before ``cutoff`` (``YYYY-MM-DD``)."""
    limit = _dt.date.fromisoformat(cutoff) - _WHEEL_LAG
    fits = [version for version, released in _RELEASED if released <= limit]
    return fits[-1] if fits else _RELEASED[0][0]


def era_python(root: Path) -> str | None:
    """The Python of the era the repository's exact pins date it to (PyPI); ``None`` without."""
    sets, _, _ = _builder.plan_installs(str(root), _builder.find_manifests(str(root)))
    lines = [req for item in sets for req in item.requirements]
    cutoff = _builder.era_cutoff(lines, time.monotonic() + _ERA_BUDGET_S) if lines else None
    return python_of_era(cutoff) if cutoff else None


def target_python(root: Path, *, era: bool = True) -> str | None:
    """``X.Y`` to verify ``root`` on: declared, else (``era``) dated by its pins, else ``None``."""
    return declared_python(root) or (era_python(root) if era else None)
