"""Which code is running: version, git branch, commit and (best effort) the PR it belongs to.

Shown in the UI's corner so a deployed instance says at a glance which branch it serves.

* Branch and commit come from ``git`` run in this package's own checkout, read once.
* A Docker image has no ``.git`` (``.dockerignore``), so ``ONO_GIT_BRANCH`` /
  ``ONO_GIT_COMMIT`` / ``ONO_PR_NUMBER`` override everything.
* The PR number is looked up ONCE, in a background thread at startup, from GitHub's public
  REST API (``GET /repos/{owner}/{repo}/pulls?head=owner:branch&state=all``) when ``origin``
  is a github.com repository and the branch is not the default one. Unauthenticated, up to
  3 tries of 8 s, failures ignored: the badge simply shows no number. Off with
  ``BUILD_INFO_PR_LOOKUP=false``.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

import httpx

log = logging.getLogger(__name__)

_HERE = Path(__file__).resolve().parent
_DEFAULT_BRANCHES = frozenset({"main", "master", "HEAD"})
_GITHUB_REMOTE = re.compile(
    r"github\.com[:/](?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


@dataclass(frozen=True, slots=True)
class BuildInfo:
    """Which code is running: branch, commit, origin repo, and (if known) its PR."""

    branch: str | None = None
    commit: str | None = None
    repo: str | None = None  # "owner/name" when origin is on github.com
    pr_number: int | None = None

    @property
    def pr_url(self) -> str | None:
        """The GitHub PR URL, once both ``repo`` and ``pr_number`` are known."""
        if self.repo and self.pr_number:
            return f"https://github.com/{self.repo}/pull/{self.pr_number}"
        return None


def _git(*args: str) -> str | None:
    """Run ``git <args>`` in this package's checkout; the trimmed stdout, or ``None`` on failure."""
    try:
        out = subprocess.run(
            ["git", *args], cwd=_HERE, capture_output=True, text=True, timeout=2, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = out.stdout.strip()
    return value if out.returncode == 0 and value else None


def read_local() -> BuildInfo:
    """Branch / commit / repo from the environment, else from git (no network)."""
    branch = os.environ.get("ONO_GIT_BRANCH") or _git("rev-parse", "--abbrev-ref", "HEAD")
    commit = os.environ.get("ONO_GIT_COMMIT") or _git("rev-parse", "--short", "HEAD")
    remote = _git("config", "--get", "remote.origin.url") or ""
    match = _GITHUB_REMOTE.search(remote)
    repo = f"{match['owner']}/{match['repo']}" if match else None
    pr_env = os.environ.get("ONO_PR_NUMBER", "")
    pr = int(pr_env) if pr_env.isdigit() else None
    return BuildInfo(branch=branch, commit=commit[:12] if commit else None, repo=repo, pr_number=pr)


def lookup_pr(info: BuildInfo, *, timeout_s: float = 3.0) -> int | None:
    """The newest PR whose head is ``info.branch`` in ``info.repo``, or None."""
    if not info.repo or not info.branch or info.branch in _DEFAULT_BRANCHES:
        return None
    owner = info.repo.split("/", 1)[0]
    try:
        resp = httpx.get(
            f"https://api.github.com/repos/{info.repo}/pulls",
            params={"head": f"{owner}:{info.branch}", "state": "all", "per_page": 1},
            headers={"Accept": "application/vnd.github+json", "User-Agent": "ono-buildinfo"},
            timeout=timeout_s,
        )
        resp.raise_for_status()
        pulls = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.info("buildinfo: PR lookup for %s skipped (%s)", info.branch, exc)
        return None
    first = pulls[0] if isinstance(pulls, list) and pulls else None
    number = first.get("number") if isinstance(first, dict) else None
    return number if isinstance(number, int) else None


class BuildInfoProvider:
    """Holds the current :class:`BuildInfo`; :meth:`start` fills in the PR number later.
    (Swapping one frozen object reference is atomic: no lock needed.)"""

    def __init__(self, info: BuildInfo | None = None) -> None:
        """Seed ``current`` with ``info``, or read it from the environment/git if omitted."""
        self.current = info if info is not None else read_local()

    def start(self) -> None:
        """Look up the PR number in a daemon thread (no-op when already known)."""
        if self.current.pr_number is None:
            threading.Thread(target=self._fill_pr, name="ono-buildinfo", daemon=True).start()

    def _fill_pr(self, attempts: int = 3, timeout_s: float = 8.0) -> None:
        """Retry :func:`lookup_pr` up to ``attempts`` times, updating ``current`` on success."""
        # Off the request path, so it can wait out a slow first call to GitHub.
        for attempt in range(attempts):
            if (number := lookup_pr(self.current, timeout_s=timeout_s)) is not None:
                self.current = replace(self.current, pr_number=number)
                return
            if attempt + 1 < attempts:
                time.sleep(2.0)
