"""The version badge's data: branch / commit / PR, from env, git and GitHub (mocked)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from ono import buildinfo
from ono.buildinfo import BuildInfo, BuildInfoProvider, lookup_pr, read_local


def test_env_overrides_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ONO_GIT_BRANCH", "feat/x")
    monkeypatch.setenv("ONO_GIT_COMMIT", "abcdef1234567890")
    monkeypatch.setenv("ONO_PR_NUMBER", "147")
    info = read_local()
    assert (info.branch, info.commit, info.pr_number) == ("feat/x", "abcdef123456", 147)


def test_reads_this_checkout_without_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ONO_GIT_BRANCH", "ONO_GIT_COMMIT", "ONO_PR_NUMBER"):
        monkeypatch.delenv(name, raising=False)
    info = read_local()  # the test suite runs inside a git checkout (CI and locally)
    assert info.commit is None or len(info.commit) >= 7


@pytest.mark.parametrize(
    ("remote", "repo"),
    [
        ("https://github.com/dt7860920/6700-team-project.git", "dt7860920/6700-team-project"),
        ("git@github.com:dt7860920/6700-team-project.git", "dt7860920/6700-team-project"),
        ("https://gitlab.com/a/b.git", None),
    ],
)
def test_remote_parsing(monkeypatch: pytest.MonkeyPatch, remote: str, repo: str | None) -> None:
    real = buildinfo._git
    monkeypatch.setattr(
        buildinfo, "_git", lambda *a: remote if a[:2] == ("config", "--get") else real(*a)
    )
    assert read_local().repo == repo


class _Resp:
    def __init__(self, payload: Any, status: int = 200) -> None:
        self._payload, self.status_code = payload, status

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("x", request=httpx.Request("GET", "u"), response=None)  # type: ignore[arg-type]

    def json(self) -> Any:
        return self._payload


def test_lookup_pr_queries_the_branch_head(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_get(url: str, **kw: Any) -> _Resp:
        seen.update(url=url, params=kw["params"])
        return _Resp([{"number": 147}])

    monkeypatch.setattr(httpx, "get", fake_get)
    info = BuildInfo(branch="feat/findings-export", repo="dt7860920/6700-team-project")
    assert lookup_pr(info) == 147
    assert seen["url"].endswith("/repos/dt7860920/6700-team-project/pulls")
    assert seen["params"]["head"] == "dt7860920:feat/findings-export"


@pytest.mark.parametrize(
    "info",
    [BuildInfo(branch="main", repo="o/r"), BuildInfo(branch="feat/x", repo=None), BuildInfo()],
)
def test_lookup_pr_skips_default_branch_and_unknown_repo(
    monkeypatch: pytest.MonkeyPatch, info: BuildInfo
) -> None:
    monkeypatch.setattr(httpx, "get", lambda *a, **k: pytest.fail("no request expected"))
    assert lookup_pr(info) is None


def test_lookup_pr_failure_is_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> _Resp:
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(httpx, "get", boom)
    assert lookup_pr(BuildInfo(branch="feat/x", repo="o/r")) is None
    for payload in ([], ["oops"], {"message": "rate limited"}, [{"number": "7"}]):
        monkeypatch.setattr(httpx, "get", lambda *a, payload=payload, **k: _Resp(payload))
        assert lookup_pr(BuildInfo(branch="feat/x", repo="o/r")) is None


def test_provider_fills_pr_in_background(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(buildinfo, "lookup_pr", lambda info, timeout_s: 146)
    provider = BuildInfoProvider(BuildInfo(branch="feat/x", commit="abc1234", repo="o/r"))
    provider._fill_pr()
    assert provider.current.pr_number == 146
    assert provider.current.pr_url == "https://github.com/o/r/pull/146"


def test_info_exposes_build_fields(client: TestClient) -> None:
    body = client.get("/info").json()
    for key in ("git_branch", "git_commit", "pr_number", "pr_url"):
        assert key in body


def test_provider_retries_a_failed_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([None, 147])
    monkeypatch.setattr(buildinfo, "lookup_pr", lambda info, timeout_s: next(answers))
    monkeypatch.setattr(buildinfo.time, "sleep", lambda s: None)
    provider = BuildInfoProvider(BuildInfo(branch="feat/x", repo="o/r"))
    provider._fill_pr()
    assert provider.current.pr_number == 147
