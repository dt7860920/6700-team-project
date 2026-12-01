"""Security / correctness hardening added for the rubric fix-first items.

Covers per-owner scan access control (#1), /sca auth + rate limit + path validation (#2),
POST /scans idempotency (#3), /docs reachability (#4), Cache-Control (#5), and that GET
/health still answers while a slow request is in flight against the REAL ONO app (#10).

Nothing here needs Docker or the network (the mock backend; SCA runs offline).
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from ono.api import CachedStaticFiles, create_app
from ono.auth import SESSION_COOKIE
from ono.config import Settings
from ono.github import sign_session
from test_api import start_and_wait
from test_auth import API_TOKEN, SESSION_SECRET, auth_settings

TERMINAL = {"done", "failed"}


def _mock_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "model_backend": "mock",
        "build_info_pr_lookup": False,
    }
    base.update(overrides)
    return Settings(**base)


def _poll_done(client: TestClient, scan_id: str, timeout: float = 10.0) -> dict[str, Any]:
    """Poll a specific client's view of a scan to completion (keeps that client's cookies)."""
    deadline = time.monotonic() + timeout
    while True:
        r = client.get(f"/scans/{scan_id}")
        assert r.status_code == 200, r.text
        body: dict[str, Any] = r.json()
        if body["status"] in TERMINAL:
            return body
        assert time.monotonic() < deadline, f"scan {scan_id} still {body['status']}"
        time.sleep(0.01)


# ---------------------------------------------------------------------------
# #1 Scan ownership / access control
# ---------------------------------------------------------------------------


def _session_clients(login_a: str, login_b: str) -> tuple[TestClient, TestClient]:
    """Two clients against ONE app (shared store), each signed in as a different user."""
    app = create_app(auth_settings(), mount_ui=False)
    a = TestClient(app)
    a.cookies.set(SESSION_COOKIE, sign_session(login_a, SESSION_SECRET))
    b = TestClient(app)
    b.cookies.set(SESSION_COOKIE, sign_session(login_b, SESSION_SECRET))
    return a, b


def test_owner_can_read_but_a_different_principal_cannot() -> None:
    alice, bob = _session_clients("alice", "bob")
    with alice, bob:
        accepted = alice.post("/scans", json={"target_id": "pygoat"})
        assert accepted.status_code == 202, accepted.text
        scan_id = accepted.json()["scan_id"]
        done = _poll_done(alice, scan_id)
        assert done["status"] == "done"

        # The owner reads everything about their scan.
        assert alice.get(f"/scans/{scan_id}").status_code == 200
        findings = alice.get(f"/scans/{scan_id}/findings")
        assert findings.status_code == 200
        finding_id = findings.json()[0]["finding_id"]
        assert alice.get(f"/findings/{finding_id}").status_code == 200
        assert len(alice.get("/scans").json()["scans"]) == 1

        # A different signed-in principal cannot read or even see the scan exists.
        assert bob.get(f"/scans/{scan_id}").status_code == 404
        assert bob.get(f"/scans/{scan_id}/findings").status_code == 404
        assert bob.get(f"/findings/{finding_id}").status_code == 404
        listed = bob.get("/scans").json()
        assert listed["scans"] == [] and listed["total"] == 0


def test_anonymous_clients_are_isolated_by_owner_cookie() -> None:
    # Auth off (the open prototype): each browser gets its own opaque owner cookie, so one
    # anonymous client cannot list or read another's scan.
    app = create_app(_mock_settings(), mount_ui=False)
    a = TestClient(app)
    b = TestClient(app)
    with a, b:
        scan_id = a.post("/scans", json={"target_id": "pygoat"}).json()["scan_id"]
        assert a.get(f"/scans/{scan_id}").status_code == 200
        assert b.get(f"/scans/{scan_id}").status_code == 404
        assert b.get(f"/scans/{scan_id}/findings").status_code == 404
        assert b.get("/scans").json()["scans"] == []


# ---------------------------------------------------------------------------
# #3 Idempotency
# ---------------------------------------------------------------------------


def test_same_idempotency_key_returns_the_same_scan() -> None:
    with TestClient(create_app(_mock_settings(), mount_ui=False)) as c:
        headers = {"Idempotency-Key": "deadbeef-0001"}
        first = c.post("/scans", json={"target_id": "pygoat"}, headers=headers)
        second = c.post("/scans", json={"target_id": "pygoat"}, headers=headers)
        assert first.status_code == 202 and second.status_code == 202
        # The repeat returns the ORIGINAL scan, and no second scan was created.
        assert first.json()["scan_id"] == second.json()["scan_id"]
        assert c.get("/scans").json()["total"] == 1

        # A different key starts a genuinely new scan.
        third = c.post("/scans", json={"target_id": "pygoat"}, headers={"Idempotency-Key": "other"})
        assert third.json()["scan_id"] != first.json()["scan_id"]
        assert c.get("/scans").json()["total"] == 2

        # No key at all keeps the old behaviour (every POST is a new scan).
        fourth = c.post("/scans", json={"target_id": "pygoat"})
        assert fourth.json()["scan_id"] not in {first.json()["scan_id"], third.json()["scan_id"]}
        assert c.get("/scans").json()["total"] == 3


# ---------------------------------------------------------------------------
# #2 /sca endpoint hardening (auth + rate limit + path validation)
# ---------------------------------------------------------------------------


def test_sca_requires_auth_when_auth_required() -> None:
    app = create_app(auth_settings(sca_offline=True), mount_ui=False)
    with TestClient(app) as c:
        body = {"manifests": {"requirements.txt": "flask==0.5\n"}}
        anon = c.post("/sca", json=body)
        assert anon.status_code == 401
        assert anon.headers["www-authenticate"] == "Bearer"
        ok = c.post("/sca", json=body, headers={"Authorization": f"Bearer {API_TOKEN}"})
        assert ok.status_code == 200
        assert ok.headers["cache-control"] == "no-store"


def test_sca_is_rate_limited() -> None:
    settings = _mock_settings(rate_limit_max=2, sca_offline=True)
    with TestClient(create_app(settings, mount_ui=False)) as c:
        body = {"manifests": {"requirements.txt": "flask==0.5\n"}}
        assert c.post("/sca", json=body).status_code == 200
        assert c.post("/sca", json=body).status_code == 200
        limited = c.post("/sca", json=body)
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1


@pytest.mark.parametrize(
    "bad_path",
    [".", "..", "", "/etc/passwd", "../escape.txt", "a/../../x", "a\x00b"],
)
def test_sca_invalid_manifest_path_is_4xx_not_500(bad_path: str) -> None:
    # "." used to hit IsADirectoryError and 500; a null byte used to crash resolve() with a
    # ValueError. Every invalid path must be a clean 4xx now, never a 500.
    with TestClient(create_app(_mock_settings(sca_offline=True), mount_ui=False)) as c:
        r = c.post("/sca", json={"manifests": {bad_path: "flask==0.5\n"}})
        assert 400 <= r.status_code < 500, (bad_path, r.status_code, r.text)


def test_sca_manifest_parent_file_collision_is_4xx_not_500() -> None:
    # One key is a file ("pkg"), another makes that file a parent dir ("pkg/req.txt"): the
    # mkdir used to raise FileExistsError and 500. Must be a clean 4xx.
    with TestClient(create_app(_mock_settings(sca_offline=True), mount_ui=False)) as c:
        r = c.post("/sca", json={"manifests": {"pkg": "x", "pkg/requirements.txt": "flask==0.5\n"}})
        assert 400 <= r.status_code < 500, (r.status_code, r.text)


# ---------------------------------------------------------------------------
# #4 /docs reachable (and behind auth in production when auth is required)
# ---------------------------------------------------------------------------


def test_docs_in_production_are_behind_auth_when_required() -> None:
    app = create_app(auth_settings(environment="production"), mount_ui=False)
    with TestClient(app) as c:
        assert c.get("/docs").status_code == 401
        assert c.get("/openapi.json").status_code == 401
        auth = {"Authorization": f"Bearer {API_TOKEN}"}
        assert c.get("/docs", headers=auth).status_code == 200
        assert c.get("/openapi.json", headers=auth).status_code == 200


# ---------------------------------------------------------------------------
# #5 Cache-Control
# ---------------------------------------------------------------------------


def test_scan_result_responses_are_no_store(client: TestClient) -> None:
    done = start_and_wait(client, {"target_id": "pygoat"})
    scan_id = done["scan_id"]
    assert client.get(f"/scans/{scan_id}").headers["cache-control"] == "no-store"
    assert client.get(f"/scans/{scan_id}/findings").headers["cache-control"] == "no-store"
    assert client.get("/scans").headers["cache-control"] == "no-store"


async def test_cached_static_files_set_immutable_for_assets_and_revalidate_for_html(
    tmp_path: Any,
) -> None:
    (tmp_path / "index.html").write_text("<!doctype html><div id='root'></div>")
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "app-abc123.js").write_text("console.log(1)")
    sf = CachedStaticFiles(directory=str(tmp_path), html=True)
    scope = {"type": "http", "method": "GET", "headers": []}

    asset = await sf.get_response("assets/app-abc123.js", scope)
    assert asset.headers["cache-control"] == "public, max-age=31536000, immutable"
    html = await sf.get_response("index.html", scope)
    assert html.headers["cache-control"] == "no-cache"


# ---------------------------------------------------------------------------
# #10 health-under-load, against the REAL ONO app
# ---------------------------------------------------------------------------


async def test_health_answers_while_a_scan_request_is_in_flight() -> None:
    app = create_app(_mock_settings(), mount_ui=False)
    real = app.state.service
    gate = threading.Event()

    class SlowService:
        """Wrap the real service so POST /scans blocks in the threadpool, not the event loop."""

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def submit_scan(self, *args: Any, **kwargs: Any) -> Any:
            assert gate.wait(timeout=5), "the slow request was never released"
            return real.submit_scan(*args, **kwargs)

    app.state.service = SlowService()
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://ono") as ac:
            slow = asyncio.create_task(ac.post("/scans", json={"target_id": "pygoat"}))
            await asyncio.sleep(0.1)  # let the slow request reach the (blocked) threadpool
            health = await ac.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}
            gate.set()
            accepted = await slow
            assert accepted.status_code == 202
    finally:
        gate.set()
        real.close()
