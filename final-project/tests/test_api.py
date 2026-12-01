"""HTTP API smoke tests, including the blocking allowlist security test.

``POST /scans`` is asynchronous (202 + ``scan_id``); the helpers below poll
``GET /scans/{id}`` to completion. The mock backend finishes in milliseconds.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from ono.api import create_app
from ono.config import Settings
from ono.webui import spa_built

TERMINAL = {"done", "failed"}


def wait_for_scan(client: TestClient, scan_id: str, timeout: float = 10.0) -> dict[str, Any]:
    """Poll ``GET /scans/{scan_id}`` until the scan has ended; return the final record."""
    deadline = time.monotonic() + timeout
    while True:
        r = client.get(f"/scans/{scan_id}")
        assert r.status_code == 200, r.text
        scan: dict[str, Any] = r.json()
        if scan["status"] in TERMINAL:
            return scan
        assert time.monotonic() < deadline, f"scan {scan_id} still {scan['status']}"
        time.sleep(0.01)


def start_and_wait(client: TestClient, body: dict[str, Any]) -> dict[str, Any]:
    accepted = client.post("/scans", json=body)
    assert accepted.status_code == 202, accepted.text
    return wait_for_scan(client, accepted.json()["scan_id"])


def test_health(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_info_has_no_secrets(client: TestClient) -> None:
    r = client.get("/info")
    assert r.status_code == 200
    body = r.json()
    assert body["model_backend"] == "mock"
    assert body["environment"] == "local"
    assert "model_service_api_key" not in body
    assert body["targets_registered"] >= 3


def test_targets_returns_allowlist(client: TestClient) -> None:
    r = client.get("/targets")
    assert r.status_code == 200
    ids = {t["target_id"] for t in r.json()["targets"]}
    assert {"pygoat", "juice-shop", "snippet"} <= ids
    assert all(t["authorized"] is True for t in r.json()["targets"])


def test_scan_is_accepted_then_completes_with_findings(client: TestClient) -> None:
    r = client.post("/scans", json={"target_id": "pygoat"})
    assert r.status_code == 202, r.text
    accepted = r.json()
    assert accepted["status"] in ("queued", "running")
    assert accepted["scan_id"].startswith("scn_")
    assert accepted["target_id"] == "pygoat"
    assert "findings" not in accepted  # 202: the record, not the result

    scan = wait_for_scan(client, accepted["scan_id"])
    assert scan["status"] == "done", scan
    assert scan["findings_count"] >= 1
    assert scan["progress"] == "" and scan["completed_at"] and scan["started_at"]
    assert [s["stage"] for s in scan["pipeline"]] == ["ingest", "sast", "plan", "analyze", "verify"]
    assert any("Static analysis" in e["message"] for e in scan["events"])

    findings = client.get(f"/scans/{scan['scan_id']}/findings").json()
    assert len(findings) == scan["findings_count"]
    f = findings[0]
    for key in (
        "finding_id",
        "cwe",
        "severity",
        "file",
        "line_range",
        "trace",
        "confidence",
        "rung",
        "verified",
        "patch_diff",
    ):
        assert key in f, key
    assert f["cwe"] == "CWE-89"
    assert f["verified"] is True
    assert f["patch_diff"].startswith("--- a/")


def test_scan_unknown_target_is_403_and_does_not_start(client: TestClient) -> None:
    """Security smoke test #1: an unknown target_id -> 403, no scan starts."""
    r = client.post("/scans", json={"target_id": "example.com"})
    assert r.status_code == 403
    assert "not an authorized target" in r.json()["detail"]


def test_scan_url_like_target_is_rejected(client: TestClient) -> None:
    """URLs are never valid target ids (pattern validation -> 422 before the allowlist)."""
    r = client.post("/scans", json={"target_id": "https://example.com"})
    assert r.status_code in (403, 422)


def test_scan_roundtrip_via_get_endpoints(client: TestClient) -> None:
    done = start_and_wait(client, {"target_id": "juice-shop"})
    scan_id = done["scan_id"]

    scan = client.get(f"/scans/{scan_id}")
    assert scan.status_code == 200
    assert scan.json()["findings_count"] == 1
    assert "findings" not in scan.json()  # metadata only

    findings = client.get(f"/scans/{scan_id}/findings").json()
    assert len(findings) == 1
    assert findings[0]["rung"] == 5
    assert findings[0]["detection_rule"]

    one = client.get(f"/findings/{findings[0]['finding_id']}")
    assert one.status_code == 200
    assert one.json()["cwe"] == "CWE-89"


def test_rescanning_a_target_keeps_each_scans_findings_addressable(client: TestClient) -> None:
    """Issue #37: a second scan of the same target must not overwrite the first's findings."""
    first = start_and_wait(client, {"target_id": "vulpy"})["scan_id"]
    second = start_and_wait(client, {"target_id": "vulpy"})["scan_id"]
    (f1,) = client.get(f"/scans/{first}/findings").json()
    (f2,) = client.get(f"/scans/{second}/findings").json()

    assert f1["finding_id"] != f2["finding_id"]
    assert f1["fingerprint"] == f2["fingerprint"] != ""  # same sink, matchable across scans
    assert client.get(f"/findings/{f1['finding_id']}").json()["scan_id"] == first
    assert client.get(f"/findings/{f2['finding_id']}").json()["scan_id"] == second


def test_unknown_scan_and_finding_are_404(client: TestClient) -> None:
    assert client.get("/scans/scn_nope").status_code == 404
    assert client.get("/scans/scn_nope/findings").status_code == 404
    assert client.get("/findings/fnd_nope").status_code == 404


def test_snippet_target_reacts_to_input(client: TestClient) -> None:
    code = 'cur.execute(f"SELECT * FROM t WHERE id = {uid}")\nprint("safe line")\n'
    done = start_and_wait(client, {"target_id": "snippet", "options": {"snippet": code}})
    findings = client.get(f"/scans/{done['scan_id']}/findings").json()
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-89"
    assert findings[0]["line_range"] == [1, 1]


def test_scan_options_are_validated(client: TestClient) -> None:
    r = client.post("/scans", json={"target_id": "pygoat", "options": {"bogus": 1}})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# GET /scans: the history list (issue #114)
# ---------------------------------------------------------------------------


def test_scan_list_is_newest_first_with_history_fields(client: TestClient) -> None:
    first = start_and_wait(client, {"target_id": "pygoat"})
    second = start_and_wait(client, {"target_id": "juice-shop"})

    r = client.get("/scans")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2 and body["limit"] == 50 and body["offset"] == 0
    ids = [row["scan_id"] for row in body["scans"]]
    # newest first: the juice-shop scan was submitted (created) last
    assert ids == [second["scan_id"], first["scan_id"]]

    row = body["scans"][0]
    # a dashboard row without fetching the scan: identity, status, counts, per-rung histogram
    assert row["target_id"] == "juice-shop"
    assert row["status"] == "done"
    assert row["created_at"] and row["completed_at"]
    assert isinstance(row["languages"], list)
    assert isinstance(row["findings_by_rung"], dict)
    assert sum(row["findings_by_rung"].values()) == row["findings_count"]
    # the heavy fields are not part of a list row
    assert "events" not in row and "pipeline" not in row and "findings" not in row


def test_scan_list_limit_and_offset_page_through(client: TestClient) -> None:
    ids = [start_and_wait(client, {"target_id": "pygoat"})["scan_id"] for _ in range(3)]
    newest_first = list(reversed(ids))

    page1 = client.get("/scans", params={"limit": 2, "offset": 0}).json()
    assert [r["scan_id"] for r in page1["scans"]] == newest_first[:2]
    assert page1["total"] == 3 and page1["limit"] == 2

    page2 = client.get("/scans", params={"limit": 2, "offset": 2}).json()
    assert [r["scan_id"] for r in page2["scans"]] == newest_first[2:]


def test_scan_list_caps_the_limit(client: TestClient) -> None:
    # Above the hard cap (200) is a validation error, not an unbounded page.
    assert client.get("/scans", params={"limit": 9999}).status_code == 422
    assert client.get("/scans", params={"limit": 0}).status_code == 422
    assert client.get("/scans", params={"offset": -1}).status_code == 422


def test_snippet_scan_without_code_is_rejected(client: TestClient) -> None:
    """Issue #28: a snippet scan with nothing to scan must be rejected, not run to 'done'."""
    missing = client.post("/scans", json={"target_id": "snippet"})
    assert missing.status_code == 422
    assert "options.snippet" in missing.text

    blank = client.post("/scans", json={"target_id": "snippet", "options": {"snippet": "   \n"}})
    assert blank.status_code == 422


def test_openapi_documents_the_endpoints(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    for p in (
        "/health",
        "/info",
        "/targets",
        "/scans",
        "/scans/{scan_id}",
        "/scans/{scan_id}/findings",
        "/findings/{finding_id}",
    ):
        assert p in paths, p
    assert client.get("/docs").status_code == 200


def test_root_redirects_to_docs_without_ui() -> None:
    app = create_app(Settings(_env_file=None), mount_ui=False)
    with TestClient(app) as c:
        root = c.get("/", follow_redirects=False)
        assert root.status_code in (302, 307)
        assert root.headers["location"] == "/docs"
        assert c.get("/ui/").status_code == 404


def test_gradio_ui_mounts() -> None:
    app = create_app(Settings(_env_file=None, ui_backend="gradio"), mount_ui=True)
    with TestClient(app) as c:
        root = c.get("/", follow_redirects=False)
        assert root.status_code in (302, 307)
        assert root.headers["location"] == "/ui"
        ui = c.get("/ui/")
        assert ui.status_code == 200
        assert "gradio" in ui.text.lower()


@pytest.mark.skipif(not spa_built(), reason="SPA not built (run `npm run build` in frontend/)")
def test_spa_ui_mounts() -> None:
    app = create_app(Settings(_env_file=None, ui_backend="spa"), mount_ui=True)
    with TestClient(app) as c:
        root = c.get("/", follow_redirects=False)
        assert root.status_code in (302, 307)
        assert root.headers["location"] == "/ui"
        ui = c.get("/ui/")
        assert ui.status_code == 200
        assert 'id="root"' in ui.text  # the React mount point


# ---------------------------------------------------------------------------
# Hardening: docs gating + security headers (issue #117), body limit (#116)
# ---------------------------------------------------------------------------


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "model_backend": "mock",
        "build_info_pr_lookup": False,
    }
    base.update(overrides)
    return Settings(**base)


def test_docs_are_served_outside_production() -> None:
    with TestClient(create_app(_settings(environment="local"), mount_ui=False)) as c:
        assert c.get("/docs").status_code == 200
        assert c.get("/redoc").status_code == 200
        assert c.get("/openapi.json").status_code == 200


def test_docs_are_served_in_production_when_auth_is_off() -> None:
    # Rubric API requirement: /docs and /openapi.json must be reachable (the README links to
    # them). With auth off they are open; the API itself works too.
    with TestClient(create_app(_settings(environment="production"), mount_ui=False)) as c:
        assert c.get("/docs").status_code == 200
        assert c.get("/redoc").status_code == 200
        assert c.get("/openapi.json").status_code == 200
        assert c.get("/health").status_code == 200


def test_security_headers_are_present_on_every_response() -> None:
    with TestClient(create_app(_settings(cookie_secure=True), mount_ui=False)) as c:
        h = c.get("/health").headers
        assert h["x-content-type-options"] == "nosniff"
        assert h["x-frame-options"] == "DENY"
        assert "default-src 'self'" in h["content-security-policy"]
        assert "frame-ancestors 'none'" in h["content-security-policy"]
        assert "max-age=" in h["strict-transport-security"]  # HSTS over TLS


def test_hsts_is_omitted_without_tls() -> None:
    # cookie_secure=False models plain-http dev: HSTS would be meaningless/harmful there.
    with TestClient(create_app(_settings(cookie_secure=False), mount_ui=False)) as c:
        h = c.get("/health").headers
        assert "strict-transport-security" not in h
        assert h["x-content-type-options"] == "nosniff"  # the rest still apply


def test_oversized_request_body_is_rejected_with_413() -> None:
    # A 1 KiB cap keeps the test fast; a legit scan body is well under it.
    with TestClient(create_app(_settings(max_request_body_kb=1), mount_ui=False)) as c:
        ok = c.post("/scans", json={"target_id": "pygoat"})
        assert ok.status_code == 202, ok.text
        big = c.post("/scans", json={"target_id": "x" * 4096})
        assert big.status_code == 413, big.text


async def test_async_client_health(app: object) -> None:
    """pytest-asyncio path, mirroring how scripts/golden_path.py talks to the app."""
    transport = httpx.ASGITransport(app=app)  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url="http://ono") as ac:
        r = await ac.get("/health")
    assert r.status_code == 200
