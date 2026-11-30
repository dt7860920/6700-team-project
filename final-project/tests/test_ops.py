"""Production-readiness ops: request-id logging, readiness, client retries, backup scripts.

These exercise the operational surface added for the deployment rubric - the structured-log
correlation id and its ``X-Request-Id`` header, the ``/ready`` readiness gate, the
retry-with-backoff on the two outbound HTTP clients, and the SQLite backup/restore scripts.
None of it needs Docker.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from ono.agents.model import ModelClient, ModelError
from ono.config import Settings
from ono.executor.client import (
    ExecutorClient,
    ExecutorRequestError,
    ExecutorUnavailableError,
)
from ono.metrics import build_metrics
from ono.models import ReadinessCheck, ReadyResponse
from ono.retry import RetryPolicy, parse_retry_after, retry_call
from ono.service import ScanService
from ono.store import InMemoryScanStore
from ono.targets import get_registry

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = PROJECT_ROOT / "scripts"
_FAST = RetryPolicy(max_attempts=3, base_delay_s=0.0, max_delay_s=0.0)


# ---------------------------------------------------------------------------
# Request id + X-Request-Id header (structured logging middleware)
# ---------------------------------------------------------------------------


def test_response_carries_a_generated_request_id(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    rid = resp.headers.get("X-Request-Id")
    assert rid and re.fullmatch(r"[0-9a-f]{32}", rid)


def test_inbound_request_id_is_preserved(client: TestClient) -> None:
    resp = client.get("/health", headers={"X-Request-Id": "trace-abc_123"})
    assert resp.headers["X-Request-Id"] == "trace-abc_123"


def test_malformed_inbound_request_id_is_replaced(client: TestClient) -> None:
    resp = client.get("/health", headers={"X-Request-Id": "bad id with spaces!"})
    assert resp.headers["X-Request-Id"] != "bad id with spaces!"
    assert re.fullmatch(r"[0-9a-f]{32}", resp.headers["X-Request-Id"])


# ---------------------------------------------------------------------------
# Readiness: GET /ready and ScanService.readiness()
# ---------------------------------------------------------------------------


def test_ready_mock_backend_is_always_ready(client: TestClient) -> None:
    resp = client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ready"] is True
    assert body["backend"] == "mock"
    assert body["checks"] == []  # the mock backend reaches nothing external


class _Probe:
    def __init__(self, exc: Exception | None) -> None:
        self._exc = exc

    def health(self) -> None:
        if self._exc is not None:
            raise self._exc


class _FakeAnalyzer:
    """Stand-in exposing the attributes ScanService.readiness probes."""

    def __init__(self, *, model_exc: Exception | None, executor_exc: Exception | None) -> None:
        self.backend = "service"
        self.model = _Probe(model_exc)
        self.executor = _Probe(executor_exc)


def _service(analyzer: _FakeAnalyzer) -> ScanService:
    settings = Settings(_env_file=None, model_backend="mock", build_info_pr_lookup=False)
    return ScanService(
        settings=settings,
        registry=get_registry(),
        analyzer=analyzer,  # type: ignore[arg-type]
        store=InMemoryScanStore(),
    )


def test_readiness_reports_ready_when_dependencies_answer() -> None:
    report = _service(_FakeAnalyzer(model_exc=None, executor_exc=None)).readiness()
    assert isinstance(report, ReadyResponse)
    assert report.ready is True
    assert {c.name for c in report.checks} == {"model", "executor"}
    assert all(c.ok for c in report.checks)


def test_readiness_reports_not_ready_when_a_dependency_fails() -> None:
    report = _service(
        _FakeAnalyzer(
            model_exc=ModelError("model endpoint unreachable"),
            executor_exc=ExecutorUnavailableError("executor unreachable"),
        )
    ).readiness()
    assert report.ready is False
    by_name = {c.name: c for c in report.checks}
    assert isinstance(by_name["model"], ReadinessCheck)
    assert by_name["model"].ok is False and "unreachable" in by_name["model"].detail
    assert by_name["executor"].ok is False


# ---------------------------------------------------------------------------
# retry_call primitive
# ---------------------------------------------------------------------------


def test_retry_call_retries_until_success() -> None:
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise ValueError("transient")
        return "ok"

    out = retry_call(flaky, retry_on=lambda e: isinstance(e, ValueError), policy=_FAST)
    assert out == "ok" and calls["n"] == 3


def test_retry_call_does_not_retry_when_predicate_is_false() -> None:
    calls = {"n": 0}

    def boom() -> None:
        calls["n"] += 1
        raise KeyError("permanent")

    with pytest.raises(KeyError):
        retry_call(boom, retry_on=lambda e: isinstance(e, ValueError), policy=_FAST)
    assert calls["n"] == 1


def test_parse_retry_after_delta_seconds_and_garbage() -> None:
    assert parse_retry_after("2") == 2.0
    assert parse_retry_after("0") == 0.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("") is None
    assert parse_retry_after("soon") is None  # unparseable -> fall back to backoff


def test_parse_retry_after_http_date() -> None:
    # A date in the past clamps to 0; a future one is a positive number of seconds.
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0
    assert parse_retry_after("Fri, 01 Jan 2100 00:00:00 GMT") > 0.0


def test_retry_call_honors_retry_after_over_backoff() -> None:
    slept: list[float] = []
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 2:
            raise ValueError("rate limited")
        return "ok"

    # max_delay_s is generous so the server's 2s is honored exactly, not clamped.
    policy = RetryPolicy(max_attempts=3, base_delay_s=0.0, max_delay_s=30.0)
    out = retry_call(
        flaky,
        retry_on=lambda e: isinstance(e, ValueError),
        policy=policy,
        retry_after=lambda _e: 2.0,
        sleep=slept.append,
    )
    assert out == "ok"
    assert slept == [2.0]  # honored the Retry-After, not the (0.0) backoff


def test_retry_after_is_capped_at_max_delay() -> None:
    slept: list[float] = []
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 2:
            raise ValueError("rate limited")
        return "ok"

    policy = RetryPolicy(max_attempts=3, base_delay_s=0.0, max_delay_s=3.0)
    retry_call(
        flaky,
        retry_on=lambda e: isinstance(e, ValueError),
        policy=policy,
        retry_after=lambda _e: 600.0,  # a hostile hour-long header must not block a worker
        sleep=slept.append,
    )
    assert slept == [3.0]  # bounded by max_delay_s


# ---------------------------------------------------------------------------
# Model client retries (chat completions have no side effects -> any transient is retried)
# ---------------------------------------------------------------------------

_CHAT_OK = {"choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": 1}}


def _model_client(handler: httpx.MockTransport) -> ModelClient:
    settings = Settings(
        _env_file=None, model_backend="mock", model_service_url="http://model.test/v1"
    )
    return ModelClient(
        settings, transport=handler, retry_policy=_FAST, metrics=build_metrics(settings)
    )


def test_model_client_retries_transient_5xx_then_succeeds() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(503, text="overloaded")
        return httpx.Response(200, json=_CHAT_OK)

    client = _model_client(httpx.MockTransport(handler))
    reply = client.chat([{"role": "user", "content": "x"}])
    assert reply.text == "hi"
    assert attempts["n"] == 3  # two 503s retried, third attempt served the body


def test_model_client_does_not_retry_4xx() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(400, text="bad request")

    client = _model_client(httpx.MockTransport(handler))
    with pytest.raises(ModelError):
        client.chat([{"role": "user", "content": "x"}])
    assert attempts["n"] == 1  # a 4xx is permanent: no retry


def test_model_client_retries_429_rate_limit() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 2:
            return httpx.Response(429, headers={"Retry-After": "0"}, text="rate limited")
        return httpx.Response(200, json=_CHAT_OK)

    client = _model_client(httpx.MockTransport(handler))
    reply = client.chat([{"role": "user", "content": "x"}])
    assert reply.text == "hi"
    assert attempts["n"] == 2  # a 429 (with Retry-After) is retried, not treated as permanent


# ---------------------------------------------------------------------------
# Executor client retries (idempotency-aware)
# ---------------------------------------------------------------------------


def _executor_client(handler: httpx.MockTransport) -> ExecutorClient:
    return ExecutorClient("http://executor:8081", "tok", transport=handler, retry_policy=_FAST)


def test_executor_retries_idempotent_get_on_503() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(503, json={"detail": "starting"})
        return httpx.Response(200, json={"status": "ok", "docker": True, "active_sandboxes": 0})

    client = _executor_client(httpx.MockTransport(handler))
    health = client.health()
    assert health.status == "ok"
    assert attempts["n"] == 3


def test_executor_does_not_retry_non_idempotent_post_on_503() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(503, json={"detail": "busy"})

    client = _executor_client(httpx.MockTransport(handler))
    with pytest.raises(ExecutorRequestError):
        client.read_file("sbx_1", "app.py")  # POST: a 5xx might already have taken effect
    assert attempts["n"] == 1


def test_executor_retries_connection_error_for_any_method() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 2:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(
            200,
            json={
                "path": "app.py",
                "content": "x",
                "start_line": 1,
                "end_line": 1,
                "size_bytes": 1,
                "truncated": False,
            },
        )

    client = _executor_client(httpx.MockTransport(handler))
    # A POST, but a pure connection failure never reached the server -> safe to retry.
    result = client.read_file("sbx_1", "app.py")
    assert result.content == "x"
    assert attempts["n"] == 2


def test_executor_retries_429_on_non_idempotent_post() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 2:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"detail": "slow down"})
        return httpx.Response(
            200,
            json={
                "path": "app.py",
                "content": "x",
                "start_line": 1,
                "end_line": 1,
                "size_bytes": 1,
                "truncated": False,
            },
        )

    client = _executor_client(httpx.MockTransport(handler))
    # 429 = the server rejected the request before acting on it -> safe to retry even a POST,
    # unlike a 5xx (see test_executor_does_not_retry_non_idempotent_post_on_503).
    result = client.read_file("sbx_1", "app.py")
    assert result.content == "x"
    assert attempts["n"] == 2


# ---------------------------------------------------------------------------
# backup.sh / restore.sh round-trip (SQLite online backup)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("sqlite3") is None, reason="sqlite3 CLI not installed")
@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_backup_restore_round_trip(tmp_path: Path) -> None:
    db = tmp_path / "scans.sqlite3"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE scans(scan_id TEXT PRIMARY KEY, data TEXT);"
        "INSERT INTO scans VALUES('scn_1', 'payload');"
    )
    conn.commit()
    conn.close()

    backups = tmp_path / "backups"
    env = {"ONO_DB": str(db), "PATH": os.environ["PATH"]}
    subprocess.run(
        ["bash", str(SCRIPTS / "backup.sh"), str(backups)], check=True, env=env, cwd=tmp_path
    )
    made = list(backups.glob("scans-*.sqlite3"))
    assert len(made) == 1

    target = tmp_path / "restored.sqlite3"
    subprocess.run(
        ["bash", str(SCRIPTS / "restore.sh"), str(made[0]), str(target)],
        check=True,
        env=env,
        cwd=tmp_path,
    )
    conn = sqlite3.connect(target)
    rows = conn.execute("SELECT scan_id, data FROM scans").fetchall()
    conn.close()
    assert rows == [("scn_1", "payload")]


# ---------------------------------------------------------------------------
# Shell scripts pass shellcheck when it is available
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
@pytest.mark.parametrize("script", ["deploy.sh", "backup.sh", "restore.sh"])
def test_scripts_are_shellcheck_clean(script: str) -> None:
    result = subprocess.run(
        ["shellcheck", str(SCRIPTS / script)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
