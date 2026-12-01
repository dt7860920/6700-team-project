"""Observability + logging-hygiene fixes (rubric §10).

* #6 the shared model client logs token COUNTS and timing, never the reply text.
* #7 a background scan's log lines carry the originating request id (the contextvar is
  propagated across the thread-pool boundary).
* #8 records routed through the stdlib-logging -> loguru bridge report the TRUE caller,
  not ``logging:callHandlers``.
"""

from __future__ import annotations

import logging as pylogging
from typing import Any

import httpx
from loguru import logger

from ono.agents.model import ModelClient
from ono.analyzer import MockAnalyzer
from ono.config import _InterceptHandler, configure_logging, request_id_var
from ono.models import ScanRequest
from ono.service import ScanService
from ono.store import InMemoryScanStore
from ono.targets import get_registry

REPLY_TEXT = "SECRET-MODEL-REPLY-TEXT-9271"


def _capture() -> tuple[list[dict[str, Any]], int]:
    """Attach a loguru sink that records each record dict; returns (records, sink_id)."""
    records: list[dict[str, Any]] = []
    sink_id = logger.add(lambda m: records.append(m.record), level="DEBUG")
    return records, sink_id


def _model_settings() -> Any:
    from ono.config import Settings

    return Settings(_env_file=None, model_service_url="http://model/v1", model_name="m")


def _chat_transport() -> httpx.MockTransport:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": REPLY_TEXT}}],
                "usage": {"prompt_tokens": 42, "completion_tokens": 13},
            },
        )

    return httpx.MockTransport(handle)


# ---------------------------------------------------------------------------
# #6 the model client logs counts, never the reply text
# ---------------------------------------------------------------------------


def test_model_client_logs_token_counts_not_reply_text() -> None:
    records, sink_id = _capture()
    try:
        client = ModelClient(_model_settings(), transport=_chat_transport())
        reply = client.chat([{"role": "user", "content": "a prompt we must never log"}])
        assert reply.text == REPLY_TEXT  # the client still returns it; it just isn't logged
    finally:
        logger.remove(sink_id)

    round_trips = [r for r in records if r["message"] == "model request"]
    assert round_trips, "the model client should log one structured 'model request' line"
    rec = round_trips[-1]
    assert rec["extra"]["prompt_tokens"] == 42
    assert rec["extra"]["completion_tokens"] == 13
    # The reply text must not appear in any captured record (message or bound extras).
    blob = "".join(r["message"] for r in records) + "".join(str(r["extra"]) for r in records)
    assert REPLY_TEXT not in blob


# ---------------------------------------------------------------------------
# #7 the request id is propagated into the background scan worker
# ---------------------------------------------------------------------------


def test_background_scan_log_lines_carry_the_request_id() -> None:
    from ono.config import Settings

    settings = Settings(_env_file=None, model_backend="mock", build_info_pr_lookup=False)
    configure_logging(settings)  # ensure the request-id patcher is installed (idempotent)

    records, sink_id = _capture()
    service = ScanService(settings, get_registry(), MockAnalyzer(settings), InMemoryScanStore())
    token = request_id_var.set("rid-propagated-7777")
    try:
        scan = service.submit_scan(ScanRequest(target_id="pygoat"))
        final = service.wait(scan.scan_id, timeout=10)
        assert final is not None and final.status == "done"
    finally:
        request_id_var.reset(token)
        service.close()
        logger.remove(sink_id)

    # Log lines emitted by the worker thread (not the submitting thread) must share the id.
    worker_lines = [
        r for r in records if "started for target" in r["message"] or " done:" in r["message"]
    ]
    assert worker_lines, "expected the worker's start/done log lines"
    assert all(r["extra"].get("request_id") == "rid-propagated-7777" for r in worker_lines)


# ---------------------------------------------------------------------------
# #8 the stdlib-logging bridge reports the true caller
# ---------------------------------------------------------------------------


def test_intercept_handler_reports_the_true_call_site() -> None:
    records, sink_id = _capture()
    bridged = pylogging.getLogger("ono.test.intercept.truecaller")
    bridged.handlers = [_InterceptHandler()]
    bridged.setLevel(pylogging.DEBUG)
    bridged.propagate = False

    def the_real_caller() -> None:
        bridged.warning("a message from the real call site")

    try:
        the_real_caller()
    finally:
        logger.remove(sink_id)

    hits = [r for r in records if r["message"] == "a message from the real call site"]
    assert hits
    rec = hits[-1]
    # The fix: the reported origin is THIS test's function/module, not logging:callHandlers.
    assert rec["function"] == "the_real_caller"
    assert rec["name"] == __name__
    assert rec["module"] != "logging" and rec["function"] != "callHandlers"
