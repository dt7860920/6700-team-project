"""The one model client every agent shares (OpenAI-compatible ``/chat/completions``).

Agents are *definitions*, not services: the planner and the analyst both go through
this client to the single pinned model. Two things live here that the agents must not
re-implement:

* **Tool transport.** With ``protocol="native"`` the request carries OpenAI
  ``tools`` and the reply's ``message.tool_calls`` are returned as :class:`ToolCall`
  objects. With ``protocol="text"`` no ``tools`` field is sent and the model is expected
  to answer with one JSON action in its content (parsed by :mod:`ono.agents.protocol`).
  ``"auto"`` starts native and flips to text *for the rest of the process* the first time
  the endpoint rejects the ``tools`` field (Ollama answers ``400 ... does not support
  tools`` for such models), so one bad first request never costs more than one retry.
* **The call budget.** :class:`CallBudget` is a hard counter the orchestrator creates per
  scan; a call past the budget raises :class:`BudgetExhaustedError` *before* any HTTP
  request is made.

Transport errors propagate as :class:`ModelError` so a scan is reported *failed*, never
silently "clean".
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx
from loguru import logger

from ono.config import AgentToolProtocol, Settings
from ono.retry import RetryPolicy, parse_retry_after, retry_call

if TYPE_CHECKING:
    from ono.metrics import Metrics

__all__ = [
    "BudgetExhaustedError",
    "CallBudget",
    "ChatModel",
    "ModelClient",
    "ModelError",
    "ModelReply",
    "ToolCall",
]

log = logging.getLogger(__name__)

MODEL_TIMEOUT_S = 120.0
HEALTH_TIMEOUT_S = 5.0
MAX_REPLY_CHARS = 20_000  # anything longer is not a tool call or a verdict; cut it

# Ephemeral HTTP statuses worth another try: a chat-completions call has no side effect, so
# a transient gateway/overload answer can be safely re-sent. A 4xx (bad request, no such
# model, tools rejected) is permanent and never retried.
_RETRY_STATUSES = frozenset({429, 502, 503, 504})
# Three tries over ~a second of jittered backoff: rides out a vLLM/Ollama restart or a brief
# 503 without noticeably lengthening a scan when the endpoint is simply down.
_MODEL_RETRY = RetryPolicy(max_attempts=3, base_delay_s=0.25, max_delay_s=4.0)


class ModelError(RuntimeError):
    """The endpoint could not be used (unreachable, non-2xx, malformed body)."""


class _TransientModelError(ModelError):
    """An ephemeral failure (transport error, 429 rate-limit, or 502/503/504) safe to retry.

    ``retry_after`` carries the server's requested wait (seconds, parsed from a ``Retry-After``
    header) when one was given, so the retry loop can honour it instead of its own backoff.
    """

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        """Record the server's requested retry wait, if any, alongside the error message."""
        super().__init__(message)
        self.retry_after = retry_after


class BudgetExhaustedError(ModelError):
    """The scan-wide model-call budget is spent; no request was made."""


@dataclass(slots=True)
class ToolCall:
    """One tool invocation the model asked for (native or text protocol, same shape)."""

    name: str
    args: dict[str, Any]
    call_id: str = ""  # native tool_call id to echo back; "" under the text protocol


@dataclass(slots=True)
class ModelReply:
    """One assistant turn: free text, native tool calls, and the raw message to echo."""

    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    protocol: AgentToolProtocol = "text"
    raw_message: dict[str, Any] = field(default_factory=dict)
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


@dataclass(slots=True)
class CallBudget:
    """A hard cap on model calls; shared by every agent step of one scan."""

    limit: int
    used: int = 0

    @property
    def remaining(self) -> int:
        """Calls left before :meth:`take` raises."""
        return max(0, self.limit - self.used)

    def take(self) -> None:
        """Consume one call from the budget; raises :class:`BudgetExhaustedError` once spent."""
        if self.used >= self.limit:
            msg = f"model-call budget exhausted ({self.used}/{self.limit})"
            raise BudgetExhaustedError(msg)
        self.used += 1


class ChatModel(Protocol):
    """What the agents need from a model. Tests substitute a scripted fake."""

    @property
    def protocol(self) -> AgentToolProtocol:
        """``native`` or ``text`` once decided; ``auto`` until the first tool-bearing call."""
        ...

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        budget: CallBudget | None = None,
    ) -> ModelReply:
        """One chat round-trip, consuming from ``budget`` if given."""
        ...


class ModelClient:
    """Thin, typed client for an OpenAI-compatible chat endpoint (Ollama, vLLM, ...)."""

    def __init__(
        self,
        settings: Settings,
        *,
        timeout_s: float = MODEL_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
        metrics: Metrics | None = None,
        retry_policy: RetryPolicy = _MODEL_RETRY,
    ) -> None:
        """Build a client bound to ``settings.model_service_url``/``model_name``."""
        if not settings.model_service_url:
            msg = "ModelClient requires settings.model_service_url"
            raise ValueError(msg)
        self.base_url = settings.model_service_url.rstrip("/")
        self.model_name = settings.model_name
        self._api_key = settings.model_service_api_key
        self._lock = threading.Lock()
        self._protocol: AgentToolProtocol = settings.agent_tool_protocol
        self._http = httpx.Client(timeout=timeout_s, transport=transport)
        # Optional: every request reports latency / outcome / token counts (never content).
        self._metrics = metrics
        # Retry ephemeral transport/gateway failures with jittered exponential backoff.
        self._retry = retry_policy

    @property
    def protocol(self) -> AgentToolProtocol:
        """``native`` or ``text`` once decided; ``auto`` until the first tool-bearing call."""
        return self._protocol

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def health(self) -> None:
        """Raise :class:`ModelError` unless the endpoint answers and serves ``model_name``.

        One cheap ``GET /models`` (OpenAI-compatible; Ollama and vLLM both serve it), so a
        dead model server fails the scan in seconds, before anything is cloned.
        """
        headers: dict[str, str] = {}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"
        try:
            response = self._http.get(
                f"{self.base_url}/models", headers=headers, timeout=HEALTH_TIMEOUT_S
            )
        except httpx.HTTPError as exc:
            raise ModelError(f"model endpoint unreachable at {self.base_url}: {exc}") from exc
        if not response.is_success:
            raise ModelError(
                f"model endpoint at {self.base_url} returned {response.status_code} for /models"
            )
        try:
            listed = response.json().get("data", [])
            ids = {str(m.get("id")) for m in listed if isinstance(m, dict)}
        except (AttributeError, ValueError):
            return  # answered, but not with a model list: let the first real call decide
        if ids and self.model_name not in ids:
            names = ", ".join(sorted(ids)[:5])
            raise ModelError(
                f"model {self.model_name!r} is not served at {self.base_url} (it has: {names})"
            )

    # -- one round-trip -----------------------------------------------------------
    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        budget: CallBudget | None = None,
    ) -> ModelReply:
        """One ``/chat/completions`` call. ``tools`` are sent only under the native protocol."""
        if budget is not None:
            budget.take()
        send_tools = bool(tools) and self._protocol != "text"
        try:
            reply = self._post(messages, tools if send_tools else None, temperature)
        except ModelError as exc:
            if send_tools and self._protocol == "auto" and _rejects_tools(exc):
                with self._lock:
                    self._protocol = "text"
                # Log the decision only, not the endpoint's error body (plan §10 hygiene).
                log.warning(
                    "agents: endpoint rejected native tool calling; using the text "
                    "protocol from now on"
                )
                reply = self._post(messages, None, temperature)
            else:
                raise
        if send_tools and self._protocol == "auto":
            with self._lock:
                self._protocol = "native"
        reply.protocol = "native" if send_tools and self._protocol == "native" else "text"
        return reply

    def _post(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> ModelReply:
        """Send one request and record its latency/outcome via ``metrics`` and the logger."""
        payload: dict[str, object] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature,
            # TODO(metrics): streaming would let us observe time-to-first-token
            # (ono_model_ttft_seconds); with one body per call there is no such instant.
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        headers: dict[str, str] = {}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"
        start = time.perf_counter()
        reply: ModelReply | None = None
        try:
            reply = self._request(payload, headers)
            return reply
        finally:
            latency_s = time.perf_counter() - start
            if self._metrics is not None:
                self._metrics.model_request(
                    latency_s=latency_s,
                    ok=reply is not None,
                    prompt_tokens=reply.prompt_tokens if reply is not None else None,
                    completion_tokens=reply.completion_tokens if reply is not None else None,
                )
            # Structured, content-free record of the round-trip: counts and timing only, never
            # the prompt, the answer or any tool arguments (plan §10 logging hygiene).
            logger.bind(
                outcome="ok" if reply is not None else "error",
                duration_ms=round(latency_s * 1000, 2),
                prompt_tokens=reply.prompt_tokens if reply is not None else None,
                completion_tokens=reply.completion_tokens if reply is not None else None,
            ).debug("model request")

    def _request(self, payload: dict[str, object], headers: dict[str, str]) -> ModelReply:
        """Send the request with retries, then parse the body into a :class:`ModelReply`."""
        response = retry_call(
            lambda: self._send_once(payload, headers),
            retry_on=lambda exc: isinstance(exc, _TransientModelError),
            policy=self._retry,
            on_retry=self._log_retry,
            retry_after=lambda exc: getattr(exc, "retry_after", None),
        )
        if not response.is_success:
            raise ModelError(
                f"model endpoint returned {response.status_code}: {response.text[:300]}"
            )
        try:
            body = response.json()
            message = body["choices"][0]["message"]
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ModelError("model endpoint returned an unexpected chat-completions body") from exc
        if not isinstance(message, dict):
            raise ModelError("model endpoint returned a non-object message")
        return _reply_from_message(message, body.get("usage"))

    def _send_once(self, payload: dict[str, object], headers: dict[str, str]) -> httpx.Response:
        """One HTTP attempt. Ephemeral failures raise :class:`_TransientModelError` (retried);
        a 4xx answer is returned as-is for :meth:`_request` to raise a permanent error on."""
        try:
            response = self._http.post(
                f"{self.base_url}/chat/completions", json=payload, headers=headers
            )
        except httpx.HTTPError as exc:
            raise _TransientModelError(
                f"model endpoint unreachable at {self.base_url}: {exc}"
            ) from exc
        if response.status_code in _RETRY_STATUSES:
            raise _TransientModelError(
                f"model endpoint returned {response.status_code}: {response.text[:300]}",
                retry_after=parse_retry_after(response.headers.get("retry-after")),
            )
        return response

    def _log_retry(self, attempt: int, exc: Exception, delay_s: float) -> None:
        """Log a retried transient failure's type (never its message) and the backoff delay."""
        # Log the failure *type* only: the exception message can embed the endpoint's response
        # body, which must never reach the logs (plan §10 logging hygiene).
        log.warning(
            "model endpoint transient failure (%s); retry %d in %.2fs",
            type(exc).__name__,
            attempt,
            delay_s,
        )


def _rejects_tools(exc: ModelError) -> bool:
    """Whether a 4xx error's message looks like the endpoint rejecting the ``tools`` field."""
    text = str(exc).lower()
    return "returned 4" in text and "tool" in text


def _reply_from_message(message: dict[str, Any], usage: object) -> ModelReply:
    """Build a :class:`ModelReply` from a chat-completions ``message`` and ``usage`` block."""
    content = message.get("content")
    text = content if isinstance(content, str) else ""
    if len(text) > MAX_REPLY_CHARS:
        text = text[:MAX_REPLY_CHARS]
    calls: list[ToolCall] = []
    raw_calls = message.get("tool_calls")
    if isinstance(raw_calls, list):
        for item in raw_calls:
            call = _tool_call_from(item)
            if call is not None:
                calls.append(call)
    prompt_tokens = completion_tokens = None
    if isinstance(usage, dict):
        prompt_tokens = _opt_int(usage.get("prompt_tokens"))
        completion_tokens = _opt_int(usage.get("completion_tokens"))
    return ModelReply(
        text=text,
        tool_calls=calls,
        raw_message=message,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )


def _tool_call_from(item: object) -> ToolCall | None:
    """OpenAI ``{"id", "function": {"name", "arguments": "<json>"}}``; Ollama may send a dict."""
    if not isinstance(item, dict):
        return None
    function = item.get("function")
    if not isinstance(function, dict):
        return None
    name = str(function.get("name") or "").strip()
    if not name:
        return None
    arguments = function.get("arguments")
    args: dict[str, Any] = {}
    if isinstance(arguments, dict):
        args = arguments
    elif isinstance(arguments, str) and arguments.strip():
        try:
            parsed = json.loads(arguments)
        except ValueError:
            parsed = {"__malformed__": arguments[:500]}
        args = parsed if isinstance(parsed, dict) else {"value": parsed}
    return ToolCall(name=name, args=args, call_id=str(item.get("id") or ""))


def _opt_int(value: object) -> int | None:
    """Coerce ``value`` to ``int``, or ``None`` if it can't be."""
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None
