"""Retry transient failures with exponential backoff and full jitter.

A tiny, dependency-free helper shared by the two outbound HTTP clients - the model client
(:mod:`ono.agents.model`) and the Executor client (:mod:`ono.executor.client`). It retries
only *ephemeral* failures (a connection refused, a timeout, a 502/503/504 from a gateway)
and only when the caller says the operation is safe to repeat. Non-idempotent operations
(a sandbox ``run``/``apply_patch`` that may already have taken effect) and permanent
failures (a 4xx, a bad token) are never retried.

The delay before attempt *n* is a uniform random value in ``[0, min(max_delay, base *
multiplier**(n-1))]`` - exponential backoff with *full jitter* (AWS's recommended scheme),
so concurrent scan workers retrying the same dependency do not synchronise into a thundering
herd.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

__all__ = ["RetryPolicy", "parse_retry_after", "retry_call"]


def parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP ``Retry-After`` header into *seconds to wait from now*, or ``None``.

    Accepts the two forms the spec allows: a non-negative delta-seconds integer (``"2"``) or
    an HTTP-date (``"Wed, 21 Oct 2026 07:28:00 GMT"``). A past date clamps to ``0``. Anything
    unparseable returns ``None`` so the caller falls back to normal jittered backoff.
    """
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """How many times to retry and how long to wait between attempts."""

    max_attempts: int = 3
    """Total tries, including the first. ``1`` disables retrying."""
    base_delay_s: float = 0.2
    max_delay_s: float = 5.0
    multiplier: float = 2.0

    def backoff(self, attempt: int) -> float:
        """Jittered delay (seconds) before the next try, ``attempt`` being 1-based."""
        ceiling = min(self.max_delay_s, self.base_delay_s * self.multiplier ** (attempt - 1))
        return random.uniform(0.0, max(0.0, ceiling))


def retry_call[T](
    fn: Callable[[], T],
    *,
    retry_on: Callable[[Exception], bool],
    policy: RetryPolicy,
    on_retry: Callable[[int, Exception, float], None] | None = None,
    retry_after: Callable[[Exception], float | None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> T:
    """Call ``fn`` until it succeeds, a non-retriable error is raised, or attempts run out.

    Args:
        fn: the zero-argument operation (one HTTP attempt).
        retry_on: predicate on the raised exception - ``True`` means "ephemeral, try again".
        policy: how many attempts and the backoff schedule.
        on_retry: optional hook ``(attempt, exc, delay_s)`` called just before each sleep
            (used to log the retry).
        retry_after: optional hook mapping the raised exception to a server-requested delay
            in seconds (e.g. parsed from a ``429``/``503`` ``Retry-After`` header). When it
            returns a value that delay is honoured instead of the jittered backoff, bounded by
            ``policy.max_delay_s`` so a hostile or long header cannot block a worker unbounded.
        sleep: injectable sleep (tests pass a no-op to run instantly).

    Returns:
        Whatever ``fn`` returns on its first success.

    Raises:
        The last exception ``fn`` raised, once attempts are exhausted or it is non-retriable.
    """
    attempt = 1
    while True:
        try:
            return fn()
        except Exception as exc:
            if attempt >= policy.max_attempts or not retry_on(exc):
                raise
            delay = policy.backoff(attempt)
            if retry_after is not None:
                requested = retry_after(exc)
                if requested is not None:
                    delay = min(requested, policy.max_delay_s)
            if on_retry is not None:
                on_retry(attempt, exc, delay)
            sleep(delay)
            attempt += 1
