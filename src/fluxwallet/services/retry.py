"""Retry helper with exponential backoff for HTTP service clients."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

_logger = logging.getLogger(__name__)

# Cap a server-supplied Retry-After so a hostile or mistaken value cannot hang a call.
MAX_RETRY_AFTER = 60.0


def _retry_after_seconds(response: httpx.Response) -> float | None:
    """Seconds the server asked us to wait, from the header or the JSON body."""
    header = response.headers.get("Retry-After")
    if header:
        with contextlib.suppress(ValueError):
            return min(float(header), MAX_RETRY_AFTER)
    with contextlib.suppress(ValueError, TypeError, AttributeError):
        body = response.json()
        if isinstance(body, dict) and body.get("retry_after") is not None:
            return min(float(body["retry_after"]), MAX_RETRY_AFTER)
    return None


async def retry_with_backoff[T](
    func: Callable[[], Awaitable[T]],
    max_attempts: int = 3,
    initial_delay: float = 1.0,
    backoff_factor: float = 2.0,
    jitter: bool = True,
) -> T:
    """Call *func* with retries on transient failures.

    Retries on connection errors, timeouts, server errors (5xx), and 429. Other
    client errors are permanent and re-raised immediately.
    """
    last_exc: Exception | None = None
    retry_after: float | None = None

    for attempt in range(max_attempts):
        retry_after = None
        try:
            return await func()
        except httpx.HTTPStatusError as e:
            # 429 is the one client error that is explicitly transient: the public
            # explorer sits behind Cloudflare, which rate-limits with a Retry-After
            # hint rather than refusing outright. Treating it as permanent turned a
            # momentary throttle into a failed broadcast.
            if e.response.status_code == 429:
                retry_after = _retry_after_seconds(e.response)
            elif e.response.status_code < 500:
                raise
            last_exc = e
        except (httpx.RequestError, TimeoutError) as e:
            last_exc = e

        if attempt < max_attempts - 1:
            if retry_after is not None:
                delay = retry_after
            else:
                delay = initial_delay * (backoff_factor**attempt)
                if jitter:
                    delay *= random.uniform(0.5, 1.5)  # noqa: S311
            _logger.warning(
                "Retry %d/%d after %.1fs: %s",
                attempt + 1,
                max_attempts,
                delay,
                last_exc,
            )
            await asyncio.sleep(delay)

    if last_exc is None:  # pragma: no cover - loop always records a failure first
        raise RuntimeError("retry_with_backoff exhausted its attempts without an error")
    raise last_exc
