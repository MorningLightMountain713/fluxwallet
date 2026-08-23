"""Tests for the HTTP retry helper."""

import httpx
import pytest

from fluxwallet.services.retry import MAX_RETRY_AFTER, retry_with_backoff


def _status_error(code: int, *, headers: dict | None = None, body: dict | None = None) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://explorer.example/api/sync")
    response = httpx.Response(code, headers=headers or {}, json=body, request=request)
    return httpx.HTTPStatusError("boom", request=request, response=response)


@pytest.mark.asyncio
async def test_retries_429_and_succeeds():
    """Cloudflare throttling is transient, not a permanent refusal."""
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise _status_error(429, body={"retry_after": 0})
        return "ok"

    assert await retry_with_backoff(flaky, initial_delay=0) == "ok"
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_other_4xx_is_permanent():
    calls = {"n": 0}

    async def not_found():
        calls["n"] += 1
        raise _status_error(404)

    with pytest.raises(httpx.HTTPStatusError):
        await retry_with_backoff(not_found, initial_delay=0)
    assert calls["n"] == 1, "4xx other than 429 must not be retried"


@pytest.mark.asyncio
async def test_retries_5xx():
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise _status_error(503)
        return "ok"

    assert await retry_with_backoff(flaky, initial_delay=0) == "ok"
    assert calls["n"] == 3


@pytest.mark.asyncio
async def test_retry_after_header_is_honoured(monkeypatch):
    slept: list[float] = []

    async def _sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("fluxwallet.services.retry.asyncio.sleep", _sleep)
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise _status_error(429, headers={"Retry-After": "7"})
        return "ok"

    assert await retry_with_backoff(flaky) == "ok"
    assert slept == [7.0], "server-supplied delay should win over the backoff curve"


@pytest.mark.asyncio
async def test_retry_after_is_capped(monkeypatch):
    """A hostile or mistaken Retry-After must not hang the call."""
    slept: list[float] = []

    async def _sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("fluxwallet.services.retry.asyncio.sleep", _sleep)
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise _status_error(429, headers={"Retry-After": "99999"})
        return "ok"

    await retry_with_backoff(flaky)
    assert slept == [MAX_RETRY_AFTER]


@pytest.mark.asyncio
async def test_raises_last_error_when_attempts_exhausted():
    async def always_429():
        raise _status_error(429, body={"retry_after": 0})

    with pytest.raises(httpx.HTTPStatusError) as exc:
        await retry_with_backoff(always_429, max_attempts=2, initial_delay=0)
    assert exc.value.response.status_code == 429
