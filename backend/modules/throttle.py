"""
Pa55ive – Low-and-Slow request throttle
Shared by all active scanning modules (SQLi, Param Miner).

Mirrors Burp's "Low and Slow" resource pool:
  • 1 concurrent active-scan request at a time (global semaphore)
  • 750 ms base delay + ±150 ms random jitter between requests
  • Auto back-off: 2× delay on 429 / 503 responses (cap 10 s)
  • Auto recovery: each clean response steps 25% back toward the base delay
"""

import asyncio
import random
import httpx

BASE_DELAY_MS  = 750
JITTER_MS      = 150
BACKOFF_CODES  = frozenset({429, 503})
BACKOFF_FACTOR = 2.0
MAX_DELAY_MS   = 10_000   # 10 s hard cap
RECOVERY_STEP  = 0.75     # multiply current excess by this on each clean response

# Lazy-initialised so the Semaphore is created inside the running event loop
_sem: asyncio.Semaphore | None = None
_current_ms: float = float(BASE_DELAY_MS)


def _get_sem() -> asyncio.Semaphore:
    global _sem
    if _sem is None:
        _sem = asyncio.Semaphore(1)
    return _sem


async def request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    **kwargs,
) -> httpx.Response:
    """
    Send one HTTP request through the global throttle.

    Acquires the single-slot semaphore, waits the current delay ± jitter,
    then fires the request.  Adjusts the running delay based on the
    response status before releasing.
    """
    global _current_ms

    async with _get_sem():
        jitter = random.uniform(-JITTER_MS, JITTER_MS)
        delay  = max(0.0, _current_ms + jitter) / 1000.0
        await asyncio.sleep(delay)

        resp = await getattr(client, method.lower())(url, **kwargs)

        if resp.status_code in BACKOFF_CODES:
            _current_ms = min(_current_ms * BACKOFF_FACTOR, MAX_DELAY_MS)
        elif _current_ms > BASE_DELAY_MS:
            _current_ms = max(float(BASE_DELAY_MS),
                              _current_ms * RECOVERY_STEP)

        return resp
