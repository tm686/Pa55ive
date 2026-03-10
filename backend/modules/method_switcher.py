"""
Pa55ive – HTTP Method Switcher
Replays a given traffic entry across all 7 standard HTTP methods and
returns a results table indicating which methods elicited interesting responses.
"""

import asyncio
import time
import httpx

HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']

# Headers to strip from the replayed request (hop-by-hop / size-related)
_STRIP_HEADERS = {'content-length', 'transfer-encoding', 'host', 'connection'}


async def run_method_switch(entry: dict) -> list[dict]:
    """
    Fire entry across all 7 HTTP methods concurrently.
    Returns list[MethodSwitchResult] dicts.
    """
    url             = entry.get('url', '')
    orig_method     = entry.get('method', 'GET').upper()
    orig_status     = entry.get('status', 200)
    req_headers_raw = entry.get('request_headers', {})
    req_body        = entry.get('request_body', '') or ''

    # Build clean headers
    headers = {
        k: v for k, v in req_headers_raw.items()
        if k.lower() not in _STRIP_HEADERS
    }
    # Ensure a sensible user-agent
    headers.setdefault('User-Agent', 'Pa55ive/1.0')

    tasks = [
        _probe(method, url, headers, req_body, orig_method, orig_status)
        for method in HTTP_METHODS
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    out: list[dict] = []
    for r in results:
        if isinstance(r, dict):
            out.append(r)
        # swallow exceptions silently – those probes are already marked as null
    return out


async def _probe(
    method: str,
    url: str,
    headers: dict,
    body: str,
    orig_method: str,
    orig_status: int,
) -> dict:
    """Fire a single method probe and return a MethodSwitchResult dict."""
    send_body = body if method in ('POST', 'PUT', 'PATCH') else None

    t0 = time.monotonic()
    status: int | None = None
    size: int          = 0
    snippet: str       = ''

    try:
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            verify=False,
        ) as client:
            resp = await client.request(
                method=method,
                url=url,
                headers=headers,
                content=send_body.encode() if send_body else None,
            )
            status  = resp.status_code
            body_b  = await resp.aread()
            size    = len(body_b)
            snippet = body_b[:300].decode('utf-8', errors='replace')
    except Exception as exc:
        snippet = str(exc)[:150]

    elapsed_ms = int((time.monotonic() - t0) * 1000)

    # "interesting" = response differs from 405/501 and from original method's status
    interesting = (
        status is not None
        and status not in (405, 501)
        and status != orig_status
        and method != orig_method
    )

    return {
        'method':       method,
        'status':       status,
        'response_ms':  elapsed_ms,
        'size':         size,
        'body_snippet': snippet,
        'interesting':  interesting,
    }
