"""
Pa55ive - Param Miner Module
Wordlist-based header and parameter guessing.
Sends requests with candidate headers/params from bundled wordlists,
uses response diffing to identify unkeyed inputs.

All requests are scope-gated.
"""

import hashlib
import asyncio
import httpx
import state
from modules import throttle

# ---------------------------------------------------------------------------
# Response diffing helpers
# ---------------------------------------------------------------------------

import re as _re

def _normalise(text: str) -> str:
    """Strip dynamic noise before diffing."""
    text = _re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', 'UUID', text)
    text = _re.sub(r'\b\d{10,13}\b', 'TS', text)
    text = _re.sub(r'[A-Za-z0-9+/]{32,}={0,2}', 'TOKEN', text)
    return text


def _fingerprint(resp: httpx.Response) -> str:
    """Fingerprint based on status + normalised body only — NOT content-length,
    since length is checked separately with a tolerance."""
    normalised = _normalise(resp.text)
    return hashlib.sha256(
        f"{resp.status_code}|{normalised[:4096]}".encode()
    ).hexdigest()


def _differs(ref: httpx.Response, candidate: httpx.Response, tolerance: int) -> bool:
    """Return True if candidate meaningfully differs from ref given the tolerance."""
    if ref.status_code != candidate.status_code:
        return True
    if abs(len(ref.content) - len(candidate.content)) > tolerance:
        return True
    return _fingerprint(ref) != _fingerprint(candidate)


def _score_confidence(baseline: httpx.Response,
                      probe1: httpx.Response,
                      probe2: httpx.Response) -> str:
    """Both probes must differ from baseline. Score by how strongly."""
    status_changed = baseline.status_code != probe1.status_code
    len_diff = abs(len(baseline.content) - len(probe1.content))
    if status_changed or len_diff > 200:
        return "high"
    if len_diff > 50:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Wordlist loading
# ---------------------------------------------------------------------------

import pathlib

_WORDLIST_DIR = pathlib.Path(__file__).parent.parent / "wordlists"


def _load_wordlist(filename: str) -> list[str]:
    path = _WORDLIST_DIR / filename
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")]


# ---------------------------------------------------------------------------
# Core mining functions
# ---------------------------------------------------------------------------

async def mine_params(entry: dict, wordlist: list[str] | None = None) -> list[dict]:
    """
    Guess hidden query/body parameters.

    Anti-FP strategy (mirrors Burp Param Miner):
      1. Take TWO baseline requests and measure natural variation.
         If the endpoint is already unstable (baselines differ), skip it.
      2. For each candidate send probe1 (value "pa55ive1").
         If it doesn't differ from baseline, skip.
      3. Send probe2 (value "pa55ive2").  Only report if probe2 ALSO differs
         from baseline — this filters out one-off dynamic responses.
    """
    if not state.is_in_scope(entry.get("host", "")):
        return []

    candidates = wordlist or _load_wordlist("params.txt")
    if not candidates:
        return []

    base_url = entry["url"].split("?")[0]
    method   = entry["method"].upper()
    headers  = {k: v for k, v in entry.get("request_headers", {}).items()
                if k.lower() not in ("content-length",)}
    original_params: dict[str, str] = {}
    if "?" in entry["url"]:
        qs = entry["url"].split("?", 1)[1]
        for part in qs.split("&"):
            if "=" in part:
                k, _, v = part.partition("=")
                original_params[k] = v

    results: list[dict] = []

    async def _req(client, params=None, hdrs=None):
        p = params or original_params
        h = hdrs   or headers
        if method == "GET":
            return await client.get(base_url, params=p, headers=h)
        return await client.post(base_url, data=p, headers=h)

    async with httpx.AsyncClient(timeout=10, follow_redirects=True,
                                  verify=False) as client:
        # ── Step 1: double baseline ──────────────────────────────────────────
        try:
            baseline1 = await _req(client)
            baseline2 = await _req(client)
        except Exception:
            return []

        # Measure natural variation; if endpoint is unstable, bail out
        natural_diff = abs(len(baseline1.content) - len(baseline2.content))
        if natural_diff > 200 or _fingerprint(baseline1) != _fingerprint(baseline2):
            return []   # Too dynamic to mine reliably

        # Use a tolerance of at least 50 bytes or 3× natural drift
        tolerance = max(50, natural_diff * 3)

        # ── Step 2 + 3: probe each candidate ────────────────────────────────
        for candidate in candidates[:500]:
            p1 = dict(original_params); p1[candidate] = "pa55ive1"
            try:
                probe1 = await throttle.request(
                    client, method.lower(), base_url,
                    **{"params" if method == "GET" else "data": p1},
                    headers=headers)

                if not _differs(baseline1, probe1, tolerance):
                    continue   # No change on first probe — skip

                # Verification probe with different value
                p2 = dict(original_params); p2[candidate] = "pa55ive2"
                probe2 = await throttle.request(
                    client, method.lower(), base_url,
                    **{"params" if method == "GET" else "data": p2},
                    headers=headers)

                if not _differs(baseline1, probe2, tolerance):
                    continue   # Second probe didn't confirm — false positive

                results.append({
                    "id":               state.new_id(),
                    "traffic_id":       entry["id"],
                    "kind":             "param",
                    "name":             candidate,
                    "method":           method,
                    "url":              base_url,
                    "baseline_status":  baseline1.status_code,
                    "candidate_status": probe1.status_code,
                    "baseline_length":  len(baseline1.content),
                    "candidate_length": len(probe1.content),
                    "confidence":       _score_confidence(baseline1, probe1, probe2),
                })
            except Exception:
                pass

    return results


async def mine_headers(entry: dict, wordlist: list[str] | None = None) -> list[dict]:
    """
    Guess hidden/unkeyed HTTP request headers.
    Same double-baseline + verification anti-FP strategy as mine_params.
    """
    if not state.is_in_scope(entry.get("host", "")):
        return []

    candidates = wordlist or _load_wordlist("headers.txt")
    if not candidates:
        return []

    base_url     = entry["url"].split("?")[0]
    method       = entry["method"].upper()
    base_headers = {k: v for k, v in entry.get("request_headers", {}).items()
                    if k.lower() not in ("content-length",)}
    body         = entry.get("request_body", "")

    results: list[dict] = []

    async def _req(client, hdrs):
        if method == "GET":
            return await client.get(base_url, headers=hdrs)
        return await client.post(base_url, headers=hdrs, data=body)

    async with httpx.AsyncClient(timeout=10, follow_redirects=True,
                                  verify=False) as client:
        # ── Double baseline ──────────────────────────────────────────────────
        try:
            baseline1 = await _req(client, base_headers)
            baseline2 = await _req(client, base_headers)
        except Exception:
            return []

        natural_diff = abs(len(baseline1.content) - len(baseline2.content))
        if natural_diff > 200 or _fingerprint(baseline1) != _fingerprint(baseline2):
            return []

        tolerance = max(50, natural_diff * 3)

        # ── Probe each candidate ─────────────────────────────────────────────
        for candidate in candidates[:300]:
            h1 = dict(base_headers); h1[candidate] = "pa55ive1"
            try:
                probe1 = await throttle.request(
                    client, method.lower(), base_url,
                    headers=h1,
                    **({} if method == "GET" else {"data": body}))

                if not _differs(baseline1, probe1, tolerance):
                    continue

                h2 = dict(base_headers); h2[candidate] = "pa55ive2"
                probe2 = await throttle.request(
                    client, method.lower(), base_url,
                    headers=h2,
                    **({} if method == "GET" else {"data": body}))

                if not _differs(baseline1, probe2, tolerance):
                    continue

                results.append({
                    "id":               state.new_id(),
                    "traffic_id":       entry["id"],
                    "kind":             "header",
                    "name":             candidate,
                    "method":           method,
                    "url":              base_url,
                    "baseline_status":  baseline1.status_code,
                    "candidate_status": probe1.status_code,
                    "baseline_length":  len(baseline1.content),
                    "candidate_length": len(probe1.content),
                    "confidence":       _score_confidence(baseline1, probe1, probe2),
                })
            except Exception:
                pass

    return results


async def wordlist_from_url(url: str, depth: int = 2, min_len: int = 5) -> list[str]:
    """
    Pure-Python word extractor — crawls HTML pages and extracts candidate words.
    Used as a cross-platform CeWL substitute when Ruby/CeWL is not installed.

    Caps at 50 pages to prevent runaway crawls.
    Only follows links on the same domain.
    """
    import re
    from urllib.parse import urljoin, urlparse

    visited:     set[str] = set()
    words:       set[str] = set()
    base_netloc             = urlparse(url).netloc

    async def _crawl(cur_url: str, remaining: int) -> None:
        if len(visited) >= 50 or cur_url in visited or remaining < 0:
            return
        visited.add(cur_url)
        try:
            async with httpx.AsyncClient(verify=False, timeout=10,
                                          follow_redirects=True) as client:
                resp = await client.get(
                    cur_url,
                    headers={"User-Agent": "Mozilla/5.0 (compatible; Pa55ive/1.0)"},
                )
                text = resp.text
                # Strip <script> / <style> blocks first, then all remaining tags
                stripped = re.sub(r'<script[^>]*>.*?</script>', ' ', text, flags=re.S | re.I)
                stripped = re.sub(r'<style[^>]*>.*?</style>',  ' ', stripped, flags=re.S | re.I)
                stripped = re.sub(r'<[^>]+>', ' ', stripped)
                stripped = re.sub(r'&[a-z]+;', ' ', stripped)  # HTML entities
                # Collect words: must start with a letter, min_len to 60 chars
                for word in re.findall(r'[a-zA-Z][a-zA-Z0-9_\-]{%d,59}' % (min_len - 1), stripped):
                    words.add(word.lower())
                # Follow same-domain links
                if remaining > 0:
                    for href in re.findall(r'href=["\']([^"\'#?]+)["\']', text):
                        next_url = urljoin(cur_url, href)
                        parsed   = urlparse(next_url)
                        if (parsed.netloc == base_netloc
                                and parsed.scheme in ('http', 'https')):
                            await _crawl(next_url, remaining - 1)
        except Exception:
            pass

    await _crawl(url, depth)
    return sorted(words)


async def run_param_miner(
    entry: dict,
    param_wordlist:  list[str] | None = None,
    header_wordlist: list[str] | None = None,
    mode: str = "both",
) -> list[dict]:
    """
    Run header and/or param mining concurrently.
    mode: "both" | "params" | "headers"
    param_wordlist / header_wordlist: override default wordlist files.
    """
    tasks  = []
    if mode in ("both", "params"):
        tasks.append(mine_params(entry, wordlist=param_wordlist))
    if mode in ("both", "headers"):
        tasks.append(mine_headers(entry, wordlist=header_wordlist))
    if not tasks:
        return []
    results = await asyncio.gather(*tasks)
    return [r for sub in results for r in sub]
