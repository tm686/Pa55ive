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

def _normalise(text: str) -> str:
    """
    Strip dynamic noise (timestamps, nonces, random tokens) before diffing.
    """
    import re
    # Remove common dynamic tokens: UUIDs, Unix timestamps, CSRF tokens
    text = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', 'UUID', text)
    text = re.sub(r'\b\d{10,13}\b', 'TS', text)
    text = re.sub(r'[A-Za-z0-9+/]{32,}={0,2}', 'TOKEN', text)
    return text


def _fingerprint(resp: httpx.Response) -> str:
    """Create a fingerprint of a response for diffing."""
    normalised = _normalise(resp.text)
    return hashlib.sha256(
        f"{resp.status_code}|{len(resp.content)}|{normalised[:4096]}".encode()
    ).hexdigest()


def _responses_differ(baseline: httpx.Response, candidate: httpx.Response) -> bool:
    """
    Return True if the candidate response is meaningfully different from baseline.
    Uses status code, content-length bucket, and body fingerprint.
    """
    if baseline.status_code != candidate.status_code:
        return True
    # Allow ±50 bytes difference as noise
    if abs(len(baseline.content) - len(candidate.content)) > 50:
        return True
    return _fingerprint(baseline) != _fingerprint(candidate)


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
    Sends a baseline request then probes each candidate param.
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

    async with httpx.AsyncClient(timeout=10, follow_redirects=True,
                                  verify=False) as client:
        # Baseline
        try:
            if method == "GET":
                baseline = await client.get(base_url, params=original_params,
                                            headers=headers)
            else:
                baseline = await client.post(base_url, data=original_params,
                                              headers=headers)
        except Exception:
            return []

        # Probe each candidate – throttled to 1 req at a time, 750 ms apart
        for candidate in candidates[:500]:    # Cap at 500 per run
            test_params = dict(original_params)
            test_params[candidate] = "pa55ive_probe_1"
            try:
                if method == "GET":
                    resp = await throttle.request(
                        client, "get", base_url,
                        params=test_params, headers=headers)
                else:
                    resp = await throttle.request(
                        client, "post", base_url,
                        data=test_params, headers=headers)

                if _responses_differ(baseline, resp):
                    results.append({
                        "id":           state.new_id(),
                        "traffic_id":   entry["id"],
                        "kind":         "param",
                        "name":         candidate,
                        "method":       method,
                        "url":          base_url,
                        "baseline_status":   baseline.status_code,
                        "candidate_status":  resp.status_code,
                        "baseline_length":   len(baseline.content),
                        "candidate_length":  len(resp.content),
                        "confidence":   "medium",
                    })
            except Exception:
                pass

    return results


async def mine_headers(entry: dict, wordlist: list[str] | None = None) -> list[dict]:
    """
    Guess hidden/unkeyed HTTP request headers.
    """
    if not state.is_in_scope(entry.get("host", "")):
        return []

    candidates = wordlist or _load_wordlist("headers.txt")
    if not candidates:
        return []

    base_url = entry["url"].split("?")[0]
    method   = entry["method"].upper()
    base_headers = {k: v for k, v in entry.get("request_headers", {}).items()
                    if k.lower() not in ("content-length",)}

    results: list[dict] = []

    async with httpx.AsyncClient(timeout=10, follow_redirects=True,
                                  verify=False) as client:
        # Baseline
        try:
            if method == "GET":
                baseline = await client.get(base_url, headers=base_headers)
            else:
                baseline = await client.post(base_url, headers=base_headers,
                                              data=entry.get("request_body", ""))
        except Exception:
            return []

        for candidate in candidates[:300]:
            test_headers = dict(base_headers)
            test_headers[candidate] = "pa55ive_probe_1"
            try:
                if method == "GET":
                    resp = await throttle.request(
                        client, "get", base_url,
                        headers=test_headers)
                else:
                    resp = await throttle.request(
                        client, "post", base_url,
                        headers=test_headers,
                        data=entry.get("request_body", ""))

                if _responses_differ(baseline, resp):
                    results.append({
                        "id":                state.new_id(),
                        "traffic_id":        entry["id"],
                        "kind":              "header",
                        "name":              candidate,
                        "method":            method,
                        "url":               base_url,
                        "baseline_status":   baseline.status_code,
                        "candidate_status":  resp.status_code,
                        "baseline_length":   len(baseline.content),
                        "candidate_length":  len(resp.content),
                        "confidence":        "medium",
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
