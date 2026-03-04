"""
Pa55ive - SQL Injection Detection Module
Three-tier detection system:
  Tier 1 (Passive)    – flags parameters worth testing (no requests sent)
  Tier 2 (Error-based)– injects error-triggering payloads; checks response
  Tier 3 (Time-based) – blind timing payloads; must be manually enabled

All active tiers are scope-gated: they only fire against hosts in state.scope.
Active requests are sent from the backend to avoid blocking Burp's proxy thread.
"""

import re
import time
from datetime import datetime, timezone
import httpx
import state
from modules import throttle
from ws.manager import manager

# ---------------------------------------------------------------------------
# DB-specific error signatures
# ---------------------------------------------------------------------------
DB_ERRORS: dict[str, re.Pattern] = {
    "mysql":      re.compile(
        r'you have an error in your sql syntax|warning: mysql|mysql_fetch|'
        r'mysqli_|supplied argument is not a valid mysql',
        re.I),
    "mssql":      re.compile(
        r'unclosed quotation mark|microsoft ole db|sqlserver|'
        r'odbc sql server|incorrect syntax near|sql server.*error',
        re.I),
    "postgresql": re.compile(
        r'psqlexception|unterminated quoted string|pg_query|'
        r'postgresql error|column.*does not exist',
        re.I),
    "oracle":     re.compile(
        r'ora-\d{5}|quoted string not properly terminated|'
        r'oracle error|pl/sql',
        re.I),
    "sqlite":     re.compile(
        r'sqlite3::|unrecognized token|sqlite_error|'
        r'no such table|near.*syntax error',
        re.I),
}

# ---------------------------------------------------------------------------
# Tier 2 – error-based payloads
# ---------------------------------------------------------------------------
TIER2_PAYLOADS: list[str] = [
    "'", '"', "')", "'))", "\\", ";",
    "' OR '1'='1", "' OR 1=1--", "' AND 1=2--",
]

# ---------------------------------------------------------------------------
# Tier 3 – time-based blind payloads (db-specific)
# ---------------------------------------------------------------------------
TIER3_PAYLOADS: dict[str, list[str]] = {
    "mysql": [
        "' AND SLEEP(5)-- -",
        "1; SELECT SLEEP(5)-- -",
    ],
    "mssql": [
        "'; WAITFOR DELAY '0:0:5'-- -",
        "1; WAITFOR DELAY '0:0:5'-- -",
    ],
    "postgresql": [
        "'; SELECT pg_sleep(5)-- -",
        "1; SELECT pg_sleep(5)-- -",
    ],
    "oracle": [
        "' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',5)-- -",
    ],
    "sqlite": [
        "' AND 1=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(500000000/2))))-- -",
    ],
    "generic": [
        "' AND SLEEP(5)-- -",
        "'; WAITFOR DELAY '0:0:5'-- -",
        "'; SELECT pg_sleep(5)-- -",
    ],
}

SLEEP_SECONDS    = 5
TIMING_THRESHOLD = SLEEP_SECONDS + 2


# ---------------------------------------------------------------------------
# Scan-request recording helper
# ---------------------------------------------------------------------------

async def _record_probe(traffic_id: str, module: str, method: str, url: str,
                        param: str, payload: str,
                        status: int | None, elapsed_ms: int | None,
                        response_body: str) -> None:
    """Store a probe request in state.scan_requests and broadcast to dashboard."""
    rec = {
        "id":               state.new_id(),
        "traffic_id":       traffic_id,
        "module":           module,
        "method":           method.upper(),
        "url":              url,
        "param":            param,
        "payload":          payload,
        "status":           status,
        "response_ms":      elapsed_ms,
        "response_snippet": response_body[:300],
        "timestamp":        datetime.now(timezone.utc).isoformat(),
    }
    state.scan_requests.insert(0, rec)
    if len(state.scan_requests) > state.MAX_SCAN_REQS:
        del state.scan_requests[state.MAX_SCAN_REQS:]
    await manager.broadcast("scan_request", {"item": rec})


# ---------------------------------------------------------------------------
# Tier 1 – passive flagging (no network requests)
# ---------------------------------------------------------------------------

def _parse_params(url: str, body: str) -> dict[str, str]:
    """Extract all parameter name→value pairs from URL querystring and form body."""
    params: dict[str, str] = {}
    qs = url.split("?", 1)[1] if "?" in url else ""
    for source in (qs, body):
        for part in source.split("&"):
            if "=" not in part:
                continue
            k, _, v = part.partition("=")
            if k:
                params[k.strip()] = v.strip()
    return params


def tier1_flag(entry: dict) -> list[str]:
    """
    Return a list of parameter names that look worth testing for SQLi.
    Numeric values and short strings reflected in the response are flagged.
    """
    params = _parse_params(entry.get("url", ""), entry.get("request_body", ""))
    body   = entry.get("response_body", "")
    flagged: list[str] = []
    for name, value in params.items():
        # Numeric parameter
        if re.fullmatch(r'\d+', value):
            flagged.append(name)
        # String reflected in response
        elif len(value) >= 3 and value in body:
            flagged.append(name)
    return flagged


# ---------------------------------------------------------------------------
# Tier 2 – error-based active testing
# ---------------------------------------------------------------------------

async def tier2_test(entry: dict, params: list[str]) -> list[dict]:
    """
    Inject error-based payloads into *params* for the given traffic entry.
    Returns a list of SQLi result dicts.
    """
    results: list[dict] = []
    base_url = entry["url"].split("?")[0]
    method   = entry["method"].upper()
    headers  = {k: v for k, v in entry.get("request_headers", {}).items()
                if k.lower() not in ("content-length", "host")}

    # Parse original params so we can substitute one at a time
    original_params = _parse_params(entry["url"], entry.get("request_body", ""))

    async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                  verify=False) as client:
        for param in params:
            for payload in TIER2_PAYLOADS:
                test_params = dict(original_params)
                test_params[param] = payload

                try:
                    t0 = time.monotonic()
                    if method == "GET":
                        resp = await throttle.request(
                            client, "get", base_url,
                            params=test_params, headers=headers)
                    else:
                        resp = await throttle.request(
                            client, "post", base_url,
                            data=test_params, headers=headers)
                    elapsed_ms = round((time.monotonic() - t0) * 1000)

                    body = resp.text
                    # Record probe for live UI view
                    probe_url = str(resp.url)
                    await _record_probe(entry["id"], "sqli", method, probe_url,
                                        param, payload, resp.status_code,
                                        elapsed_ms, body)

                    for db_type, pattern in DB_ERRORS.items():
                        if pattern.search(body):
                            results.append({
                                "id":          state.new_id(),
                                "traffic_id":  entry["id"],
                                "tier":        2,
                                "param":       param,
                                "payload":     payload,
                                "db_type":     db_type,
                                "status":      resp.status_code,
                                "confidence":  "high",
                                "response_ms": elapsed_ms,
                            })
                            break
                except Exception:
                    pass

    return results


# ---------------------------------------------------------------------------
# Tier 3 – time-based blind testing
# ---------------------------------------------------------------------------

async def tier3_test(entry: dict, params: list[str],
                     db_hint: str | None = None) -> list[dict]:
    """
    Send timing payloads and measure elapsed time.
    Only runs when state.modules['sqli_tier3'] is True.
    """
    results: list[dict] = []
    base_url = entry["url"].split("?")[0]
    method   = entry["method"].upper()
    headers  = {k: v for k, v in entry.get("request_headers", {}).items()
                if k.lower() not in ("content-length", "host")}
    original_params = _parse_params(entry["url"], entry.get("request_body", ""))

    # Choose payloads: use db-specific if we know the type, else try all
    if db_hint and db_hint in TIER3_PAYLOADS:
        payload_map = {db_hint: TIER3_PAYLOADS[db_hint]}
    else:
        payload_map = TIER3_PAYLOADS

    async with httpx.AsyncClient(timeout=SLEEP_SECONDS + 10,
                                  follow_redirects=True, verify=False) as client:
        for param in params:
            for db_type, payloads in payload_map.items():
                for payload in payloads:
                    test_params = dict(original_params)
                    test_params[param] = payload
                    try:
                        start = time.monotonic()
                        if method == "GET":
                            resp = await throttle.request(
                                client, "get", base_url,
                                params=test_params, headers=headers)
                        else:
                            resp = await throttle.request(
                                client, "post", base_url,
                                data=test_params, headers=headers)
                        elapsed    = time.monotonic() - start
                        elapsed_ms = round(elapsed * 1000)

                        await _record_probe(entry["id"], "sqli-t3", method,
                                            str(resp.url), param, payload,
                                            resp.status_code, elapsed_ms, resp.text)

                        if elapsed >= TIMING_THRESHOLD:
                            results.append({
                                "id":          state.new_id(),
                                "traffic_id":  entry["id"],
                                "tier":        3,
                                "param":       param,
                                "payload":     payload,
                                "db_type":     db_type,
                                "status":      resp.status_code,
                                "confidence":  "medium",
                                "response_ms": elapsed_ms,
                            })
                    except Exception:
                        pass

    return results


# ---------------------------------------------------------------------------
# Orchestrator – called by the SQLi router
# ---------------------------------------------------------------------------

async def run_sqli_scan(entry: dict) -> list[dict]:
    """
    Run all enabled tiers against a traffic entry.
    Returns combined results from all tiers.
    """
    if not state.is_in_scope(entry.get("host", "")):
        return []

    results: list[dict] = []

    # Tier 1 – always runs when the scan is triggered
    params = tier1_flag(entry)
    if not params:
        return []

    # Tag tier-1 candidates so the UI can display them even before active testing
    for p in params:
        results.append({
            "id":         state.new_id(),
            "traffic_id": entry["id"],
            "tier":       1,
            "param":      p,
            "payload":    None,
            "db_type":    None,
            "status":     None,
            "confidence": "low",
            "response_ms": None,
        })

    # Tier 2 – error-based (always runs on trigger)
    tier2 = await tier2_test(entry, params)
    results.extend(tier2)

    # Tier 3 – timing (only if manually enabled and tier 2 found nothing)
    if state.modules.get("sqli_tier3") and not tier2:
        db_hint = tier2[0]["db_type"] if tier2 else None
        tier3 = await tier3_test(entry, params, db_hint)
        results.extend(tier3)

    return results
