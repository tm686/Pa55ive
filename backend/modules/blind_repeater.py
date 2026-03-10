"""
Pa55ive - Blind SQLi Repeater
Fires a single payload across every detected parameter in a traffic entry,
captures full request/response text and response timing for side-by-side
comparison in the dashboard.
"""

import json
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import httpx
import state
from ws.manager import manager

RESPONSE_TRUNCATE = 6000  # chars kept for display


# ---------------------------------------------------------------------------
# Param extraction
# ---------------------------------------------------------------------------

def _extract_url_params(url: str) -> list[tuple[str, str]]:
    """(name, value) pairs from the URL query string."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    return [(k, vs[0]) for k, vs in qs.items()]


def _extract_body_params(body: str, content_type: str) -> list[tuple[str, str]]:
    """(name, value) pairs from the request body."""
    ct = content_type.lower()
    if not body:
        return []
    if "application/x-www-form-urlencoded" in ct:
        qs = parse_qs(body, keep_blank_values=True)
        return [(k, vs[0]) for k, vs in qs.items()]
    if "application/json" in ct or (body.lstrip().startswith("{") and body.rstrip().endswith("}")):
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                return [
                    (k, str(v))
                    for k, v in data.items()
                    if isinstance(v, (str, int, float)) and not isinstance(v, bool)
                ]
        except Exception:
            pass
    return []


# ---------------------------------------------------------------------------
# Param injection
# ---------------------------------------------------------------------------

def _inject_url_param(url: str, param: str, value: str) -> str:
    """Replace a URL query parameter value."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))


def _inject_body_param(body: str, content_type: str, param: str, value: str) -> str:
    """Replace a body parameter value."""
    ct = content_type.lower()
    if "application/x-www-form-urlencoded" in ct:
        qs = parse_qs(body, keep_blank_values=True)
        qs[param] = [value]
        return urlencode(qs, doseq=True)
    if "application/json" in ct or (body.lstrip().startswith("{") and body.rstrip().endswith("}")):
        try:
            data = json.loads(body)
            if isinstance(data, dict) and param in data:
                new_data = dict(data)
                new_data[param] = value
                return json.dumps(new_data)
        except Exception:
            pass
    return body


# ---------------------------------------------------------------------------
# Display formatting
# ---------------------------------------------------------------------------

def _fmt_request(method: str, url: str, headers: dict, body: str) -> str:
    parsed   = urlparse(url)
    path_qs  = parsed.path + ("?" + parsed.query if parsed.query else "")
    lines    = [f"{method} {path_qs} HTTP/1.1"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append("")
        lines.append(body[:2000])
    return "\n".join(lines)


def _fmt_response(status: int | None, body: str | None) -> str:
    if status is None:
        return "(no response – connection error)"
    lines = [f"HTTP/1.1 {status}", ""]
    if body:
        lines.append(body[:RESPONSE_TRUNCATE])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTTP firing
# ---------------------------------------------------------------------------

async def _fire(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: dict,
    body: str,
) -> tuple[float, int | None, str]:
    """Fire one request; returns (elapsed_ms, status, response_body)."""
    # Strip hop-by-hop headers that break httpx
    skip = {"content-length", "host", "connection", "transfer-encoding"}
    clean_headers = {k: v for k, v in headers.items() if k.lower() not in skip}
    t0 = time.monotonic()
    try:
        resp = await client.request(
            method,
            url,
            headers=clean_headers,
            content=body.encode("utf-8", errors="replace") if body else None,
        )
        ms = (time.monotonic() - t0) * 1000
        return ms, resp.status_code, resp.text[:RESPONSE_TRUNCATE]
    except Exception as exc:
        ms = (time.monotonic() - t0) * 1000
        return ms, None, f"[Connection error: {exc}]"


# ---------------------------------------------------------------------------
# Main runner
# ---------------------------------------------------------------------------

async def run_blind_probes(entry: dict, payload: str, sleep_seconds: int) -> None:
    """
    Fire payload in every URL/body parameter of entry.
    Results are stored in state.blind_probes and broadcast via WebSocket.
    """
    method  = entry["method"]
    url     = entry["url"]
    headers = dict(entry.get("request_headers") or {})
    body    = entry.get("request_body") or ""
    ct      = next((v for k, v in headers.items() if k.lower() == "content-type"), "")

    timeout = max(float(sleep_seconds) + 5.0, 12.0) if sleep_seconds else 12.0

    async with httpx.AsyncClient(
        timeout=timeout,
        verify=False,
        follow_redirects=False,
    ) as client:
        # ── Baseline ──────────────────────────────────────────────────────
        base_ms, base_status, base_body = await _fire(client, method, url, headers, body)
        orig_req_str  = _fmt_request(method, url, headers, body)
        orig_resp_str = _fmt_response(base_status, base_body)
        orig_size     = len(base_body)

        await manager.broadcast("blind_probe_start", {
            "traffic_id":  entry["id"],
            "baseline_ms": round(base_ms),
        })

        # ── Collect probe targets ──────────────────────────────────────────
        probes: list[tuple[str, str]] = []   # (param_name, location)
        for name, _ in _extract_url_params(url):
            probes.append((name, "url"))
        for name, _ in _extract_body_params(body, ct):
            probes.append((name, "body"))

        if not probes:
            await manager.broadcast("blind_probe_done", {
                "traffic_id": entry["id"],
                "total":      0,
                "suspected":  0,
            })
            return

        # ── Fire each probe ────────────────────────────────────────────────
        suspected_total = 0
        for param, location in probes:
            if location == "url":
                probe_url  = _inject_url_param(url, param, payload)
                probe_body = body
            else:
                probe_url  = url
                probe_body = _inject_body_param(body, ct, param, payload)

            probe_req_str                        = _fmt_request(method, probe_url, headers, probe_body)
            probe_ms, probe_status, probe_rbody  = await _fire(client, method, probe_url, headers, probe_body)
            probe_resp_str                       = _fmt_response(probe_status, probe_rbody)
            probe_size                           = len(probe_rbody)

            time_diff = probe_ms - base_ms
            size_diff = probe_size - orig_size
            # Timing suspicion: probe took at least (sleep - 1) seconds
            suspected = sleep_seconds > 0 and probe_ms >= (sleep_seconds - 1) * 1000
            if suspected:
                suspected_total += 1

            result: dict = {
                "id":            str(uuid.uuid4()),
                "traffic_id":    entry["id"],
                "param":         param,
                "location":      location,
                "payload":       payload,
                "sleep_seconds": sleep_seconds,
                "baseline_ms":   round(base_ms),
                "probe_ms":      round(probe_ms),
                "time_diff_ms":  round(time_diff),
                "suspected":     suspected,
                "orig_status":   base_status,
                "probe_status":  probe_status,
                "orig_size":     orig_size,
                "probe_size":    probe_size,
                "size_diff":     size_diff,
                "orig_request":  orig_req_str,
                "probe_request": probe_req_str,
                "orig_response": orig_resp_str,
                "probe_response":probe_resp_str,
                "timestamp":     datetime.now(timezone.utc).isoformat(),
            }

            async with state._lock:
                state.blind_probes.append(result)
                if len(state.blind_probes) > state.MAX_BLIND_PROBES:
                    del state.blind_probes[: -state.MAX_BLIND_PROBES]

            await manager.broadcast("blind_probe_result", {"item": result})

    await manager.broadcast("blind_probe_done", {
        "traffic_id": entry["id"],
        "total":      len(probes),
        "suspected":  suspected_total,
    })
