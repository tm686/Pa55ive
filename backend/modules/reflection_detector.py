"""
Pa55ive – Reflection Detector

For a given traffic entry:
  1. Extracts every injectable parameter (URL query, form body, JSON fields,
     injectable headers, cookies)
  2. Sends a request with a unique canary per parameter
  3. Follows redirects manually (up to MAX_REDIRECTS hops), checking each
     response for the canary
  4. Classifies the reflection context:
       html_body | js_context | attribute | url_attribute | not_reflected
  5. Optionally fires XSS + engine-aware SSTI payloads against confirmed
     reflected parameters

Inspired by XnlReveal (https://github.com/xnl-h4ck3r/XnlReveal).
"""

import asyncio
import json
import re
import time
import uuid
from urllib.parse import (
    parse_qs, urlencode, urlparse, urlunparse,
)

import httpx

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_REDIRECTS  = 5
PROBE_TIMEOUT  = 12.0
CANARY_PREFIX  = "Pa55ive"

# Headers to strip when replaying requests
_SKIP_HEADERS = {'content-length', 'transfer-encoding', 'connection', 'host'}

# Headers present in the original request that may reflect in responses
_INJECT_HEADERS = [
    'User-Agent',
    'Referer',
    'X-Forwarded-For',
    'X-Forwarded-Host',
    'X-Real-IP',
    'X-Original-URL',
    'X-Rewrite-URL',
    'X-Custom-IP-Authorization',
    'CF-Connecting-IP',
    'True-Client-IP',
    'Client-IP',
]

# ---------------------------------------------------------------------------
# SSTI payload table: engine → [(payload, expected_result_substring)]
# ---------------------------------------------------------------------------
SSTI_PAYLOADS: dict[str, list[tuple[str, str]]] = {
    'jinja2':     [('{{7*7}}', '49'),      ('{{7*\'7\'}}', '7777777')],
    'django':     [('{{7*7}}', '49')],
    'tornado':    [('{{7*7}}', '49')],
    'twig':       [('{{7*\'7\'}}', '49'),  ('{{7*7}}', '49')],
    'pebble':     [('{{7*7}}', '49')],
    'mako':       [('${7*7}', '49')],
    'cheetah':    [('${7*7}', '49')],
    'freemarker': [('${7*7}', '49')],
    'velocity':   [('#set($x=7*7)${x}', '49')],
    'thymeleaf':  [('__${7*7}__::.x', '49'), ('#{7*7}', '49')],
    'el':         [('${7*7}', '49'),       ('#{7*7}', '49')],
    'erb':        [('<%= 7*7 %>', '49')],
    'razor':      [('@(1+2)', '3'),         ('@(7*7)', '49')],
    'smarty':     [('{7*7}', '49'),        ('{$smarty.version}', 'Smarty')],
    'groovy':     [('${7*7}', '49')],
    # Generic: try all common forms when engine is unknown
    'generic': [
        ('{{7*7}}', '49'),
        ('${7*7}', '49'),
        ('#{7*7}', '49'),
        ('<%= 7*7 %>', '49'),
        ('@(1+2)', '3'),
        ('__${7*7}__::.x', '49'),
        ('{7*7}', '49'),
    ],
}

# Maps detected stack-tech names → SSTI engine key
_STACK_TO_ENGINE: dict[str, str] = {
    'Flask':       'jinja2',
    'Django':      'django',
    'Jinja2':      'jinja2',
    'Tornado':     'tornado',
    'Mako':        'mako',
    'Ruby':        'erb',
    'Rails':       'erb',
    'Twig':        'twig',
    'Smarty':      'smarty',
    'PHP':         'smarty',
    'Java':        'el',
    'Spring':      'thymeleaf',
    'Thymeleaf':   'thymeleaf',
    'JSP':         'el',
    'Freemarker':  'freemarker',
    'Velocity':    'velocity',
    'Pebble':      'pebble',
    'ASP.NET':     'razor',
    'Razor':       'razor',
    'Groovy':      'groovy',
    'Cheetah':     'cheetah',
}

# XSS probe payloads
XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "'><img src=x onerror=alert(1)>",
    '<svg/onload=alert(1)>',
    'javascript:alert(1)',
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _new_canary() -> str:
    return f"{CANARY_PREFIX}{uuid.uuid4().hex[:8]}"


def _detect_context(body: str, canary: str) -> str:
    """
    Classify where the canary appears in the response body.
    Returns: html_body | js_context | attribute | url_attribute | not_reflected
    """
    if canary not in body:
        return 'not_reflected'

    idx = body.find(canary)

    # Check if inside a <script> block
    for m in re.finditer(r'<script[\s>]', body, re.I):
        end_m = re.search(r'</script\s*>', body[m.start():], re.I)
        if end_m:
            script_end = m.start() + end_m.start()
            if m.start() < idx < script_end:
                return 'js_context'

    # Surrounding context (200 chars before canary)
    ctx_start = max(0, idx - 200)
    ctx = body[ctx_start: idx + len(canary) + 50]

    # URL-type attribute (href, src, action, formaction, data)
    if re.search(
        r'(?:href|src|action|formaction|data)\s*=\s*["\'][^"\']*' + re.escape(canary),
        ctx, re.I
    ):
        return 'url_attribute'

    # Any attribute value
    if re.search(r'=\s*["\'][^"\']*' + re.escape(canary), ctx, re.I):
        return 'attribute'

    return 'html_body'


def _snippet(body: str, needle: str, window: int = 150) -> str:
    idx = body.find(needle)
    if idx == -1:
        return ''
    start = max(0, idx - window)
    end   = min(len(body), idx + len(needle) + window)
    return body[start:end]


def _is_html_encoded(body: str, payload: str) -> bool:
    """Return True if the payload is HTML-entity-encoded in the response."""
    encoded = payload.replace('<', '&lt;').replace('>', '&gt;')
    return encoded in body and payload not in body


# ---------------------------------------------------------------------------
# Parameter extraction
# ---------------------------------------------------------------------------

def extract_params(entry: dict) -> list[dict]:
    """
    Extract all injectable parameters from the entry.
    Returns list[{param, location, original_value, inject_strategy}]
    """
    params: list[dict] = []
    url         = entry.get('url', '')
    method      = entry.get('method', 'GET').upper()
    body        = entry.get('request_body', '') or ''
    headers_raw = entry.get('request_headers', {})

    # ── URL query parameters ─────────────────────────────────────────────────
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    for name, values in qs.items():
        params.append({
            'param':           name,
            'location':        'url_param',
            'original_value':  values[0] if values else '',
            'inject_strategy': 'url_param',
        })

    # ── Body parameters ───────────────────────────────────────────────────────
    ct = headers_raw.get('Content-Type', headers_raw.get('content-type', '')).lower()
    if body:
        if 'application/json' in ct:
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    for key, val in obj.items():
                        if not isinstance(val, (dict, list)):
                            params.append({
                                'param':           key,
                                'location':        'json_field',
                                'original_value':  str(val),
                                'inject_strategy': 'json_field',
                            })
            except Exception:
                pass
        else:
            # form-encoded body or any non-JSON POST
            try:
                fp = parse_qs(body, keep_blank_values=True)
                for name, values in fp.items():
                    params.append({
                        'param':           name,
                        'location':        'body_param',
                        'original_value':  values[0] if values else '',
                        'inject_strategy': 'body_param',
                    })
            except Exception:
                pass

    # ── Injectable headers (only those present in the original request) ───────
    for header in _INJECT_HEADERS:
        for k, v in headers_raw.items():
            if k.lower() == header.lower():
                params.append({
                    'param':           header,
                    'location':        'header',
                    'original_value':  v,
                    'inject_strategy': 'header',
                })
                break

    # ── Cookie parameters ─────────────────────────────────────────────────────
    cookie_hdr = headers_raw.get('Cookie', headers_raw.get('cookie', ''))
    if cookie_hdr:
        for crumb in cookie_hdr.split(';'):
            crumb = crumb.strip()
            if '=' in crumb:
                k, v = crumb.split('=', 1)
                params.append({
                    'param':           k.strip(),
                    'location':        'cookie',
                    'original_value':  v.strip(),
                    'inject_strategy': 'cookie',
                })

    return params


# ---------------------------------------------------------------------------
# Request builder
# ---------------------------------------------------------------------------

def _build_request(
    entry: dict, param_info: dict, value: str
) -> tuple[str, str, dict, str]:
    """
    Return (method, url, headers, body) with `value` injected into the
    parameter described by param_info.
    """
    url         = entry.get('url', '')
    method      = entry.get('method', 'GET').upper()
    orig_body   = entry.get('request_body', '') or ''
    headers_raw = dict(entry.get('request_headers', {}))

    headers = {k: v for k, v in headers_raw.items() if k.lower() not in _SKIP_HEADERS}
    headers.setdefault('User-Agent', 'Pa55ive/1.0')

    strategy = param_info['inject_strategy']
    name     = param_info['param']
    body     = orig_body  # default unchanged

    if strategy == 'url_param':
        parsed   = urlparse(url)
        qs       = parse_qs(parsed.query, keep_blank_values=True)
        qs[name] = [value]
        new_q    = urlencode({k: v[0] for k, v in qs.items()})
        url      = urlunparse(parsed._replace(query=new_q))

    elif strategy == 'json_field':
        try:
            obj = json.loads(orig_body)
            if isinstance(obj, dict):
                obj[name] = value
                body = json.dumps(obj)
        except Exception:
            pass

    elif strategy == 'body_param':
        try:
            fp        = parse_qs(orig_body, keep_blank_values=True)
            fp[name]  = [value]
            body      = urlencode({k: v[0] for k, v in fp.items()})
        except Exception:
            pass

    elif strategy == 'header':
        headers[name] = value

    elif strategy == 'cookie':
        cookie_hdr = headers_raw.get('Cookie', headers_raw.get('cookie', ''))
        parts = []
        for crumb in cookie_hdr.split(';'):
            crumb = crumb.strip()
            if '=' in crumb:
                k, v = crumb.split('=', 1)
                if k.strip() == name:
                    parts.append(f"{k.strip()}={value}")
                else:
                    parts.append(crumb)
            else:
                if crumb:
                    parts.append(crumb)
        headers['Cookie'] = '; '.join(p for p in parts if p)

    return method, url, headers, body


# ---------------------------------------------------------------------------
# Core probe sender (with manual redirect following)
# ---------------------------------------------------------------------------

async def _send_probe(
    method: str, url: str, headers: dict, body: str, needle: str
) -> dict:
    """
    Send one probe request, manually following redirects up to MAX_REDIRECTS.
    Checks each hop's response body for `needle`.
    Returns a result dict.
    """
    redirect_chain: list[str] = []
    cur_url     = url
    cur_method  = method
    cur_body    = body

    try:
        async with httpx.AsyncClient(
            timeout=PROBE_TIMEOUT,
            follow_redirects=False,
            verify=False,
        ) as client:
            for _hop in range(MAX_REDIRECTS + 1):
                resp = await client.request(
                    method  = cur_method,
                    url     = cur_url,
                    headers = headers,
                    content = cur_body.encode('utf-8', errors='replace') if cur_body else None,
                )
                resp_body = (await resp.aread()).decode('utf-8', errors='replace')

                # Check reflection at this hop
                if needle in resp_body:
                    context = _detect_context(resp_body, needle)
                    return {
                        'reflected':        True,
                        'context':          context,
                        'redirect_chain':   redirect_chain,
                        'final_url':        cur_url,
                        'status':           resp.status_code,
                        'response_snippet': _snippet(resp_body, needle),
                    }

                # Follow redirect?
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get('location', '')
                    if not location:
                        break
                    redirect_chain.append(cur_url)
                    # Resolve relative location
                    if location.startswith('/'):
                        p       = urlparse(cur_url)
                        cur_url = f"{p.scheme}://{p.netloc}{location}"
                    elif location.startswith('http'):
                        cur_url = location
                    else:
                        cur_url = location
                    # 301/302/303 → switch to GET
                    if resp.status_code in (301, 302, 303):
                        cur_method = 'GET'
                        cur_body   = ''
                else:
                    break  # not a redirect, canary not found

        return {
            'reflected':        False,
            'context':          'not_reflected',
            'redirect_chain':   redirect_chain,
            'final_url':        cur_url,
            'status':           None,
            'response_snippet': '',
        }

    except Exception as exc:
        return {
            'reflected':        False,
            'context':          'not_reflected',
            'redirect_chain':   redirect_chain,
            'final_url':        cur_url,
            'status':           None,
            'response_snippet': str(exc)[:200],
        }


# ---------------------------------------------------------------------------
# Public API: reflection probing
# ---------------------------------------------------------------------------

async def probe_param(entry: dict, param_info: dict) -> dict:
    """Probe one parameter with a unique canary. Returns ReflectedParam dict."""
    canary = _new_canary()
    method, url, headers, body = _build_request(entry, param_info, canary)
    result = await _send_probe(method, url, headers, body, canary)
    return {
        'param':            param_info['param'],
        'location':         param_info['location'],
        'original_value':   param_info['original_value'],
        'canary':           canary,
        'reflected':        result['reflected'],
        'context':          result['context'],
        'redirect_chain':   result['redirect_chain'],
        'final_url':        result['final_url'],
        'status':           result['status'],
        'response_snippet': result['response_snippet'],
    }


async def run_reflection_probe(entry: dict, broadcast=None) -> list[dict]:
    """
    Probe all extracted parameters for reflection.
    Broadcasts live events if a broadcast callable is provided.
    Returns list[ReflectedParam] dicts.
    """
    params = extract_params(entry)

    if broadcast:
        await broadcast({
            'type': 'reflection_probe_start',
            'data': {'traffic_id': entry['id'], 'param_count': len(params)},
        })

    results: list[dict] = []
    for p in params:
        r = await probe_param(entry, p)
        results.append(r)
        if broadcast:
            await broadcast({
                'type': 'reflection_probe_result',
                'data': {'traffic_id': entry['id'], 'item': r},
            })

    if broadcast:
        await broadcast({
            'type': 'reflection_probe_done',
            'data': {
                'traffic_id':    entry['id'],
                'reflected_count': sum(1 for r in results if r['reflected']),
            },
        })

    return results


# ---------------------------------------------------------------------------
# Public API: XSS / SSTI probing
# ---------------------------------------------------------------------------

async def run_xss_ssti_probes(
    entry: dict,
    reflected_params: list[dict],
    stack_hits: list[dict] | None = None,
    broadcast=None,
) -> list[dict]:
    """
    For each reflected parameter, fire XSS and engine-aware SSTI payloads.
    Returns list[XssProbeResult] dicts.
    """
    if not reflected_params:
        return []

    # Determine candidate template engines from detected stack
    engines: set[str] = set()
    if stack_hits:
        for hit in stack_hits:
            tech = hit.get('tech', '')
            if tech in _STACK_TO_ENGINE:
                engines.add(_STACK_TO_ENGINE[tech])
    if not engines:
        engines = {'generic'}

    if broadcast:
        await broadcast({
            'type': 'xss_probe_start',
            'data': {'traffic_id': entry['id'], 'param_count': len(reflected_params)},
        })

    results: list[dict] = []

    for param_info in reflected_params:
        if not param_info.get('reflected'):
            continue

        # XSS probes
        for payload in XSS_PAYLOADS:
            r = await _fire_single_probe(entry, param_info, payload, 'xss', None, None)
            results.append(r)
            if broadcast:
                await broadcast({
                    'type': 'xss_probe_result',
                    'data': {'traffic_id': entry['id'], 'item': r},
                })

        # SSTI probes — one engine at a time; stop per param on first confirmed hit
        for engine in sorted(engines):
            confirmed = False
            for payload, expected in SSTI_PAYLOADS.get(engine, []):
                r = await _fire_single_probe(
                    entry, param_info, payload, 'ssti', engine, expected
                )
                results.append(r)
                if broadcast:
                    await broadcast({
                        'type': 'xss_probe_result',
                        'data': {'traffic_id': entry['id'], 'item': r},
                    })
                if r.get('hit'):
                    confirmed = True
                    break  # confirmed for this engine; no need for more payloads
            if confirmed:
                break  # confirmed — skip other engines

    if broadcast:
        confirmed_count = sum(1 for r in results if r.get('hit'))
        await broadcast({
            'type': 'xss_probe_done',
            'data': {'traffic_id': entry['id'], 'confirmed': confirmed_count},
        })

    return results


async def _fire_single_probe(
    entry: dict,
    param_info: dict,
    payload: str,
    probe_type: str,
    engine: str | None,
    expected: str | None,
) -> dict:
    """Fire a single XSS or SSTI probe and return an XssProbeResult dict."""
    t0     = time.monotonic()
    method, url, headers, body = _build_request(entry, param_info, payload)

    try:
        async with httpx.AsyncClient(
            timeout=PROBE_TIMEOUT,
            follow_redirects=True,
            verify=False,
        ) as client:
            resp = await client.request(
                method  = method,
                url     = url,
                headers = headers,
                content = body.encode('utf-8', errors='replace') if body else None,
            )
            resp_body = (await resp.aread()).decode('utf-8', errors='replace')
            status    = resp.status_code

    except Exception as exc:
        return {
            'param':            param_info['param'],
            'location':         param_info['location'],
            'payload':          payload,
            'payload_type':     probe_type,
            'engine':           engine,
            'reflected':        False,
            'hit':              False,
            'status':           None,
            'response_ms':      int((time.monotonic() - t0) * 1000),
            'response_snippet': str(exc)[:200],
        }

    elapsed_ms = int((time.monotonic() - t0) * 1000)

    if probe_type == 'xss':
        # "hit" = payload in response AND not only html-entity-encoded
        reflected = payload in resp_body
        hit       = reflected and not _is_html_encoded(resp_body, payload)
        needle    = payload
    else:  # ssti
        reflected = payload in resp_body
        hit       = bool(expected and expected in resp_body)
        needle    = expected if expected else payload

    return {
        'param':            param_info['param'],
        'location':         param_info['location'],
        'payload':          payload,
        'payload_type':     probe_type,
        'engine':           engine,
        'reflected':        reflected,
        'hit':              hit,
        'status':           status,
        'response_ms':      elapsed_ms,
        'response_snippet': _snippet(resp_body, needle),
    }
