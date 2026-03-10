"""
Pa55ive - Rule-Based Attack Recommendation Engine
Analyses each request/response pair and generates attack recommendations
based on observable patterns. Runs passively in the request pipeline.

All rules are independent functions that return a list of Finding dicts.
Adding a new rule = adding a new function to RULES.
"""

import re
import json
from typing import Any


# ---------------------------------------------------------------------------
# Finding factory
# ---------------------------------------------------------------------------

def _finding(traffic_id: str, attack: str, confidence: str,
             reason: str, details: dict | None = None) -> dict:
    """Build a standardised Finding dict."""
    import state
    fid = state.new_id()
    return {
        "id":              fid,
        "traffic_id":      traffic_id,
        "attack":          attack,        # e.g. "XSS", "IDOR", "SQLi"
        "confidence":      confidence,    # "high" | "medium" | "low"
        "reason":          reason,        # Human-readable explanation
        "details":         details or {},
        "false_positive":  False,
    }


# ---------------------------------------------------------------------------
# Template engine fingerprinting helpers
# ---------------------------------------------------------------------------

# Patterns in headers/body that confirm a server-side template engine
_TEMPLATE_ENGINE_HEADERS = re.compile(
    r'(werkzeug|jinja2?|flask|mako|django|tornado|'      # Python
    r'laravel|symfony|twig|smarty|blade|latte|'          # PHP
    r'thymeleaf|freemarker|velocity|pebble|jinjava|'     # Java
    r'spring|struts|grails|'                             # Java frameworks
    r'handlebars|nunjucks|ejs|liquid|'                   # JavaScript
    r'ruby.*on.*rails|sinatra|haml|slim|erubi)',         # Ruby
    re.I
)

# Template error strings in response body — very strong indicator
_TEMPLATE_ERRORS = re.compile(
    r'(jinja2\.exceptions|TemplateSyntaxError|TemplateNotFound|'
    r'UndefinedError.*jinja|mako\.exceptions|'
    r'Twig_Error|TwigError|TwigLoaderError|'
    r'Smarty error|Smarty_Compiler|'
    r'FreeMarker template error|freemarker\.|'
    r'Velocity error|VTL error|'
    r'ThymeleafException|TemplateEngineException|'
    r'Pebble.*TemplateException|'
    r'django\.template\.exceptions|'
    r'ActionView::Template::Error|ERB.*SyntaxError|'
    r'template.*render.*error|render_error.*template)',
    re.I
)

# Framework-specific response patterns (non-error)
_TEMPLATE_BODY_CLUES = re.compile(
    r'(Powered by.*(?:Django|Flask|Laravel|Rails|Symfony|Spring|Grails)|'
    r'{% (?:block|extends|include|if|for) |'    # Jinja2/Twig/Nunjucks leaking
    r'\$\{[A-Za-z_][A-Za-z0-9_.]+\}|'          # FreeMarker/Velocity style
    r'__jinja_template__|_context\[")',
    re.I
)

def _has_template_engine(entry: dict) -> tuple[bool, str]:
    """
    Return (found: bool, engine_name: str) if any template engine indicator is
    detectable from the response headers or body.
    """
    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}
    body         = entry.get("response_body", "")[:4096]

    # 1. Response headers
    for header in ("server", "x-powered-by", "x-generator", "x-framework"):
        val = resp_lower.get(header, "")
        m = _TEMPLATE_ENGINE_HEADERS.search(val)
        if m:
            return True, m.group(1)

    # 2. Body — template errors are definitive
    m = _TEMPLATE_ERRORS.search(body)
    if m:
        return True, m.group(1).split(".")[0]

    # 3. Body — weaker clues
    m = _TEMPLATE_BODY_CLUES.search(body)
    if m:
        return True, "template engine"

    return False, ""


# ---------------------------------------------------------------------------
# WAF fingerprinting
# ---------------------------------------------------------------------------

_WAF_CHECKS: list[tuple[str, re.Pattern]] = [
    ("Cloudflare",  re.compile(r'cloudflare',                   re.I)),
    ("Akamai",      re.compile(r'akamaighost|akamai-',          re.I)),
    ("Imperva",     re.compile(r'incapsula|imperva|visid_incap', re.I)),
    ("F5 BIG-IP",   re.compile(r'\bts[0-9a-f]{8}\b|x-wa-info', re.I)),
    ("AWS WAF",     re.compile(r'awselb|x-amzn-requestid|x-amz-cf-id', re.I)),
    ("Sucuri",      re.compile(r'sucuri',                       re.I)),
    ("ModSecurity", re.compile(r'mod_security|modsecurity',     re.I)),
    ("Barracuda",   re.compile(r'barra_counter_session',        re.I)),
    ("Fortinet",    re.compile(r'fortiwafsid',                  re.I)),
]

def _detect_waf(entry: dict) -> tuple[bool, str]:
    """Check response headers for known WAF signatures."""
    combined = " ".join(f"{k}: {v}" for k, v in entry.get("response_headers", {}).items())
    for name, pat in _WAF_CHECKS:
        if pat.search(combined):
            return True, name
    return False, ""


# ---------------------------------------------------------------------------
# CSP parsing and weakness detection
# ---------------------------------------------------------------------------

def _parse_csp(csp: str) -> dict[str, list[str]]:
    """Parse a CSP header value into {directive: [sources]}."""
    result: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens:
            result[tokens[0].lower()] = tokens[1:]
    return result

def _csp_issues(directives: dict[str, list[str]], report_only: bool) -> list[str]:
    """Return human-readable CSP weakness strings."""
    issues: list[str] = []
    if report_only:
        issues.append("Report-Only (alerts only, does not block)")
    if not directives:
        return issues
    script_src = directives.get("script-src") or directives.get("default-src") or []
    srcs = " ".join(script_src).lower()
    if "'unsafe-inline'" in srcs:
        issues.append("'unsafe-inline' in script-src")
    if "'unsafe-eval'" in srcs:
        issues.append("'unsafe-eval' in script-src")
    if re.search(r"https?:", srcs):
        issues.append("Scheme source (http:/https:) allows script bypass")
    if "data:" in srcs:
        issues.append("data: URI in script-src")
    if re.search(r'\*\.\w+|\*(?:\s|$)', srcs):
        issues.append("Wildcard host in script-src")
    obj_srcs = directives.get("object-src") or directives.get("default-src") or []
    if "'none'" not in " ".join(obj_srcs).lower():
        issues.append("object-src unrestricted (plugin bypass)")
    base_srcs = directives.get("base-uri", [])
    if not base_srcs or "'none'" not in " ".join(base_srcs).lower():
        issues.append("base-uri unrestricted (base-tag injection)")
    return issues


# ---------------------------------------------------------------------------
# Reflection context detection
# ---------------------------------------------------------------------------

def _reflection_context(value: str, body: str) -> str:
    """Determine where in the document the value is reflected."""
    idx = body.find(value)
    if idx < 0:
        return "unknown"
    before = body[max(0, idx - 500):idx]
    bl     = before.lower()
    if bl.rfind("<script") > bl.rfind("</script"):
        return "js_context"
    if before.rfind("<") > before.rfind(">"):
        tag_snip = before[before.rfind("<"):].lower()
        if re.search(r'\b(href|src|action|formaction|data)\s*=\s*["\']?$', tag_snip):
            return "url_attribute"
        return "attribute"
    return "html_body"


# ---------------------------------------------------------------------------
# XSS attack vectors by context
# ---------------------------------------------------------------------------

_XSS_VECTORS: dict[str, list[str]] = {
    "html_body": [
        "<script>alert(document.domain)</script>",
        "<img src=x onerror=alert(document.domain)>",
        "<svg/onload=alert(document.domain)>",
        "<details open ontoggle=alert(document.domain)>",
        "<iframe srcdoc='<script>alert(document.domain)</script>'>",
    ],
    "js_context": [
        "'-alert(document.domain)-'",
        "\"-alert(document.domain)-\"",
        "</script><script>alert(document.domain)</script>",
        "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e",
        "${alert(document.domain)}",
    ],
    "attribute": [
        "\" onmouseover=\"alert(document.domain)",
        "' autofocus onfocus='alert(document.domain)",
        "\" onload=\"alert(document.domain)",
        "\" onclick=alert(document.domain) x=\"",
    ],
    "url_attribute": [
        "javascript:alert(document.domain)",
        "JaVaScRiPt:alert(document.domain)",
        "data:text/html,<script>alert(document.domain)</script>",
    ],
    "unknown": [
        "<script>alert(document.domain)</script>",
        "<img src=x onerror=alert(document.domain)>",
    ],
}


# ---------------------------------------------------------------------------
# XSS exploitability scoring  (0–100: higher = easier to exploit)
# ---------------------------------------------------------------------------

def _xss_score(
    context: str,
    csp_present: bool,
    report_only: bool,
    csp_weakness: list[str],
    waf: bool,
    httponly: bool,
    xss_prot: str,
) -> int:
    score = 40
    score += {"js_context": 25, "url_attribute": 20,
              "html_body": 15, "attribute": 10, "unknown": 5}.get(context, 5)
    if not csp_present:
        score += 20
    elif report_only:
        score += 12
    elif any(k in " ".join(csp_weakness) for k in ("unsafe-inline", "Scheme", "Wildcard", "data:")):
        score += 8
    else:
        score -= 25   # Strict CSP — no known script bypass
    if waf:
        score -= 20
    if not httponly:
        score += 5
    if "block" in xss_prot.lower():
        score -= 3
    return max(5, min(95, score))


# ---------------------------------------------------------------------------
# Individual rule functions
# Each receives (entry: dict) and returns list[dict] (may be empty).
# entry keys: id, host, method, url, path, status, request_headers,
#             response_headers, request_body, response_body, content_type
# ---------------------------------------------------------------------------

def rule_reflected_input(entry: dict) -> list[dict]:
    """
    Reflected query-string parameter → XSS finding with exploitability scoring.
    Score integrates: reflection context, CSP strength, WAF presence, cookie flags.
    SSTI appended only when a template engine is confirmed in the response.
    """
    import urllib.parse as _up
    findings = []
    url  = entry.get("url", "")
    body = entry.get("response_body", "")
    if not body or not url or "?" not in url:
        return findings

    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}

    waf_found, waf_name = _detect_waf(entry)

    # CSP
    csp_header  = resp_lower.get("content-security-policy", "")
    report_only = bool(resp_lower.get("content-security-policy-report-only", ""))
    if report_only and not csp_header:
        csp_header = resp_lower.get("content-security-policy-report-only", "")
    csp_present    = bool(csp_header or report_only)
    csp_directives = _parse_csp(csp_header) if csp_header else {}
    csp_weakness   = _csp_issues(csp_directives, report_only)

    # Security headers
    xss_prot = resp_lower.get("x-xss-protection", "")
    x_frame  = resp_lower.get("x-frame-options", "not set")
    x_cto    = resp_lower.get("x-content-type-options", "not set")

    # Session cookie HttpOnly flag (assume True = protected, until found otherwise)
    httponly = True
    for k, v in resp_headers.items():
        if k.lower() == "set-cookie" and re.search(r'(session|sess|auth|sid)', v, re.I):
            httponly = "httponly" in v.lower()
            break

    csp_eval_url = ""
    if csp_header:
        csp_eval_url = ("https://csp-evaluator.withgoogle.com/?csp="
                        + _up.quote(csp_header, safe=""))

    qs = url.split("?", 1)[1]
    for part in qs.split("&"):
        if "=" not in part:
            continue
        param, _, value = part.partition("=")
        value = value.split("#")[0]   # strip URL fragment
        if len(value) < 3 or value not in body:
            continue

        context    = _reflection_context(value, body)
        score      = _xss_score(context, csp_present, report_only, csp_weakness,
                                 waf_found, httponly, xss_prot)
        confidence = "high" if score >= 65 else "medium" if score >= 40 else "low"
        vectors    = _XSS_VECTORS.get(context, _XSS_VECTORS["unknown"])

        findings.append(_finding(
            entry["id"], "XSS",
            confidence=confidence,
            reason=(f"Param '{param}' reflected in {context.replace('_', ' ')} "
                    f"– exploitability score {score}/100"),
            details={
                "param":   param,
                "value":   value[:80],
                "context": context,
                "score":   score,
                "csp": {
                    "present":     csp_present,
                    "report_only": report_only,
                    "issues":      csp_weakness,
                    "header":      csp_header[:300],
                    "eval_url":    csp_eval_url,
                },
                "waf": {"detected": waf_found, "name": waf_name},
                "security_headers": {
                    "x_xss_protection":      xss_prot or "not set",
                    "x_content_type_options": x_cto,
                    "x_frame_options":        x_frame,
                },
                "cookie_flags": {"httponly": httponly},
                "attack_vectors": vectors,
            },
        ))

        # SSTI – only when template engine confirmed
        has_te, engine = _has_template_engine(entry)
        if has_te:
            findings.append(_finding(
                entry["id"], "SSTI",
                confidence="high",
                reason=f"Reflected input + template engine ({engine}) – test SSTI payloads",
                details={
                    "param":      param,
                    "engine":     engine,
                    "jinja2":     "{{7*7}} {{config}} {{request.environ}}",
                    "twig":       "{{7*7}} {{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('id')}}",
                    "freemarker": "${7*7} <#assign ex='freemarker.template.utility.Execute'?new()>${ex('id')}",
                    "velocity":   "#set($x=7*7)${x} $class.inspect('java.lang.Runtime').type.getRuntime().exec('id')",
                    "smarty":     "{$smarty.version} {system('id')}",
                    "mako":       "${7*7} <%! import os %>${os.popen('id').read()}",
                },
            ))
    return findings


def rule_numeric_id(entry: dict) -> list[dict]:
    """
    Numeric IDs in URL path or query string → flag for IDOR.
    """
    url = entry.get("url", "")
    if re.search(r'(/\d{1,12}(?:[/?#]|$))|([\?&][a-z_]*id[a-z_]*=\d+)', url, re.I):
        return [_finding(
            entry["id"], "IDOR",
            confidence="medium",
            reason="Numeric identifier detected in URL – potential IDOR target",
            details={"url": url[:200]},
        )]
    return []


def rule_cache_headers(entry: dict) -> list[dict]:
    """
    Cache-related headers present → flag for cache poisoning.
    """
    # Only flag when there is evidence the response was actually served from
    # cache (HIT status or Age > 0) AND the request has user-controlled params
    # that could act as unkeyed inputs.
    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}
    url          = entry.get("url", "")

    # Must have user-controlled params to be worth investigating
    if "?" not in url:
        return []

    # Strong cache-hit signals
    cf_status = resp_lower.get("cf-cache-status", "").upper()
    x_cache   = resp_lower.get("x-cache", "").upper()
    age       = resp_lower.get("age", "0")
    cdn_hit   = (
        "HIT" in cf_status
        or "HIT" in x_cache
        or (age.isdigit() and int(age) > 0)
    )
    if not cdn_hit:
        return []

    found = [k for k in ("cf-cache-status", "x-cache", "age", "x-varnish",
                         "surrogate-control", "cdn-cache-control") if k in resp_lower]
    return [_finding(
        entry["id"], "Cache Poisoning",
        confidence="low",
        reason=f"Response served from cache with user params – test for unkeyed inputs: {', '.join(found)}",
        details={"headers": {k: resp_lower[k] for k in found}},
    )]


_REDIRECT_PARAMS = re.compile(
    r'[\?&](redirect|url|next|return|dest|destination|redirect_uri|goto|'
    r'continue|target|redir|return_url|callback|forward|location|link|'
    r'out|view|to|from|uri|path)=',
    re.I
)

def rule_redirect_params(entry: dict) -> list[dict]:
    """
    Redirect/SSRF parameter names → flag for Open Redirect and SSRF.
    """
    url      = entry.get("url", "")
    req_body = entry.get("request_body", "")
    combined = url + " " + req_body
    m = _REDIRECT_PARAMS.search(combined)
    if m:
        param = m.group(1)
        return [_finding(
            entry["id"], "Open Redirect / SSRF",
            confidence="medium",
            reason=f"Redirect-style parameter '{param}' detected",
            details={"param": param},
        )]
    return []


_SQL_ERRORS = {
    "mysql":      re.compile(
        r'(you have an error in your sql syntax|warning: mysql|mysql_fetch|'
        r'mysqli_|supplied argument is not a valid mysql|'
        r'check the manual that corresponds to your mysql)',
        re.I),
    "mssql":      re.compile(
        r'(unclosed quotation mark|microsoft ole db|sqlserver|'
        r'odbc sql server|incorrect syntax near|sql server.*error|'
        r'procedure.*expects.*parameter)',
        re.I),
    "postgresql": re.compile(
        r'(psqlexception|unterminated quoted string|pg_query|'
        r'postgresql error|column.*does not exist|'
        r'invalid input syntax for type|operator does not exist)',
        re.I),
    "oracle":     re.compile(
        r'(ora-\d{5}|quoted string not properly terminated|'
        r'oracle error|pl/sql|invalid column name)',
        re.I),
    "sqlite":     re.compile(
        r'(sqlite3::|unrecognized token|sqlite_error|'
        r'no such table|near.*syntax error|sqlite.*exception)',
        re.I),
}

def rule_sql_errors(entry: dict) -> list[dict]:
    """
    SQL error strings in response → flag for SQLi and identify DB type.
    """
    body = entry.get("response_body", "")
    if not body:
        return []
    for db_type, pattern in _SQL_ERRORS.items():
        if pattern.search(body):
            return [_finding(
                entry["id"], "SQL Injection",
                confidence="high",
                reason=f"SQL error string detected in response – likely {db_type.upper()}",
                details={"db_type": db_type},
            )]
    return []


_JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')
_JWT_CLAIMS = re.compile(r'"(iss|sub|exp|aud|iat|jti|nbf)"')

def _is_real_jwt(token: str) -> bool:
    """Decode the header and payload to confirm JWT structure."""
    import base64
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return False
        for part in parts[:2]:
            pad = part + "=" * (4 - len(part) % 4)
            decoded = base64.urlsafe_b64decode(pad).decode("utf-8", errors="ignore")
            if _JWT_CLAIMS.search(decoded) or '"alg"' in decoded or '"typ"' in decoded:
                return True
        return False
    except Exception:
        return False

def rule_jwt_detected(entry: dict) -> list[dict]:
    """
    JWT detected in request/response headers or body.
    """
    req_headers  = entry.get("request_headers", {})
    resp_headers = entry.get("response_headers", {})
    req_body     = entry.get("request_body", "")
    resp_body    = entry.get("response_body", "")
    combined = (
        " ".join(str(v) for v in req_headers.values())
        + " " + " ".join(str(v) for v in resp_headers.values())
        + " " + req_body + " " + resp_body[:4096]
    )
    m = _JWT_RE.search(combined)
    if m and _is_real_jwt(m.group(0)):
        return [_finding(
            entry["id"], "JWT Attack",
            confidence="medium",
            reason="JWT token detected – test algorithm confusion (RS256→HS256) and none algorithm",
            details={},
        )]
    return []


def rule_xml_body(entry: dict) -> list[dict]:
    """
    XML request body or content-type → flag for XXE.
    """
    ct       = entry.get("content_type", "").lower()
    req_body = entry.get("request_body", "")
    req_ct   = {k.lower(): v for k, v in entry.get("request_headers", {}).items()}.get("content-type", "")
    if "xml" in ct or "xml" in req_ct or (req_body.lstrip().startswith("<") and ">" in req_body):
        return [_finding(
            entry["id"], "XXE",
            confidence="medium",
            reason="XML body or content-type detected – test for XXE injection",
            details={"content_type": ct or req_ct},
        )]
    return []


_GRAPHQL_PATH = re.compile(r'(/graphql|/api/graphql|/gql|/query)', re.I)
_GRAPHQL_BODY = re.compile(r'"query"\s*:', re.I)

def rule_graphql(entry: dict) -> list[dict]:
    """
    GraphQL endpoint detected → flag for introspection and batching attacks.
    """
    path     = entry.get("path", "")
    req_body = entry.get("request_body", "")
    if _GRAPHQL_PATH.search(path) or _GRAPHQL_BODY.search(req_body):
        return [_finding(
            entry["id"], "GraphQL",
            confidence="medium",
            reason="GraphQL endpoint detected – test introspection, batching, and IDOR via aliases",
            details={"path": path},
        )]
    return []


_UPLOAD_CT   = re.compile(r'(multipart/form-data)', re.I)
_UPLOAD_BODY = re.compile(r'(filename=.*\.(php|jsp|asp|aspx|cfm|cgi|pl|py|rb|sh|exe|war|jar))', re.I)

def rule_file_upload(entry: dict) -> list[dict]:
    """
    File upload parameters detected → flag for unrestricted file upload.
    """
    req_headers = entry.get("request_headers", {})
    req_ct      = {k.lower(): v for k, v in req_headers.items()}.get("content-type", "")
    req_body    = entry.get("request_body", "")[:500]
    if _UPLOAD_CT.search(req_ct):
        # Extra confidence if a dangerous extension is in the body
        m = _UPLOAD_BODY.search(req_body)
        confidence = "high" if m else "medium"
        reason = (f"File upload with extension '{m.group(2)}' detected" if m
                  else "Multipart file upload form detected")
        return [_finding(
            entry["id"], "Unrestricted File Upload",
            confidence=confidence,
            reason=reason,
            details={"extension": m.group(2) if m else None},
        )]
    return []


_TECH_STACK: list[tuple[re.Pattern, str]] = [
    (re.compile(r'php',              re.I), "PHP"),
    (re.compile(r'asp\.net|aspnet',  re.I), "ASP.NET"),
    (re.compile(r'express',          re.I), "Express/Node.js"),
    (re.compile(r'django',           re.I), "Django"),
    (re.compile(r'flask|werkzeug',   re.I), "Flask/Jinja2"),
    (re.compile(r'ruby|rails',       re.I), "Ruby on Rails"),
    (re.compile(r'java|spring|tomcat|jboss|weblogic', re.I), "Java"),
    (re.compile(r'wordpress',        re.I), "WordPress"),
    (re.compile(r'drupal',           re.I), "Drupal"),
    (re.compile(r'laravel',          re.I), "Laravel/Blade"),
    (re.compile(r'symfony',          re.I), "Symfony/Twig"),
    (re.compile(r'nginx',            re.I), "Nginx"),
    (re.compile(r'apache',           re.I), "Apache"),
    (re.compile(r'iis',              re.I), "IIS"),
]

def rule_tech_fingerprint(entry: dict) -> list[dict]:
    """
    X-Powered-By / Server headers → fingerprint tech stack.
    Also checks for template engines and emits a separate SSTI finding.
    """
    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}
    interesting  = {}
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-framework"):
        val = resp_lower.get(header, "")
        if val:
            interesting[header] = val

    if not interesting:
        return []

    combined = " ".join(interesting.values())
    detected = [tech for pattern, tech in _TECH_STACK if pattern.search(combined)]

    findings = [_finding(
        entry["id"], "Tech Fingerprint",
        confidence="low",
        reason=f"Technology stack identified: {', '.join(detected) or combined[:60]}",
        details={"headers": interesting, "technologies": detected},
    )]

    return findings


_CORS_WILDCARD = re.compile(r'access-control-allow-origin', re.I)
_CORS_CREDS    = re.compile(r'access-control-allow-credentials', re.I)

def rule_cors(entry: dict) -> list[dict]:
    """
    Permissive CORS configuration → flag for cross-origin data theft.
    """
    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}
    origin       = resp_lower.get("access-control-allow-origin", "")
    creds        = resp_lower.get("access-control-allow-credentials", "")

    if not origin:
        return []

    if origin == "*":
        return [_finding(
            entry["id"], "CORS Misconfiguration",
            confidence="medium",
            reason="Access-Control-Allow-Origin: * (wildcard) allows any origin to read responses",
            details={"allow_origin": origin},
        )]

    if origin and creds.lower() == "true":
        req_origin = {k.lower(): v for k, v in entry.get("request_headers", {}).items()}.get("origin", "")
        if req_origin and origin == req_origin:
            return [_finding(
                entry["id"], "CORS Misconfiguration",
                confidence="high",
                reason="Reflected Origin with Access-Control-Allow-Credentials: true — cross-origin authenticated reads possible",
                details={"allow_origin": origin, "allow_credentials": creds},
            )]

    return []


_SENSITIVE_COOKIES = re.compile(
    r'(Set-Cookie.*(?:session|sess|auth|token|jwt|sid|user|account|admin))',
    re.I
)

def rule_cookie_security(entry: dict) -> list[dict]:
    """
    Session cookies missing Secure / HttpOnly / SameSite flags.
    """
    resp_headers = entry.get("response_headers", {})
    findings = []
    for k, v in resp_headers.items():
        if k.lower() != "set-cookie":
            continue
        if not _SENSITIVE_COOKIES.search(v):
            continue
        issues = []
        v_lower = v.lower()
        if "httponly" not in v_lower:
            issues.append("HttpOnly missing")
        if "secure" not in v_lower:
            issues.append("Secure missing")
        if "samesite" not in v_lower:
            issues.append("SameSite missing")
        if issues:
            findings.append(_finding(
                entry["id"], "Cookie Security",
                confidence="medium",
                reason=f"Session cookie missing flags: {', '.join(issues)}",
                details={"cookie": v[:120], "issues": issues},
            ))
            break
    return findings


_MISSING_SEC_HEADERS = {
    "x-content-type-options":    "X-Content-Type-Options missing (MIME sniffing)",
    "x-frame-options":           "X-Frame-Options missing (clickjacking risk)",
    "strict-transport-security": "HSTS missing (HTTPS not enforced)",
}

def rule_csp_analysis(entry: dict) -> list[dict]:
    """Analyse CSP header for weaknesses (fires on any HTML response, not just reflected)."""
    import urllib.parse as _up
    resp_lower  = {k.lower(): v for k, v in entry.get("response_headers", {}).items()}
    csp_header  = resp_lower.get("content-security-policy", "")
    report_only = False
    if not csp_header:
        csp_header  = resp_lower.get("content-security-policy-report-only", "")
        report_only = bool(csp_header)
    if not csp_header:
        return []
    if "text/html" not in resp_lower.get("content-type", ""):
        return []
    directives  = _parse_csp(csp_header)
    issues      = _csp_issues(directives, report_only)
    real_issues = [i for i in issues if "Report-Only" not in i]
    if not real_issues:
        return []
    eval_url = ("https://csp-evaluator.withgoogle.com/?csp="
                + _up.quote(csp_header, safe=""))
    return [_finding(
        entry["id"], "CSP Weakness",
        confidence="medium" if len(real_issues) >= 2 else "low",
        reason=f"CSP has {len(real_issues)} weakness(es): {real_issues[0]}",
        details={"issues": issues, "header": csp_header[:300], "eval_url": eval_url},
    )]


def rule_security_headers(entry: dict) -> list[dict]:
    """Flag missing browser security headers on HTML responses."""
    resp_lower = {k.lower(): v for k, v in entry.get("response_headers", {}).items()}
    if "text/html" not in resp_lower.get("content-type", ""):
        return []
    present = set(resp_lower.keys())
    missing = [msg for hdr, msg in _MISSING_SEC_HEADERS.items() if hdr not in present]
    if not missing:
        return []
    return [_finding(
        entry["id"], "Security Headers",
        confidence="low",
        reason=f"Missing security headers: {missing[0]}",
        details={"missing": missing},
    )]


# ---------------------------------------------------------------------------
# CSRF detection
# ---------------------------------------------------------------------------

_STATE_METHODS       = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_TOKEN_NAMES    = re.compile(
    r'(csrf|xsrf|_token|authenticity_token|__requestverificationtoken)',
    re.I
)

def rule_csrf(entry: dict) -> list[dict]:
    """
    State-changing request without an observable CSRF token → flag for CSRF.
    Fires on POST/PUT/PATCH/DELETE that:
      - lack a CSRF-named header or body parameter, AND
      - have a session cookie without SameSite=Strict/Lax
    Skipped for JSON-only APIs (SameSite cookies + CORS are the mitigation there).
    """
    if entry.get("method", "").upper() not in _STATE_METHODS:
        return []

    req_headers  = entry.get("request_headers", {})
    req_lower    = {k.lower(): v for k, v in req_headers.items()}
    resp_headers = entry.get("response_headers", {})
    req_body     = entry.get("request_body", "")
    ct           = req_lower.get("content-type", "")

    # JSON-only requests rely on CORS; skip (SameSite+CORS is the standard mitigation)
    if "application/json" in ct and not "multipart" in ct:
        return []

    # Check for a CSRF token in headers, body, or query string
    combined = (
        " ".join(f"{k}:{v}" for k, v in req_headers.items())
        + " " + req_body + " " + entry.get("url", "")
    )
    if _CSRF_TOKEN_NAMES.search(combined):
        return []   # Token present — not a CSRF candidate

    # Check if session cookie has SameSite (would mitigate CSRF)
    samesite_ok = False
    for k, v in resp_headers.items():
        if k.lower() == "set-cookie" and re.search(r'samesite=(strict|lax)', v, re.I):
            samesite_ok = True
            break

    if samesite_ok:
        return []

    return [_finding(
        entry["id"], "CSRF",
        confidence="medium",
        reason=(f"{entry.get('method','?')} request to {entry.get('path','?')} "
                "has no CSRF token and session cookie lacks SameSite"),
        details={"method": entry.get("method"), "path": entry.get("path", "")},
    )]


# ---------------------------------------------------------------------------
# CRLF injection
# ---------------------------------------------------------------------------

_CRLF_PATTERNS = re.compile(r'(%0d%0a|%0a%0d|\r\n|\n\r|%0a|%0d)', re.I)

def rule_crlf(entry: dict) -> list[dict]:
    """
    CRLF sequence in URL params that is reflected in response headers →
    flag for HTTP response splitting / header injection.
    """
    url = entry.get("url", "")
    if "?" not in url:
        return []

    qs = url.split("?", 1)[1]
    if not _CRLF_PATTERNS.search(qs):
        return []

    # Check if any injected param value appears in a response header
    resp_headers = entry.get("response_headers", {})
    resp_header_blob = " ".join(str(v) for v in resp_headers.values())

    for part in qs.split("&"):
        if "=" not in part:
            continue
        _, _, value = part.partition("=")
        decoded = value.replace("%0d", "\r").replace("%0a", "\n").replace("%0D", "\r").replace("%0A", "\n")
        # Strip CRLF, check if the surrounding value is reflected in headers
        clean = re.sub(r'[\r\n]', '', decoded)
        if len(clean) >= 3 and clean in resp_header_blob:
            return [_finding(
                entry["id"], "CRLF Injection",
                confidence="high",
                reason=f"CRLF sequence in parameter reflected in response header – HTTP response splitting",
                details={"value": value[:80]},
            )]

    return []  # Only report if actually reflected in response headers


# ---------------------------------------------------------------------------
# Host Header Injection
# ---------------------------------------------------------------------------

def rule_host_header_injection(entry: dict) -> list[dict]:
    """
    Detect when the Host header value is reflected in the response body or
    Location header — a prerequisite for password-reset poisoning and
    open-mail-relay abuse.
    """
    req_headers = entry.get("request_headers", {})
    req_lower   = {k.lower(): v for k, v in req_headers.items()}
    host_value  = req_lower.get("host", "")
    if not host_value:
        return []

    resp_headers = entry.get("response_headers", {})
    resp_lower   = {k.lower(): v for k, v in resp_headers.items()}
    body         = entry.get("response_body", "")[:4096]

    # Reflected in Location redirect header (open redirect via host)
    location = resp_lower.get("location", "")
    if host_value in location:
        return [_finding(
            entry["id"], "Host Header Injection",
            confidence="high",
            reason=f"Host header value reflected in Location redirect → password-reset poisoning / open redirect",
            details={"host": host_value, "location": location[:200]},
        )]

    # Reflected in HTML body (link generation based on Host)
    if host_value in body:
        return [_finding(
            entry["id"], "Host Header Injection",
            confidence="medium",
            reason=f"Host header value reflected in response body – test password-reset link poisoning",
            details={"host": host_value},
        )]

    return []


# ---------------------------------------------------------------------------
# Path Traversal / Local File Inclusion
# ---------------------------------------------------------------------------

_PATH_TRAVERSAL_PARAMS = re.compile(
    r'[\?&](file|path|dir|folder|include|page|document|doc|load|template|'
    r'view|content|src|resource|url|img|image|module|name|lang|locale|'
    r'config|filename|filepath|dest|redirect|uri|route)=',
    re.I
)
_PATH_TRAVERSAL_PAYLOADS = re.compile(
    r'(\.\./|\.\.\\|%2e%2e%2f|%252e%252e|%c0%ae|/etc/passwd|/windows/win\.ini)',
    re.I
)
_LFI_RESPONSE_SIGNS = re.compile(
    r'(root:x:0:0|daemon:x:|/bin/bash|/bin/sh|\[boot loader\]|\[operating systems\]'
    r'|for 16-bit app support)',
    re.I
)

def rule_path_traversal(entry: dict) -> list[dict]:
    """
    File-like parameter names in URL → flag for path traversal / LFI.
    High confidence if traversal payload already in URL, or if LFI signs in body.
    """
    url = entry.get("url", "")
    body = entry.get("response_body", "")[:2048]

    # LFI already confirmed — traversal payload AND sensitive file contents in body
    if _PATH_TRAVERSAL_PAYLOADS.search(url) and _LFI_RESPONSE_SIGNS.search(body):
        return [_finding(
            entry["id"], "Path Traversal / LFI",
            confidence="high",
            reason="Path traversal payload detected and file content visible in response",
            details={"url": url[:200]},
        )]

    # Traversal payload in URL (not yet confirmed)
    if _PATH_TRAVERSAL_PAYLOADS.search(url):
        return [_finding(
            entry["id"], "Path Traversal / LFI",
            confidence="medium",
            reason="Path traversal sequence detected in URL – manual verification required",
            details={"url": url[:200]},
        )]

    # File-like parameter name — flag as a target to test manually
    m = _PATH_TRAVERSAL_PARAMS.search(url)
    if m:
        return [_finding(
            entry["id"], "Path Traversal / LFI",
            confidence="low",
            reason=f"File-path parameter '{m.group(1)}' detected – test for path traversal",
            details={"param": m.group(1), "url": url[:200]},
        )]

    return []


# ---------------------------------------------------------------------------
# S3 / Cloud Storage Exposure
# ---------------------------------------------------------------------------

_S3_PATTERN = re.compile(
    r'(https?://([a-zA-Z0-9\-\.]+)\.s3[\.\-][a-zA-Z0-9\-]+\.amazonaws\.com'
    r'|https?://s3[\.\-][a-zA-Z0-9\-]+\.amazonaws\.com/([a-zA-Z0-9\-\.]+)'
    r'|s3://([a-zA-Z0-9\-\.]+))',
    re.I
)

def rule_s3_exposure(entry: dict) -> list[dict]:
    """
    S3 bucket URLs in response body or headers → flag for AWS misconfiguration.
    The bucket name is extracted for use with aws s3 ls.
    """
    body    = entry.get("response_body", "")[:8192]
    headers = " ".join(str(v) for v in entry.get("response_headers", {}).values())
    combined = body + " " + headers

    m = _S3_PATTERN.search(combined)
    if not m:
        return []

    bucket = m.group(2) or m.group(3) or m.group(4) or "unknown"
    return [_finding(
        entry["id"], "AWS S3 Exposure",
        confidence="medium",
        reason=f"S3 bucket reference found: '{bucket}' – check for public read/write",
        details={
            "bucket": bucket,
            "url":    m.group(0)[:150],
            "verify": f"aws s3 ls s3://{bucket} --no-sign-request",
        },
    )]


# ---------------------------------------------------------------------------
# Info Disclosure rules (Panel 7)
# ---------------------------------------------------------------------------

_STACK_TRACE_PHP    = re.compile(r'(Fatal error:|Warning:.*on line \d|Parse error:)', re.I)
_STACK_TRACE_JAVA   = re.compile(r'(\tat [\w$]+\.[\w$]+\(|Exception in thread|NullPointerException)', re.I)
_STACK_TRACE_PYTHON = re.compile(r'(Traceback \(most recent call last\)|File ".*\.py", line \d)', re.I)
_STACK_TRACE_NODE   = re.compile(r'(Error:.*at [\w]+\.js:\d|at Object\.<anonymous>)', re.I)
_STACK_TRACE_DJANGO = re.compile(r'(Django Version:|Exception Type:|Request Method:)', re.I)
_STACK_TRACE_LARAVEL= re.compile(r'(Illuminate\\|Symfony\\Component\\)', re.I)
_STACK_TRACE_RAILS  = re.compile(r'(ActionView::|ActiveRecord::|Application Trace)', re.I)
_STACK_TRACE_ASPNET = re.compile(r'(Stack Trace:|HttpException|\[HttpException|System\.Web\.)', re.I)
_STACK_TRACE_SPRING = re.compile(r'(org\.springframework\.|Caused by: java\.)', re.I)

_STACK_TRACE_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (_STACK_TRACE_PHP,     'PHP',     'high'),
    (_STACK_TRACE_JAVA,    'Java',    'high'),
    (_STACK_TRACE_PYTHON,  'Python',  'high'),
    (_STACK_TRACE_NODE,    'Node.js', 'medium'),
    (_STACK_TRACE_DJANGO,  'Django',  'high'),
    (_STACK_TRACE_LARAVEL, 'Laravel', 'high'),
    (_STACK_TRACE_RAILS,   'Rails',   'high'),
    (_STACK_TRACE_ASPNET,  'ASP.NET', 'high'),
    (_STACK_TRACE_SPRING,  'Spring',  'high'),
]

def rule_stack_trace(entry: dict) -> list[dict]:
    """Detect server-side stack traces / error pages in response body."""
    body = entry.get('response_body', '')[:8192]
    if not body:
        return []
    for pattern, platform, confidence in _STACK_TRACE_PATTERNS:
        m = pattern.search(body)
        if m:
            return [_finding(
                entry['id'], 'Stack Trace Disclosure',
                confidence=confidence,
                reason=f'{platform} stack trace or error message detected in response',
                details={'platform': platform, 'match': m.group(0)[:120]},
            )]
    return []


_PRIVATE_IP_RE = re.compile(
    r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
    r'|192\.168\.\d{1,3}\.\d{1,3}'
    r'|127\.0\.0\.\d{1,3})\b'
)
# Common false-positive values (RFC example addresses)
_IP_FP = {'10.0.0.0', '10.0.0.1', '172.16.0.0', '192.168.0.0', '127.0.0.1'}
# Skip script/style blocks
_SCRIPT_STYLE_RE = re.compile(r'<(script|style)\b', re.I)

def rule_internal_ip(entry: dict) -> list[dict]:
    """Detect private IP addresses leaked in response body."""
    ct = entry.get('content_type', '').lower()
    # Only check HTML / text / JSON bodies, not binary
    if any(x in ct for x in ('image/', 'font/', 'audio/', 'video/')):
        return []
    body = entry.get('response_body', '')[:16384]
    m = _PRIVATE_IP_RE.search(body)
    if not m:
        return []
    ip = m.group(0)
    if ip in _IP_FP:
        return []
    return [_finding(
        entry['id'], 'Internal IP Disclosure',
        confidence='medium',
        reason=f'Private IP address {ip!r} found in response body',
        details={'ip': ip},
    )]


_AWS_ARN_RE      = re.compile(r'arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:\d+:[^\s"\']{3,80}', re.I)
_EC2_METADATA_RE = re.compile(r'169\.254\.169\.254')

def rule_aws_arn(entry: dict) -> list[dict]:
    """Detect AWS ARNs or EC2 metadata endpoint references in response body."""
    body = entry.get('response_body', '')[:16384]
    m = _AWS_ARN_RE.search(body)
    if m:
        return [_finding(
            entry['id'], 'AWS Resource Disclosure',
            confidence='high',
            reason=f'AWS ARN exposed in response: {m.group(0)[:80]}',
            details={'arn': m.group(0)[:120]},
        )]
    if _EC2_METADATA_RE.search(body):
        return [_finding(
            entry['id'], 'AWS Resource Disclosure',
            confidence='high',
            reason='EC2 instance metadata endpoint (169.254.169.254) found in response',
            details={'match': '169.254.169.254'},
        )]
    return []


_DEBUG_BODY_RE = re.compile(
    r'(var_dump\s*\(|print_r\s*\(|debug_backtrace\s*\(|dd\s*\(|'
    r'dump\s*\([^)]{0,60}\)|debug_print_backtrace)',
    re.I
)
_DEBUG_HEADER_SYMFONY = re.compile(r'x-debug-token', re.I)
_DJANGO_DEBUG = re.compile(r'DEBUG\s*=\s*True|You.*re seeing.*this error.*because.*DEBUG.*True', re.I)

def rule_debug_info(entry: dict) -> list[dict]:
    """Detect explicit debug output (var_dump, Symfony profiler, Django DEBUG=True)."""
    body = entry.get('response_body', '')[:8192]
    resp_lower = {k.lower(): v for k, v in entry.get('response_headers', {}).items()}

    if resp_lower.get('x-debug-token'):
        return [_finding(
            entry['id'], 'Debug Information Disclosure',
            confidence='medium',
            reason='Symfony Profiler X-Debug-Token header present',
            details={'header': f"x-debug-token: {resp_lower['x-debug-token'][:80]}"},
        )]
    if _DJANGO_DEBUG.search(body):
        return [_finding(
            entry['id'], 'Debug Information Disclosure',
            confidence='high',
            reason='Django DEBUG=True detected – full stack trace page exposed',
            details={'match': 'Django DEBUG mode'},
        )]
    m = _DEBUG_BODY_RE.search(body)
    if m:
        return [_finding(
            entry['id'], 'Debug Information Disclosure',
            confidence='medium',
            reason=f'Debug function call detected in response body: {m.group(0)[:60]}',
            details={'match': m.group(0)[:80]},
        )]
    return []


_OAUTH_RESPONSE_TYPE_RE = re.compile(r'response_type=(code|token)', re.I)
_OAUTH_STATE_RE         = re.compile(r'[?&]state=', re.I)
_OAUTH_REDIRECT_URI_RE  = re.compile(r'redirect_uri=([^&\s]+)', re.I)

def rule_oauth_state(entry: dict) -> list[dict]:
    """Detect OAuth flows missing the state parameter (CSRF risk)."""
    method = entry.get('method', 'GET').upper()
    if method != 'GET':
        return []
    url = entry.get('url', '')
    if not _OAUTH_RESPONSE_TYPE_RE.search(url):
        return []
    redirect_m = _OAUTH_REDIRECT_URI_RE.search(url)
    redirect   = redirect_m.group(1)[:120] if redirect_m else ''
    if not _OAUTH_STATE_RE.search(url):
        return [_finding(
            entry['id'], 'OAuth Missing State Parameter',
            confidence='high',
            reason='OAuth authorisation request has no state parameter — CSRF attack possible',
            details={'redirect_uri': redirect, 'url': url[:200]},
        )]
    return []


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------
RULES: list = [
    rule_reflected_input,
    rule_numeric_id,
    rule_cache_headers,
    rule_redirect_params,
    rule_sql_errors,
    rule_jwt_detected,
    rule_xml_body,
    rule_graphql,
    rule_file_upload,
    rule_tech_fingerprint,
    rule_cors,
    rule_cookie_security,
    rule_csp_analysis,
    rule_security_headers,
    rule_csrf,
    rule_crlf,
    rule_host_header_injection,
    rule_path_traversal,
    rule_s3_exposure,
    rule_stack_trace,
    rule_internal_ip,
    rule_aws_arn,
    rule_debug_info,
    rule_oauth_state,
]


def run_rules(entry: dict) -> list[dict]:
    """
    Run all registered rules against a traffic entry.
    Returns a (possibly empty) list of Finding dicts.
    """
    import logging
    _log = logging.getLogger("pa55ive.rules")
    results: list[dict] = []
    for rule in RULES:
        try:
            results.extend(rule(entry))
        except Exception as exc:
            _log.warning("Rule %s failed on %s: %s", rule.__name__,
                         entry.get("url", "?")[:80], exc)
    return results
