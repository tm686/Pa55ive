"""
Pa55ive - Enhanced JavaScript Security Analyzer
JSWZL-class static analysis engine for web security testing.

Analyses JavaScript for:
  - Sources       (user-controlled input entry points)
  - Sinks         (dangerous execution / assignment targets)
  - Secrets       (hardcoded credentials, tokens, API keys — 25+ patterns)
  - Endpoints     (all API paths extracted from fetch/axios/XHR/$.ajax calls)
  - Network       (IDOR, mass-assignment, GraphQL, WebSocket, CORS, SSRF, S3)
  - Auth          (access-control logic, privilege checks, insecure storage)
  - Libraries     (framework fingerprinting with version extraction)
  - Obfuscation   (packed code, eval(atob), sourceMappingURL, base64 payloads)

Scoring: 0–100.  ≥70 = HIGH, ≥35 = MEDIUM, <35 = LOW, <25 = likely FP.
"""

import re
import hashlib
from dataclasses import dataclass
from typing import Optional
import state

# ---------------------------------------------------------------------------
# False-positive suppression: known third-party / CDN domains
# ---------------------------------------------------------------------------
THIRD_PARTY_DOMAINS = re.compile(
    r'(google\.|gstatic\.|youtube\.|doubleclick\.|googletagmanager\.'
    r'|googleanalytics\.|googlesyndication\.|googleapis\.'
    r'|facebook\.net|connect\.facebook|fbcdn\.'
    r'|twitter\.com|twimg\.'
    r'|linkedin\.|cloudflare\.com|cdn\.jsdelivr|unpkg\.com'
    r'|cdnjs\.cloudflare|stackpath\.bootstrapcdn|maxcdn\.bootstrap'
    r'|jquery\.com|ajax\.googleapis|maps\.googleapis'
    r'|recaptcha\.|captcha\.|hotjar\.|segment\.|mixpanel\.'
    r'|amplitude\.|intercom\.|drift\.|zendesk\.'
    r'|newrelic\.|datadog\.|sentry-cdn\.'
    r'|amazonaws\.com/cdn|cloudfront\.net)',
    re.I
)

# Sensitive path keywords that boost endpoint scores
SENSITIVE_PATHS = re.compile(
    r'(admin|internal|debug|root|priv|superuser|config|management|'
    r'console|dashboard|secret|api/v\d|graphql|backup|restore|'
    r'migrate|export|import|upload|download|webhook|actuator|'
    r'metrics|health|status|phpinfo|swagger|openapi|docs)',
    re.I
)

# Internal / non-routable IPs in JS strings
INTERNAL_IP_RE = re.compile(
    r'[\'"`]((?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?::\d+)?)[\'"`]'
    r'|[\'"`](localhost:\d+)[\'"`]'
    r'|[\'"`](127\.0\.0\.[01](?::\d+)?)[\'"`]',
    re.I
)

# ---------------------------------------------------------------------------
# Source definitions
# ---------------------------------------------------------------------------
@dataclass
class SourceRule:
    name:        str
    pattern:     re.Pattern
    description: str
    base_score:  int = 15


SOURCES: list[SourceRule] = [
    SourceRule("location.hash",       re.compile(r'\blocation\.hash\b',                    re.I), "URL fragment – classic DOM XSS source"),
    SourceRule("location.search",     re.compile(r'\blocation\.search\b',                  re.I), "URL query string – user controlled"),
    SourceRule("location.href",       re.compile(r'\blocation\.href\b',                    re.I), "Full URL – user controlled"),
    SourceRule("location.pathname",   re.compile(r'\blocation\.pathname\b',                re.I), "URL path – user controlled"),
    SourceRule("document.URL",        re.compile(r'\bdocument\.URL\b',                     re.I), "Full document URL"),
    SourceRule("document.referrer",   re.compile(r'\bdocument\.referrer\b',                re.I), "HTTP Referer header – user controlled"),
    SourceRule("document.cookie",     re.compile(r'\bdocument\.cookie\b',                  re.I), "Cookie values – may be attacker-controlled"),
    SourceRule("window.name",         re.compile(r'\bwindow\.name\b',                      re.I), "Window name – persists cross-origin"),
    SourceRule("localStorage",        re.compile(r'\blocalStorage\.getItem\s*\(',           re.I), "LocalStorage read – attacker can set via XSS"),
    SourceRule("sessionStorage",      re.compile(r'\bsessionStorage\.getItem\s*\(',        re.I), "SessionStorage read"),
    SourceRule("URLSearchParams",     re.compile(r'\bnew\s+URLSearchParams\b',             re.I), "URL search params constructor"),
    SourceRule("postMessage",         re.compile(r'addEventListener\s*\(\s*[\'"]message[\'"]\s*,', re.I), "postMessage handler – cross-origin messages"),
    SourceRule("history.state",       re.compile(r'\bhistory\.state\b',                    re.I), "History state – may contain attacker data"),
    SourceRule("window.opener",       re.compile(r'\bwindow\.opener\b|\bopener\.',          re.I), "Opener reference – cross-origin tab hijack"),
    SourceRule("WebSocket.onmessage", re.compile(r'\.onmessage\s*=|ws\.onmessage',         re.I), "WebSocket message – external server data"),
    SourceRule("fetch response",      re.compile(r'\.json\(\)|\.text\(\)|\.blob\(\)',       re.I), "Fetch response body – may contain attacker data"),
    SourceRule("XHR responseText",    re.compile(r'\bresponseText\b|\bresponseXML\b',      re.I), "XHR response – may contain attacker data"),
    SourceRule("input.value",         re.compile(r'\binput\.value\b|\.value\s*\|\|',       re.I), "Form input value – direct user input"),
    SourceRule("querystring lib",     re.compile(r'qs\.parse|querystring\.parse',          re.I), "Query string library – user controlled"),
    SourceRule("params object",       re.compile(r'\bparams\[|route\.params\b|useParams\(', re.I), "Route params – user controlled"),
    SourceRule("searchParams",        re.compile(r'searchParams\.get\s*\(',                re.I), "URLSearchParams.get – user controlled"),
]

# ---------------------------------------------------------------------------
# Sink definitions
# ---------------------------------------------------------------------------
@dataclass
class SinkRule:
    name:        str
    pattern:     re.Pattern
    attack:      str
    base_score:  int = 30
    high_risk:   bool = True


SINKS: list[SinkRule] = [
    # DOM XSS
    SinkRule("innerHTML",           re.compile(r'\.innerHTML\s*=(?!=)',           re.I), "DOM XSS",           40, True),
    SinkRule("outerHTML",           re.compile(r'\.outerHTML\s*=(?!=)',           re.I), "DOM XSS",           40, True),
    SinkRule("insertAdjacentHTML",  re.compile(r'insertAdjacentHTML\s*\(',        re.I), "DOM XSS",           38, True),
    SinkRule("document.write",      re.compile(r'document\.write\s*\(',           re.I), "DOM XSS",           36, True),
    SinkRule("document.writeln",    re.compile(r'document\.writeln\s*\(',         re.I), "DOM XSS",           36, True),
    SinkRule("$.html()",            re.compile(r'\$\([^)]+\)\.html\s*\(',         re.I), "jQuery DOM XSS",    35, True),
    SinkRule("$.append()",          re.compile(r'\$\([^)]+\)\.append\s*\(',       re.I), "jQuery DOM XSS",    28, False),
    # React-specific
    SinkRule("dangerouslySetInnerHTML", re.compile(r'dangerouslySetInnerHTML\s*=\s*\{', re.I), "React DOM XSS", 45, True),
    SinkRule("__html prop",         re.compile(r'__html\s*:\s*',                  re.I), "React DOM XSS",     40, True),
    # Angular-specific
    SinkRule("bypassSecurityTrustHtml",         re.compile(r'bypassSecurityTrustHtml\s*\(', re.I), "Angular DOM XSS", 45, True),
    SinkRule("bypassSecurityTrustUrl",          re.compile(r'bypassSecurityTrustUrl\s*\(',  re.I), "Angular Open Redirect", 40, True),
    SinkRule("bypassSecurityTrustResourceUrl",  re.compile(r'bypassSecurityTrustResourceUrl\s*\(', re.I), "Angular Script Injection", 42, True),
    SinkRule("bypassSecurityTrustScript",       re.compile(r'bypassSecurityTrustScript\s*\(', re.I), "Angular Code Execution", 45, True),
    # Code execution
    SinkRule("eval",                re.compile(r'\beval\s*\(',                    re.I), "Code Execution",    45, True),
    SinkRule("Function()",          re.compile(r'\bnew\s+Function\s*\(',          re.I), "Code Execution",    45, True),
    SinkRule("setTimeout str",      re.compile(r'setTimeout\s*\(\s*[\'"`]',       re.I), "Code Execution",    35, True),
    SinkRule("setInterval str",     re.compile(r'setInterval\s*\(\s*[\'"`]',      re.I), "Code Execution",    35, True),
    SinkRule("execScript",          re.compile(r'\bexecScript\s*\(',              re.I), "Code Execution",    45, True),
    # Open redirect — window.location forms (most commonly missed by researchers)
    SinkRule("window.location =",      re.compile(r'window\.location\s*=(?!=)',         re.I), "Open Redirect",  35, True),
    SinkRule("window.location.href =", re.compile(r'window\.location\.href\s*=(?!=)',   re.I), "Open Redirect",  35, True),
    SinkRule("location.href =",        re.compile(r'(?<!window\.)location\.href\s*=(?!=)', re.I), "Open Redirect", 30, True),
    SinkRule("location.replace",       re.compile(r'location\.replace\s*\(',            re.I), "Open Redirect",  30, True),
    SinkRule("location.assign",        re.compile(r'location\.assign\s*\(',             re.I), "Open Redirect",  30, True),
    SinkRule("window.open",            re.compile(r'window\.open\s*\(',                 re.I), "Open Redirect",  25, True),
    SinkRule("navigate",               re.compile(r'\bnavigate\s*\(\s*[^\'"`\n]*(?:location|url|href|path)', re.I), "Open Redirect", 22, False),
    # DOM manipulation via history API
    SinkRule("history.pushState",      re.compile(r'history\.(?:pushState|replaceState)\s*\(', re.I), "DOM Manipulation", 20, False),
    # Cross-origin domain relaxation
    SinkRule("document.domain =",      re.compile(r'document\.domain\s*=(?!=)',         re.I), "Domain Relaxation", 40, True),
    # Script/resource injection
    SinkRule("script.src =",        re.compile(r'\bscript\.src\s*=(?!=)',          re.I), "Script Injection",  38, True),
    SinkRule("iframe.src =",        re.compile(r'\biframe\.src\s*=(?!=)',          re.I), "Iframe Injection",  30, True),
    SinkRule("src assignment",      re.compile(r'\.(src|href|action)\s*=\s*(?![\'"](http|/|#))', re.I), "Dynamic Resource Load", 25, False),
    # PostMessage abuse
    SinkRule("postMessage send",    re.compile(r'\.postMessage\s*\(',              re.I), "postMessage Abuse", 20, False),
    # Prototype pollution
    SinkRule("__proto__",           re.compile(r'__proto__\[|__proto__\.',         re.I), "Prototype Pollution", 40, True),
    SinkRule("prototype pollut",    re.compile(r'prototype\s*\[\s*[\'"]|constructor\[', re.I), "Prototype Pollution", 35, True),
    SinkRule("Object.assign",       re.compile(r'Object\.assign\s*\(',            re.I), "Prototype Pollution Risk", 20, False),
    SinkRule("_.merge / deepMerge", re.compile(r'_\.merge\s*\(|deepMerge\s*\(|\.merge\s*\(', re.I), "Prototype Pollution Risk", 22, False),
    # Template injection indicators
    SinkRule("template literal sink", re.compile(r'`[^`]*\$\{[^}]*(?:location|cookie|hash|search|name)[^}]*\}[^`]*`', re.I), "DOM XSS via Template Literal", 40, True),
]

# ---------------------------------------------------------------------------
# Secret / credential patterns  (25+ patterns)
# ---------------------------------------------------------------------------
@dataclass
class SecretRule:
    name:       str
    pattern:    re.Pattern
    confidence: str   # "high" | "medium"


SECRETS: list[SecretRule] = [
    # Cloud providers
    SecretRule("AWS Access Key ID",    re.compile(r'\b(AKIA[0-9A-Z]{16})\b'), "high"),
    SecretRule("AWS Secret Key",       re.compile(r'[Aa][Ww][Ss]_?[Ss][Ee][Cc][Rr][Ee][Tt][_\s]*[Kk][Ee][Yy][\'"\s:=]+([A-Za-z0-9/+=]{40})'), "high"),
    SecretRule("GCP API Key",          re.compile(r'\b(AIza[0-9A-Za-z_-]{35})\b'), "high"),
    SecretRule("GCP Service Account",  re.compile(r'"type"\s*:\s*"service_account"'), "high"),
    SecretRule("Azure Storage Key",    re.compile(r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9/+=]{86}', re.I), "high"),
    SecretRule("Azure SAS Token",      re.compile(r'sv=\d{4}-\d{2}-\d{2}&s[a-z]=&[a-z=&]+sig=[A-Za-z0-9%+/=]{40,}', re.I), "high"),
    # Source control
    SecretRule("GitHub Token (classic)",    re.compile(r'\b(ghp_[A-Za-z0-9]{36})\b'), "high"),
    SecretRule("GitHub Fine-grained PAT",   re.compile(r'\b(github_pat_[A-Za-z0-9_]{82})\b'), "high"),
    SecretRule("GitHub OAuth",              re.compile(r'\b(gho_[A-Za-z0-9]{36})\b'), "high"),
    SecretRule("GitLab Token",              re.compile(r'\b(glpat-[A-Za-z0-9_-]{20})\b'), "high"),
    # Communication
    SecretRule("Slack Bot Token",      re.compile(r'\b(xoxb-[A-Za-z0-9-]{50,})\b'), "high"),
    SecretRule("Slack App Token",      re.compile(r'\b(xoxa-2-[A-Za-z0-9-]{50,})\b'), "high"),
    SecretRule("Slack Webhook",        re.compile(r'hooks\.slack\.com/services/[A-Za-z0-9/]+', re.I), "high"),
    SecretRule("Discord Bot Token",    re.compile(r'\b([MNO][a-zA-Z0-9_-]{23}\.[\w-]{6}\.[\w-]{27})\b'), "high"),
    SecretRule("Telegram Bot Token",   re.compile(r'\b(\d{8,10}:[A-Za-z0-9_-]{35})\b'), "high"),
    SecretRule("Twilio Account SID",   re.compile(r'\b(AC[a-zA-Z0-9]{32})\b'), "high"),
    SecretRule("Twilio Auth Token",    re.compile(r'twilio[^\'"\n]{0,30}[\'"][a-zA-Z0-9]{32}[\'"]', re.I), "high"),
    SecretRule("SendGrid API Key",     re.compile(r'\b(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})\b'), "high"),
    SecretRule("Mailgun API Key",      re.compile(r'\b(key-[0-9a-zA-Z]{32})\b'), "high"),
    # Payment
    SecretRule("Stripe Secret Key",    re.compile(r'\b(sk_live_[0-9a-zA-Z]{24,})\b'), "high"),
    SecretRule("Stripe Publishable",   re.compile(r'\b(pk_live_[0-9a-zA-Z]{24,})\b'), "medium"),
    SecretRule("Stripe Test Key",      re.compile(r'\b(sk_test_[0-9a-zA-Z]{24,})\b'), "medium"),
    SecretRule("PayPal Client ID",     re.compile(r'paypal[^\'"\n]{0,30}client[_-]?id[\'"\s:=]+([A-Za-z0-9_-]{48,})', re.I), "medium"),
    SecretRule("Square Access Token",  re.compile(r'\b(sq0atp-[0-9A-Za-z\-_]{22})\b'), "high"),
    # Auth/Tokens
    SecretRule("JWT Token",            re.compile(r'\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b'), "high"),
    SecretRule("NPM Token",            re.compile(r'\b(npm_[A-Za-z0-9]{36})\b'), "high"),
    SecretRule("PyPI Token",           re.compile(r'\b(pypi-[A-Za-z0-9_-]{32,})\b'), "high"),
    SecretRule("Private Key (PEM)",    re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'), "high"),
    SecretRule("Certificate",          re.compile(r'-----BEGIN CERTIFICATE-----'), "medium"),
    SecretRule("Bearer Token",         re.compile(r'\bBearer\s+([A-Za-z0-9._~+/-]{20,})\b'), "medium"),
    # Services
    SecretRule("Firebase Config",      re.compile(r'https://[a-z0-9-]+\.firebaseio\.com', re.I), "medium"),
    SecretRule("Cloudinary URL",       re.compile(r'cloudinary://\d{15}:[a-zA-Z0-9_-]{27}@', re.I), "high"),
    SecretRule("Heroku API Key",       re.compile(r'heroku[^\'"\n]{0,20}[\'"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[\'"]', re.I), "high"),
    SecretRule("Shodan API Key",       re.compile(r'shodan[^\'"\n]{0,20}[\'"][A-Za-z0-9]{32}[\'"]', re.I), "medium"),
    SecretRule("Mapbox Token",         re.compile(r'\b(pk\.eyJ1[A-Za-z0-9_-]{30,})\b'), "medium"),
    SecretRule("RapidAPI Key",         re.compile(r'X-RapidAPI-Key[\'"\s:]+([A-Za-z0-9]{40,})', re.I), "high"),
    # Generic
    SecretRule("Hardcoded Password",   re.compile(r'(?:password|passwd|pwd)\s*(?:=|:)\s*[\'"][^\'"]{6,}[\'"]', re.I), "medium"),
    SecretRule("Generic API Key",      re.compile(r'(?:api[_-]?key|apikey|auth[_-]?key|access[_-]?key)\s*[=:]\s*[\'"][A-Za-z0-9+/=_-]{12,}[\'"]', re.I), "medium"),
    SecretRule("Generic Secret",       re.compile(r'(?:secret|client_secret|app_secret|consumer_secret)\s*[=:]\s*[\'"][A-Za-z0-9+/=_-]{12,}[\'"]', re.I), "medium"),
    SecretRule("Database URL",         re.compile(r'(?:mysql|postgres|mongodb|redis|amqp)://[a-zA-Z0-9:@._/-]{10,}', re.I), "high"),
    SecretRule("Connection String",    re.compile(r'(?:server|data source|initial catalog)=[^;]{3,};.*(?:password|pwd)=[^;]{3,}', re.I), "high"),
    SecretRule("Basic Auth URL",       re.compile(r'https?://[a-zA-Z0-9]+:[a-zA-Z0-9@!#$%^&*()\-_+=]{4,}@[a-zA-Z0-9.-]+', re.I), "high"),
]

# ---------------------------------------------------------------------------
# Endpoint extraction — fetch / axios / XHR / $.ajax calls
# ---------------------------------------------------------------------------

# fetch('URL') or fetch("URL") or fetch(`URL`)
FETCH_RE = re.compile(
    r'\bfetch\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# fetch({method:'POST', url:'...'}) or {url:'...', method:'...'}
FETCH_OBJ_RE = re.compile(
    r'\bfetch\s*\(\s*\{[^}]*url\s*:\s*[\'"`]([^\'"` ]+)[\'"`][^}]*\}',
    re.I
)
# axios.get/post/put/delete/patch('URL')
AXIOS_RE = re.compile(
    r'\baxios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# axios({method:'POST', url:'URL'})
AXIOS_OBJ_RE = re.compile(
    r'\baxios\s*\(\s*\{[^}]*(?:url\s*:\s*[\'"`]([^\'"` ]+)[\'"`][^}]*method\s*:\s*[\'"`](\w+)[\'"`]'
    r'|method\s*:\s*[\'"`](\w+)[\'"`][^}]*url\s*:\s*[\'"`]([^\'"` ]+)[\'"`])',
    re.I
)
# XHR: xhr.open('METHOD', 'URL')
XHR_OPEN_RE = re.compile(
    r'\.open\s*\(\s*[\'"`](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\'"`]\s*,\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# jQuery: $.ajax({url:'...', type:'...'}) or $.get/post('URL')
JQUERY_AJAX_RE = re.compile(
    r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*[\'"`]([^\'"` ]+)[\'"`]',
    re.I
)
JQUERY_SHORTHAND_RE = re.compile(
    r'\$\.(get|post|getJSON|getScript|load)\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# request library: request('URL') or request.get/post('URL')
REQUEST_RE = re.compile(
    r'\brequest\s*(?:\.\s*(get|post|put|delete|patch))?\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# superagent: superagent.get('URL')
SUPERAGENT_RE = re.compile(
    r'\bsuperagent\s*\.\s*(get|post|put|delete|patch)\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# Got/node-fetch: got('URL') got.get/post('URL')
GOT_RE = re.compile(
    r'\bgot\s*(?:\.\s*(get|post|put|delete|patch))?\s*\(\s*[\'"`]([^\'"` ]{4,})[\'"`]',
    re.I
)
# URL string literals that look like API paths (catch remaining ones)
API_PATH_RE = re.compile(
    r'[\'"`](/(?:api|v\d+|rest|gql|graphql|internal|external|service|services|admin|auth|oauth|'
    r'account|accounts|user|users|profile|profiles|payment|payments|order|orders|'
    r'upload|download|webhook|ws|stream)[/a-zA-Z0-9_-]{0,120})[\'"`]',
    re.I
)
# GraphQL operation strings
GRAPHQL_QUERY_RE = re.compile(
    r'(?:query|mutation|subscription)\s+(\w+)\s*(?:\([^)]*\))?\s*\{[^}]{5,}',
    re.I
)
# S3 bucket references
S3_BUCKET_RE = re.compile(
    r'[\'"`](s3://[a-zA-Z0-9-._]{3,63}/[^\'"` ]*)[\'"`]'
    r'|[\'"`](https?://[a-zA-Z0-9-]{3,63}\.s3(?:-[a-z0-9-]+)?\.amazonaws\.com[^\'"` ]*)[\'"`]',
    re.I
)

# ---------------------------------------------------------------------------
# Network / endpoint patterns
# ---------------------------------------------------------------------------
IDOR_PATH_RE      = re.compile(r'[\'"`](/(?:api/v\d+/)?(?:users?|accounts?|profiles?|orders?|invoices?|tickets?|items?|records?)/)[\'"`+]', re.I)
IDOR_PARAM_RE     = re.compile(r'\b(?:userId|accountId|profileId|orderId|recordId|itemId)\b', re.I)
GRAPHQL_RE        = re.compile(r'(?:query|mutation|subscription)\s+\w*\s*\{|__schema|__type|introspection', re.I)
WEBSOCKET_RE      = re.compile(r'new\s+WebSocket\s*\(', re.I)
MASS_ASSIGN_RE    = re.compile(r'[\'"`](?:role|isAdmin|is_admin|admin|permission|privilege|group|access_level)[\'"`]', re.I)
CORS_WILDCARD_RE  = re.compile(r'Access-Control-Allow-Origin[\'"\s:]+\*', re.I)
CORS_REFLECT_RE   = re.compile(r'request\.origin|req\.headers\[.origin.\]|allowedOrigins\s*=', re.I)
DEBUG_ENDPOINT_RE = re.compile(r'[\'"`]/(?:debug|test|dev|staging|admin|console|actuator|health|metrics|status|phpinfo|info\.php|swagger|openapi|api-docs)[\'"`]', re.I)
UPLOAD_RE         = re.compile(r'new\s+FormData\(\)|multipart/form-data|\.append\s*\([\'"]file', re.I)
OAUTH_RE          = re.compile(r'(?:redirect_uri|callback_url|return_url)\s*[=:]\s*[\'"][^\'",;]+[\'"]', re.I)
SSRF_FETCH_RE     = re.compile(r'fetch\s*\(\s*(?:url|host|target|endpoint|server|proxy)', re.I)
PROXY_RE          = re.compile(r'[\'"`](?:X-Forwarded-For|X-Real-IP|X-Original-URL|X-Forwarded-Host)[\'"`]', re.I)

# ---------------------------------------------------------------------------
# Auth / access control patterns
# ---------------------------------------------------------------------------
AUTH_GUARD_RE   = re.compile(r'if\s*\([^)]*(?:isAdmin|is_admin|role|permission|canAccess|hasPermission|authorized|authenticated)[^)]*\)', re.I)
JWT_VERIFY_RE   = re.compile(r'jwt\.verify|jsonwebtoken\.verify|\.decode\([\'"`]', re.I)
AUTH_BYPASS_RE  = re.compile(r'(?:isAdmin|is_admin|admin)\s*=\s*true|bypass\s*=\s*true|skipAuth\s*=\s*true', re.I)
COOKIE_SET_RE   = re.compile(r'document\.cookie\s*=', re.I)
STORAGE_CRED_RE = re.compile(r'(?:localStorage|sessionStorage)\.setItem\s*\([\'"](?:token|auth|jwt|session|password|secret)[\'"]', re.I)
HARDCODED_ROLE  = re.compile(r'[\'"`](?:admin|superuser|root|staff)[\'"`]\s*(?:===|==|!==|!=)', re.I)

# ---------------------------------------------------------------------------
# Library fingerprinting
# ---------------------------------------------------------------------------
LIBRARY_RE: list[tuple[str, re.Pattern]] = [
    ("React",         re.compile(r'React\.createElement|__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom',         re.I)),
    ("Vue",           re.compile(r'new\s+Vue\(|createApp\(|__VUE_DEVTOOLS_GLOBAL_HOOK__',                  re.I)),
    ("Angular",       re.compile(r'ng-version|angular\.module\(|@angular/core',                            re.I)),
    ("Next.js",       re.compile(r'__NEXT_DATA__|next/router|_app\.js|_document\.js',                     re.I)),
    ("Nuxt",          re.compile(r'__NUXT__|nuxt-link|@nuxt/',                                             re.I)),
    ("jQuery",        re.compile(r'jQuery\(|window\.\$\s*=\s*jQuery|\bjQuery\.fn\.',                       re.I)),
    ("Lodash",        re.compile(r'_\.merge|_\.assign|_\.cloneDeep|lodash',                                re.I)),
    ("Axios",         re.compile(r'\baxios\s*(?:\.\s*(?:get|post|create)|require)',                        re.I)),
    ("Backbone",      re.compile(r'Backbone\.Model|Backbone\.View',                                        re.I)),
    ("Ember",         re.compile(r'Ember\.Application|@ember/',                                            re.I)),
    ("Svelte",        re.compile(r'svelte/store|__svelte|SvelteComponent',                                 re.I)),
    ("Alpine.js",     re.compile(r'x-data=|x-on:|Alpine\.',                                               re.I)),
    ("Webpack",       re.compile(r'webpackJsonp|__webpack_require__|webpackChunk',                         re.I)),
    ("Vite",          re.compile(r'/@vite/|vite\.config|import\.meta\.hot',                               re.I)),
    ("Socket.io",     re.compile(r'io\.connect\(|socket\.io|io\(\s*[\'"`]',                               re.I)),
    ("TypeScript",    re.compile(r'__esModule|Object\.defineProperty\(exports,\s*"__esModule"',            re.I)),
]

VERSION_RE = re.compile(r'(?:@|version[=:\'"\s]+|v)(\d+\.\d+(?:\.\d+)?)', re.I)

# ---------------------------------------------------------------------------
# Obfuscation / packing detection
# ---------------------------------------------------------------------------
PACKER_RE       = re.compile(r'eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)', re.I)
EVAL_ATOB_RE    = re.compile(r'eval\s*\(\s*atob\s*\(', re.I)
EVAL_DECODE_RE  = re.compile(r'eval\s*\(\s*(?:unescape|decodeURIComponent)\s*\(', re.I)
EVAL_CONCAT_RE  = re.compile(r'eval\s*\(\s*[\'"`][^\'"`]{0,3}[\'"`]\s*\+\s*[\'"`]', re.I)  # eval("..." + "...")
HEX_STRING_RE   = re.compile(r'(?:\\x[0-9a-fA-F]{2}){8,}')   # 4+ hex escapes = probably obfuscated
UNICODE_ESC_RE  = re.compile(r'(?:\\u[0-9a-fA-F]{4}){6,}')   # 6+ unicode escapes = probably obfuscated
SOURCEMAP_RE    = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)', re.I)
BASE64_BLOB_RE  = re.compile(r'atob\s*\(\s*[\'"`]([A-Za-z0-9+/=]{40,})[\'"`]\s*\)')

# ---------------------------------------------------------------------------
# Scoring constants
# ---------------------------------------------------------------------------
class Score:
    BASE                  = 10
    NETWORK               = 20
    SINK_WITH_TAINT       = 30
    SINK_STATIC           = 12
    AUTH_INDICATOR        = 10
    MUTATION_MERGE        = 20
    SSRF                  = 25
    FILE_UPLOAD           = 15
    SECRET_HIGH           = 48
    SECRET_MEDIUM         = 34
    LIBRARY               = 6

    # Bonuses
    SENSITIVE_PATH        = 20
    DYNAMIC_CONSTRUCTION  = 10
    NO_AUTH_HEADERS       = 10
    USER_INPUT_TO_SINK    = 25
    PROTOTYPE_POLLUTION   = 15
    USER_CONTROLLED       = 15
    USER_CONTROLLED_REQ   = 16
    IDOR                  = 18
    MASS_ASSIGNMENT       = 22
    SQLI                  = 24
    CORS_ISSUE            = 20
    DEBUG_ENDPOINT        = 22
    OAUTH_OPEN_REDIRECT   = 18
    ENDPOINT              = 15
    OBFUSCATION           = 30
    SOURCEMAP             = 20
    S3_EXPOSURE           = 35
    INTERNAL_IP           = 25
    GRAPHQL_OP            = 22

    # Unvalidated redirect bonus (tainted sink with no URL validation guard)
    UNVALIDATED_REDIRECT  = 15

    # Penalties
    THIRD_PARTY           = -20
    DYNAMIC_ENDPOINT      = -6
    STATIC_SINK           = -18   # Applied when no taint evidence nearby

    # Bands
    HIGH_THRESHOLD   = 70
    MEDIUM_THRESHOLD = 35
    FP_THRESHOLD     = 25   # Below this = likely false positive


def _confidence(score: int) -> str:
    if score >= Score.HIGH_THRESHOLD:   return "high"
    if score >= Score.MEDIUM_THRESHOLD: return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _line_number(content: str, match: re.Match) -> int:
    return content[: match.start()].count("\n") + 1


def _match_str(m: re.Match, max_len: int = 120) -> str:
    """Return the exact regex match text for frontend highlighting."""
    return m.group(0)[:max_len]


def _snippet(lines: list[str], line: int, radius: int = 3) -> str:
    start = max(0, line - 1 - radius)
    end   = min(len(lines), line - 1 + radius + 1)
    return "\n".join(
        f"{'→' if i + 1 == line else ' '} {i+1:4d} | {lines[i]}"
        for i in range(start, end)
    )


def _context_window(lines: list[str], line: int, radius: int = 8) -> str:
    start = max(0, line - 1 - radius)
    end   = min(len(lines), line - 1 + radius + 1)
    return "\n".join(lines[start:end])


def _is_tainted_nearby(context: str) -> bool:
    """
    Heuristic: check if any source pattern appears in the context window
    around a sink. Reduces FP rate for static assignments.
    """
    source_patterns = [
        r'location\.',
        r'document\.cookie',
        r'window\.name',
        r'localStorage\.',
        r'sessionStorage\.',
        r'\.responseText\b',
        r'\.value\b',
        r'URLSearchParams',
        r'getParameter|getParam|queryParam',
        r'req\.(query|body|params)\.',
        r'request\.(GET|POST|query|form)',
        r'e\.data\b',
        r'event\.data\b',
        r'searchParams\.get',
        r'params\[',
        r'useParams\(',
        r'route\.params',
    ]
    combined = "|".join(source_patterns)
    return bool(re.search(combined, context, re.I))


_URL_VALIDATION_RE = re.compile(
    r'startsWith\s*\(\s*[\'"]/'                    # startsWith('/') — relative-only guard
    r'|startsWith\s*\(\s*[\'"]https?://'           # startsWith('https://') — absolute guard
    r'|new\s+URL\s*\('                             # new URL(input) — parse + validate
    r'|encodeURIComponent\s*\('                    # encoding as mitigation
    r'|allowedOrigins?|allowList|whitelist|ALLOWED_ORIGINS?'  # explicit allowlist
    r'|indexOf\s*\(\s*[\'"]://[\'"].*===?\s*-1'   # checking for scheme absence
    r'|\.match\s*\(\s*/\^https?:'                  # regex validation
    r'|isValidUrl|validateUrl|isSafeUrl|sanitizeUrl|safeRedirect'  # custom validators
    r'|/\^https?:\\/'                              # regex literal for scheme check
    r'|\.test\s*\([^)]*(?:url|href|redirect)',     # .test() on url variable
    re.I,
)


def _has_url_validation(context: str) -> bool:
    """
    Return True if there is evidence of URL validation near a redirect sink.
    Presence of validation guards significantly reduces exploitability.
    """
    return bool(_URL_VALIDATION_RE.search(context))


def _has_auth_header_nearby(context: str) -> bool:
    return bool(re.search(r'Authorization|Bearer\s|apiKey|api_key|X-Api-Key|token\s*:', context, re.I))


def _is_url_like(s: str) -> bool:
    """Return True if the string looks like a real URL or path."""
    if not s or len(s) < 2:
        return False
    if s.startswith(('/', 'http://', 'https://', 'ws://', 'wss://', '//')):
        return True
    return False


def _dedup_key(finding: dict) -> str:
    parts = [
        finding.get("type", ""),
        finding.get("name", ""),
        finding.get("attack", ""),
        finding.get("source_url", ""),
        str(finding.get("line", 0)),
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Endpoint extraction helper
# ---------------------------------------------------------------------------

def _extract_endpoints(js_content: str, lines: list[str]) -> list[dict]:
    """
    Extract all network call endpoints from fetch, axios, XHR, jQuery, etc.
    Returns list of endpoint dicts with {url, method, line, snippet, has_auth}.
    """
    endpoints: list[dict] = []
    seen_urls: set[str] = set()

    def _add(url: str, method: str, line: int, context: str) -> None:
        url = url.strip()
        if not url or url in seen_urls:
            return
        seen_urls.add(url)
        has_auth = _has_auth_header_nearby(context)
        is_sensitive = bool(SENSITIVE_PATHS.search(url))
        score = Score.BASE + Score.ENDPOINT
        if is_sensitive:
            score += Score.SENSITIVE_PATH
        if not has_auth:
            score += Score.NO_AUTH_HEADERS
        endpoints.append({
            "url":       url,
            "method":    method.upper() if method else "GET",
            "line":      line,
            "has_auth":  has_auth,
            "sensitive": is_sensitive,
            "score":     score,
            "snippet":   _snippet(lines, line),
        })

    # fetch('url')
    for m in FETCH_RE.finditer(js_content):
        url = m.group(1)
        if not _is_url_like(url):
            continue
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        # Try to detect method from nearby code
        method_m = re.search(r'method\s*:\s*[\'"`](\w+)[\'"`]', ctx, re.I)
        method = method_m.group(1) if method_m else "GET"
        _add(url, method, line, ctx)

    # axios.method('url')
    for m in AXIOS_RE.finditer(js_content):
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        _add(m.group(2), m.group(1), line, ctx)

    # XMLHttpRequest.open('METHOD', 'url')
    for m in XHR_OPEN_RE.finditer(js_content):
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        _add(m.group(2), m.group(1), line, ctx)

    # $.ajax({url: '...'})
    for m in JQUERY_AJAX_RE.finditer(js_content):
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        type_m = re.search(r'type\s*:\s*[\'"`](\w+)[\'"`]', ctx, re.I)
        method = type_m.group(1) if type_m else "GET"
        _add(m.group(1), method, line, ctx)

    # $.get/post/etc('url')
    for m in JQUERY_SHORTHAND_RE.finditer(js_content):
        method = "POST" if m.group(1).lower() == "post" else "GET"
        line   = _line_number(js_content, m)
        ctx    = _context_window(lines, line)
        _add(m.group(2), method, line, ctx)

    # superagent.method('url')
    for m in SUPERAGENT_RE.finditer(js_content):
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        _add(m.group(2), m.group(1), line, ctx)

    # API path strings (catch remaining paths not in a direct call)
    for m in API_PATH_RE.finditer(js_content):
        path = m.group(1)
        if path in seen_urls:
            continue
        line = _line_number(js_content, m)
        ctx  = _context_window(lines, line)
        _add(path, "?", line, ctx)

    return endpoints


# ---------------------------------------------------------------------------
# Main analysis function
# ---------------------------------------------------------------------------

def analyze_js(js_content: str, source_url: str, traffic_id: str,
               score_threshold: int = Score.FP_THRESHOLD) -> list[dict]:
    """
    Analyse a JavaScript string for security issues.
    Returns a list of finding dicts with 0-100 confidence scores.
    Findings below `score_threshold` are tagged as likely false positives
    but still returned (UI can filter them).
    """
    if not js_content or len(js_content) < 50:
        return []

    is_third_party = bool(THIRD_PARTY_DOMAINS.search(source_url))
    lines = js_content.splitlines()
    results: list[dict] = []
    seen_keys: set[str] = set()

    def _emit(finding: dict) -> None:
        if is_third_party:
            finding["score"] = max(0, finding.get("score", Score.BASE) + Score.THIRD_PARTY)
        finding["score"]              = max(0, min(100, finding.get("score", Score.BASE)))
        finding["confidence"]         = _confidence(finding["score"])
        finding["likely_false_positive"] = finding["score"] < Score.FP_THRESHOLD
        key = _dedup_key(finding)
        if key in seen_keys:
            return
        seen_keys.add(key)
        finding.setdefault("id",         state.new_id())
        finding.setdefault("traffic_id", traffic_id)
        finding.setdefault("source_url", source_url)
        finding.setdefault("source",     "python")
        results.append(finding)

    # ===========================================================================
    # 0. OBFUSCATION / PACKING DETECTION
    # ===========================================================================

    # eval(function(p,a,c,k,e,r){}) — p,a,c,k,e,r packer
    for m in PACKER_RE.finditer(js_content):
        line = _line_number(js_content, m)
        _emit({
            "type":        "obfuscation",
            "name":        "p,a,c,k,e,r Packed Code",
            "attack":      "Obfuscated JavaScript",
            "description": "Code is packed with eval(function(p,a,c,k,e,r){}). Analysis is limited on packed code. "
                           "Use a JS unpacker (e.g. https://matthewfl.com/unPacker.html) to read it.",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.OBFUSCATION,
        })
        break

    # eval(atob(...)) — base64-packed
    for m in EVAL_ATOB_RE.finditer(js_content):
        line = _line_number(js_content, m)
        _emit({
            "type":        "obfuscation",
            "name":        "eval(atob()) — Base64 Packed",
            "attack":      "Obfuscated JavaScript",
            "description": "Code runs base64-decoded JS via eval(). High risk: may hide malicious payloads.",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.OBFUSCATION + 5,
        })
        break

    # eval(unescape/decodeURIComponent)
    for m in EVAL_DECODE_RE.finditer(js_content):
        line = _line_number(js_content, m)
        _emit({
            "type":        "obfuscation",
            "name":        "eval(decode()) — Encoded Payload",
            "attack":      "Obfuscated JavaScript",
            "description": "Code runs URL/percent-decoded JS via eval(). May hide payloads.",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.OBFUSCATION,
        })
        break

    # Hex string obfuscation
    for m in HEX_STRING_RE.finditer(js_content):
        line = _line_number(js_content, m)
        _emit({
            "type":        "obfuscation",
            "name":        "Hex-Encoded String",
            "attack":      "Obfuscated JavaScript",
            "description": "Long hex escape sequence detected — possibly obfuscated string content.",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + 15,
        })
        break

    # Source map URL
    for m in SOURCEMAP_RE.finditer(js_content):
        map_url = m.group(1)
        line    = _line_number(js_content, m)
        _emit({
            "type":        "obfuscation",
            "name":        "Source Map Detected",
            "attack":      "Information Disclosure",
            "description": f"Source map reference found: {map_url}. May expose original unminified source code.",
            "endpoint":    map_url,
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.SOURCEMAP,
        })

    # ===========================================================================
    # 1. SOURCES
    # ===========================================================================
    for rule in SOURCES:
        for m in rule.pattern.finditer(js_content):
            line = _line_number(js_content, m)
            _emit({
                "type":        "source",
                "name":        rule.name,
                "attack":      "DOM XSS Source",
                "description": rule.description,
                "match":       _match_str(m),
                "line":        line,
                "snippet":     _snippet(lines, line),
                "score":       Score.BASE + rule.base_score,
            })
            break   # One per source type per script

    # ===========================================================================
    # 2. SINKS
    # ===========================================================================
    for rule in SINKS:
        for m in rule.pattern.finditer(js_content):
            line    = _line_number(js_content, m)
            context = _context_window(lines, line)
            tainted = _is_tainted_nearby(context)

            # Detect the specific high-value case: redirect sink + taint + no validation
            # This is the Synack pattern: window.location set from user input without guards
            is_redirect_sink       = rule.attack == "Open Redirect"
            unvalidated_redirect   = is_redirect_sink and tainted and not _has_url_validation(context)

            base = Score.BASE + rule.base_score
            if tainted:
                base += Score.USER_INPUT_TO_SINK
                if unvalidated_redirect:
                    base += Score.UNVALIDATED_REDIRECT
            else:
                base += Score.STATIC_SINK

            attack = "Unvalidated DOM Redirect" if unvalidated_redirect else rule.attack
            desc = (
                f"{rule.name} receives tainted input with no URL validation — "
                "attacker can redirect to phishing page or steal session tokens via URL fragment"
                if unvalidated_redirect
                else f"Dangerous sink: {rule.name}"
            )

            _emit({
                "type":        "sink",
                "name":        rule.name,
                "attack":      attack,
                "description": desc,
                "tainted":     tainted,
                "match":       _match_str(m),
                "line":        line,
                "snippet":     _snippet(lines, line),
                "score":       base,
            })
            break   # One per sink type per script

    # ===========================================================================
    # 3. SECRETS
    # ===========================================================================
    for rule in SECRETS:
        for m in rule.pattern.finditer(js_content):
            line      = _line_number(js_content, m)
            matched   = m.group(0)
            line_text = lines[line - 1] if line <= len(lines) else ""
            # Skip commented lines
            if line_text.lstrip().startswith("//") or line_text.lstrip().startswith("*"):
                continue
            score = Score.BASE + (Score.SECRET_HIGH if rule.confidence == "high" else Score.SECRET_MEDIUM)
            _emit({
                "type":              "secret",
                "name":              rule.name,
                "attack":            "Sensitive Information Disclosure",
                "description":       f"Potential hardcoded credential: {rule.name}",
                "secret_confidence": rule.confidence,
                "preview":           matched[:60] + ("…" if len(matched) > 60 else ""),
                "line":              line,
                "snippet":           _snippet(lines, line),
                "score":             score,
            })
            break   # One match per secret type

    # ===========================================================================
    # 4. ENDPOINT EXTRACTION (NEW — core JSWZL capability)
    # ===========================================================================
    endpoints = _extract_endpoints(js_content, lines)
    for ep in endpoints:
        _emit({
            "type":        "endpoint",
            "name":        ep["url"],
            "attack":      "API Surface Discovery",
            "description": f"Discovered API endpoint: {ep['method']} {ep['url']}",
            "endpoint":    ep["url"],
            "method":      ep["method"],
            "has_auth":    ep["has_auth"],
            "sensitive":   ep["sensitive"],
            "tainted":     False,
            "line":        ep["line"],
            "snippet":     ep["snippet"],
            "score":       ep["score"],
        })

    # GraphQL query/mutation strings
    for m in GRAPHQL_QUERY_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        op    = m.group(0)[:200]
        score = Score.BASE + Score.NETWORK + Score.GRAPHQL_OP
        _emit({
            "type":        "endpoint",
            "name":        f"GraphQL: {m.group(1)}",
            "attack":      "GraphQL Operation",
            "description": f"GraphQL operation extracted: {m.group(0)[:80]}…",
            "endpoint":    op,
            "method":      "POST",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       score,
        })

    # S3 bucket exposure
    for m in S3_BUCKET_RE.finditer(js_content):
        url  = (m.group(1) or m.group(2) or "").strip()
        line = _line_number(js_content, m)
        _emit({
            "type":        "endpoint",
            "name":        "S3 Bucket Reference",
            "attack":      "Cloud Storage Exposure / SSRF",
            "description": f"S3 bucket URL in client code: {url[:80]}",
            "endpoint":    url,
            "method":      "GET",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.S3_EXPOSURE,
        })

    # Internal / private IP addresses
    for m in INTERNAL_IP_RE.finditer(js_content):
        ip   = next(filter(None, m.groups()), "")
        line = _line_number(js_content, m)
        _emit({
            "type":        "network",
            "name":        "Internal IP / Localhost",
            "attack":      "SSRF / Information Disclosure",
            "description": f"Internal address in client-side code: {ip}",
            "endpoint":    ip,
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.INTERNAL_IP,
        })

    # ===========================================================================
    # 5. NETWORK / ENDPOINT ANALYSIS
    # ===========================================================================

    # IDOR candidates
    for m in IDOR_PATH_RE.finditer(js_content):
        line    = _line_number(js_content, m)
        context = _context_window(lines, line)
        score   = Score.BASE + Score.NETWORK + Score.IDOR
        if SENSITIVE_PATHS.search(m.group(0)):
            score += Score.SENSITIVE_PATH
        if not _has_auth_header_nearby(context):
            score += Score.NO_AUTH_HEADERS
        _emit({
            "type":        "network",
            "name":        "IDOR Candidate",
            "attack":      "IDOR",
            "description": "API endpoint with user ID pattern – test for IDOR",
            "endpoint":    m.group(1),
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       score,
        })

    # Mass assignment
    for m in MASS_ASSIGN_RE.finditer(js_content):
        line    = _line_number(js_content, m)
        context = _context_window(lines, line)
        if re.search(r'(POST|PUT|PATCH|fetch|axios|xhr)', context, re.I):
            score = Score.BASE + Score.NETWORK + Score.MASS_ASSIGNMENT
            _emit({
                "type":        "network",
                "name":        "Mass Assignment",
                "attack":      "Mass Assignment",
                "description": f"Privilege field '{m.group(0)}' in network request – test for mass assignment",
                "line":        line,
                "snippet":     _snippet(lines, line),
                "score":       score,
            })
            break

    # GraphQL usage
    for m in GRAPHQL_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        score = Score.BASE + Score.NETWORK + 15
        if "__schema" in m.group(0) or "introspection" in m.group(0).lower():
            score += 10
        _emit({
            "type":        "network",
            "name":        "GraphQL",
            "attack":      "GraphQL Introspection / Batching",
            "description": "GraphQL usage detected – test introspection, batching, and alias attacks",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       score,
        })
        break

    # WebSocket
    for m in WEBSOCKET_RE.finditer(js_content):
        line    = _line_number(js_content, m)
        context = _context_window(lines, line)
        tainted = _is_tainted_nearby(context)
        score   = Score.BASE + Score.NETWORK + (Score.USER_CONTROLLED_REQ if tainted else 0)
        _emit({
            "type":        "network",
            "name":        "WebSocket Connection",
            "attack":      "WebSocket Hijacking",
            "description": "WebSocket connection – check for missing origin validation",
            "tainted":     tainted,
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       score,
        })
        break

    # CORS issues
    for pattern, attack in [(CORS_WILDCARD_RE, "CORS Misconfiguration – wildcard"),
                             (CORS_REFLECT_RE,  "CORS Misconfiguration – reflected origin")]:
        for m in pattern.finditer(js_content):
            line  = _line_number(js_content, m)
            _emit({
                "type":        "network",
                "name":        "CORS",
                "attack":      attack,
                "description": "CORS policy may be misconfigured",
                "line":        line,
                "snippet":     _snippet(lines, line),
                "score":       Score.BASE + Score.CORS_ISSUE,
            })
            break

    # Debug / admin endpoints
    for m in DEBUG_ENDPOINT_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "network",
            "name":        "Debug/Admin Endpoint",
            "attack":      "Broken Access Control",
            "description": f"Sensitive endpoint reference: {m.group(0)}",
            "endpoint":    m.group(0).strip('\'"` '),
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.DEBUG_ENDPOINT,
        })
        break

    # SSRF risk: fetch called with a variable URL
    for m in SSRF_FETCH_RE.finditer(js_content):
        line    = _line_number(js_content, m)
        context = _context_window(lines, line)
        tainted = _is_tainted_nearby(context)
        if tainted:
            _emit({
                "type":        "network",
                "name":        "SSRF Risk",
                "attack":      "Server-Side Request Forgery",
                "description": "fetch() called with a user-controlled URL variable – test for SSRF",
                "tainted":     True,
                "line":        line,
                "snippet":     _snippet(lines, line),
                "score":       Score.BASE + Score.SSRF + Score.USER_CONTROLLED,
            })
            break

    # Reverse proxy headers in JS
    for m in PROXY_RE.finditer(js_content):
        line = _line_number(js_content, m)
        _emit({
            "type":        "network",
            "name":        "Proxy/Forwarding Header",
            "attack":      "IP Spoofing / Cache Poisoning",
            "description": f"Proxy header reference: {m.group(0)}",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + 18,
        })
        break

    # File upload
    for m in UPLOAD_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "network",
            "name":        "File Upload",
            "attack":      "Unrestricted File Upload",
            "description": "FormData / multipart upload detected",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.FILE_UPLOAD,
        })
        break

    # OAuth redirect
    for m in OAUTH_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "network",
            "name":        "OAuth Redirect",
            "attack":      "Open Redirect / OAuth Abuse",
            "description": f"Hardcoded redirect URI: {m.group(0)[:80]}",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.OAUTH_OPEN_REDIRECT + 10,
        })
        break

    # ===========================================================================
    # 6. AUTH / ACCESS CONTROL
    # ===========================================================================

    for m in AUTH_GUARD_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "auth",
            "name":        "Auth Guard",
            "attack":      "Broken Access Control",
            "description": "Client-side auth check – may be bypassable",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.AUTH_INDICATOR + 5,
        })
        break

    for m in AUTH_BYPASS_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "auth",
            "name":        "Auth Bypass Pattern",
            "attack":      "Privilege Escalation",
            "description": f"Suspicious privilege assignment: '{m.group(0)}'",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.AUTH_INDICATOR + Score.SENSITIVE_PATH,
        })
        break

    for m in HARDCODED_ROLE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "auth",
            "name":        "Hardcoded Role Check",
            "attack":      "Broken Access Control",
            "description": f"Hardcoded role comparison: {m.group(0)}",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + Score.AUTH_INDICATOR + 12,
        })
        break

    for m in STORAGE_CRED_RE.finditer(js_content):
        line  = _line_number(js_content, m)
        _emit({
            "type":        "auth",
            "name":        "Credential in Storage",
            "attack":      "Insecure Storage",
            "description": "Sensitive token stored in localStorage/sessionStorage – XSS can steal it",
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + 25,
        })
        break

    for m in COOKIE_SET_RE.finditer(js_content):
        line    = _line_number(js_content, m)
        context = _context_window(lines, line)
        tainted = _is_tainted_nearby(context)
        _emit({
            "type":        "auth",
            "name":        "Cookie Write",
            "attack":      "Cookie Manipulation",
            "description": "document.cookie write – may allow session fixation if user-controlled",
            "tainted":     tainted,
            "line":        line,
            "snippet":     _snippet(lines, line),
            "score":       Score.BASE + (20 if tainted else 10),
        })
        break

    # ===========================================================================
    # 7. LIBRARY FINGERPRINTING
    # ===========================================================================
    for lib_name, lib_re in LIBRARY_RE:
        m = lib_re.search(js_content)
        if not m:
            continue
        idx        = m.start()
        surrounding = js_content[max(0, idx - 100): idx + 200]
        ver_m      = VERSION_RE.search(surrounding)
        version    = ver_m.group(1) if ver_m else None
        score      = Score.BASE + Score.LIBRARY
        if is_third_party:
            score = min(score, 14)
        _emit({
            "type":        "library",
            "name":        lib_name,
            "attack":      "Tech Fingerprint",
            "description": f"{lib_name} detected{' v' + version if version else ''}",
            "version":     version,
            "line":        _line_number(js_content, m),
            "snippet":     "",
            "score":       score,
        })

    return results
