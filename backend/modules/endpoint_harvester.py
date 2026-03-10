"""
Pa55ive – Endpoint Harvester
Passively collects interesting API/auth/debug endpoints from all traffic.
Runs for every request regardless of scope.
"""

import re
import uuid
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Tag definitions
# ---------------------------------------------------------------------------

_PATH_TAGS: list[tuple[str, str]] = [
    ('/api/',              'api'),
    ('/rest/',             'api'),
    ('/rpc/',              'api'),
    ('/graphql',           'graphql'),
    ('/gql',               'graphql'),
    ('/aura',              'salesforce'),
    ('/s/sfsites/',        'salesforce'),
    ('/services/data/',    'salesforce'),
    ('/services/apexrest/', 'salesforce'),
    ('/auth/',             'auth'),
    ('/login',             'auth'),
    ('/oauth/',            'oauth'),
    ('/sso/',              'auth'),
    ('/saml/',             'auth'),
    ('/swagger',           'debug'),
    ('/openapi',           'debug'),
    ('/actuator',          'debug'),
    ('/metrics',           'debug'),
    ('/health',            'debug'),
    ('/debug',             'debug'),
    ('/phpinfo',           'debug'),
]

_VERSION_RE        = re.compile(r'v\d+[./]', re.I)
_OAUTH_URL_RE      = re.compile(r'response_type=(code|token)', re.I)
_GRAPHQL_BODY_RE   = re.compile(r'__schema|IntrospectionQuery', re.I)
_VERSION_PATH_RE   = re.compile(r'/v(\d+)/', re.I)

# Static asset extensions to skip
_STATIC_EXT = re.compile(
    r'\.(css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|mp4|webp|avif|pdf|zip'
    r'|map|txt|xml|json(?![-/])|less|scss)(\?|#|$)',
    re.I
)


def _compute_tags(path: str, url: str) -> list[str]:
    tags: set[str] = set()
    path_lower = path.lower()
    url_lower  = url.lower()

    for prefix, tag in _PATH_TAGS:
        if prefix in path_lower:
            tags.add(tag)

    if _VERSION_RE.search(path_lower):
        tags.add('versioned')

    if _OAUTH_URL_RE.search(url_lower):
        tags.add('oauth')

    return sorted(tags)


def _alt_versions(path: str) -> list[str]:
    """
    If path contains a version segment like /v1/, generate candidate paths:
    v0, v2, v3, v4, beta, alpha, latest, internal.
    """
    m = _VERSION_PATH_RE.search(path)
    if not m:
        return []
    prefix   = path[:m.start()]
    suffix   = path[m.end():]
    variants = ['v0', 'v2', 'v3', 'v4', 'beta', 'alpha', 'latest', 'internal']
    cur      = f"v{m.group(1)}"
    return [f"{prefix}/{v}/{suffix}".rstrip('/') for v in variants if v != cur]


def harvest(entry: dict) -> dict | None:
    """
    Analyse a traffic entry.  Returns a NEW HarvestedEndpoint dict if this
    (method, host, path) hasn't been seen before, or None if it was a dup /
    not interesting.

    Side-effects: updates state.harvested_endpoints in place (caller holds
    the lock in traffic.py, so this is safe).
    """
    import state  # local import to avoid circular dependency

    method = entry.get('method', 'GET').upper()
    host   = entry.get('host', '')
    path   = entry.get('path', '') or '/'
    url    = entry.get('url', '')
    body   = entry.get('request_body', '')

    # Skip static assets – no security interest
    if _STATIC_EXT.search(path):
        return None

    tags = _compute_tags(path, url)
    if not tags:
        return None

    dedup_key = f"{method}::{host}::{path}"

    # Check for existing entry
    for ep in state.harvested_endpoints:
        if ep['_key'] == dedup_key:
            # Update in-place
            ep['count'] += 1
            ep['last_seen'] = entry.get('timestamp', '')
            for t in tags:
                if t not in ep['tags']:
                    ep['tags'].append(t)
            # Check introspection flag
            if 'graphql' in ep['tags'] and _GRAPHQL_BODY_RE.search(body):
                ep['introspection'] = True
            return None   # Not new

    # New endpoint
    introspection = bool('graphql' in tags and _GRAPHQL_BODY_RE.search(body))
    alt_versions  = _alt_versions(path) if 'versioned' in tags else []

    ep: dict = {
        '_key':         dedup_key,
        'id':           str(uuid.uuid4()),
        'method':       method,
        'host':         host,
        'path':         path,
        'tags':         tags,
        'count':        1,
        'last_seen':    entry.get('timestamp', ''),
        'introspection': introspection,
        'alt_versions': alt_versions,
    }

    state.harvested_endpoints.append(ep)
    if len(state.harvested_endpoints) > state.MAX_ENDPOINTS:
        del state.harvested_endpoints[0]

    # Return a clean copy without internal _key field
    return {k: v for k, v in ep.items() if k != '_key'}
