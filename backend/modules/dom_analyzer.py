"""
Pa55ive - DOM Invader Module
Performs passive source/sink analysis on JavaScript response bodies.
Detects dangerous patterns without executing any code.
"""

import re
import state


# ---------------------------------------------------------------------------
# Source patterns (user-controlled input)
# ---------------------------------------------------------------------------
SOURCES: list[tuple[str, re.Pattern]] = [
    ("location.hash",        re.compile(r'location\.hash',                    re.I)),
    ("location.search",      re.compile(r'location\.search',                  re.I)),
    ("location.href",        re.compile(r'location\.href',                    re.I)),
    ("document.URL",         re.compile(r'document\.URL\b',                   re.I)),
    ("document.referrer",    re.compile(r'document\.referrer\b',              re.I)),
    ("postMessage",          re.compile(r'addEventListener\s*\(\s*[\'"]message[\'"]', re.I)),
    ("window.name",          re.compile(r'window\.name\b',                    re.I)),
    ("localStorage",         re.compile(r'localStorage\.',                    re.I)),
    ("sessionStorage",       re.compile(r'sessionStorage\.',                  re.I)),
    ("URLSearchParams",      re.compile(r'new\s+URLSearchParams',             re.I)),
    ("cookie",               re.compile(r'document\.cookie\b',                re.I)),
]

# ---------------------------------------------------------------------------
# Sink patterns (dangerous assignment/execution targets)
# ---------------------------------------------------------------------------
SINKS: list[tuple[str, re.Pattern, str]] = [
    ("innerHTML",        re.compile(r'\.innerHTML\s*=',           re.I), "DOM XSS"),
    ("outerHTML",        re.compile(r'\.outerHTML\s*=',           re.I), "DOM XSS"),
    ("document.write",   re.compile(r'document\.write\s*\(',      re.I), "DOM XSS"),
    ("document.writeln", re.compile(r'document\.writeln\s*\(',    re.I), "DOM XSS"),
    ("eval",             re.compile(r'\beval\s*\(',                re.I), "Code Execution"),
    ("setTimeout str",   re.compile(r'setTimeout\s*\(\s*[\'"]',   re.I), "Code Execution"),
    ("setInterval str",  re.compile(r'setInterval\s*\(\s*[\'"]',  re.I), "Code Execution"),
    ("Function ctor",    re.compile(r'new\s+Function\s*\(',        re.I), "Code Execution"),
    ("insertAdjacentHTML", re.compile(r'insertAdjacentHTML\s*\(', re.I), "DOM XSS"),
    ("src assignment",   re.compile(r'\.(src|href|action)\s*=',   re.I), "Open Redirect / SSRF"),
    ("location assign",  re.compile(r'location\s*(?:\.assign\s*\(|\.replace\s*\(|\.href\s*=)', re.I), "Open Redirect"),
    ("postMessage send", re.compile(r'\.postMessage\s*\(',         re.I), "PostMessage"),
    ("prototype pollut", re.compile(r'__proto__\s*\[|prototype\s*\[', re.I), "Prototype Pollution"),
]

# ---------------------------------------------------------------------------
# postMessage handler pattern
# ---------------------------------------------------------------------------
_POSTMSG_HANDLER = re.compile(
    r'addEventListener\s*\(\s*[\'"]message[\'"]\s*,\s*(?:function|\w)',
    re.I
)


def _extract_line(content: str, match: re.Match) -> int:
    """Return the 1-based line number of a regex match."""
    return content[:match.start()].count("\n") + 1


def _snippet(content: str, line: int, radius: int = 2) -> str:
    """Return ± radius lines of context around `line` (1-based)."""
    lines = content.splitlines()
    start = max(0, line - 1 - radius)
    end   = min(len(lines), line - 1 + radius + 1)
    return "\n".join(
        f"{'→' if i + 1 == line else ' '} {i + 1:4d} | {lines[i]}"
        for i in range(start, end)
    )


def analyze_js(js_content: str, source_url: str, traffic_id: str) -> list[dict]:
    """
    Analyse a JavaScript string for sources and sinks.
    Returns a list of DOM finding dicts.
    """
    if not js_content:
        return []

    results: list[dict] = []

    # ---- Sources -----------------------------------------------------------
    for source_name, pattern in SOURCES:
        for m in pattern.finditer(js_content):
            line = _extract_line(js_content, m)
            results.append({
                "id":          state.new_id(),
                "traffic_id":  traffic_id,
                "kind":        "source",
                "name":        source_name,
                "attack":      "DOM XSS Source",
                "confidence":  "low",
                "source_url":  source_url,
                "line":        line,
                "snippet":     _snippet(js_content, line),
            })
            break   # One finding per source type per script is sufficient

    # ---- Sinks -------------------------------------------------------------
    for sink_name, pattern, attack_type in SINKS:
        for m in pattern.finditer(js_content):
            line = _extract_line(js_content, m)
            results.append({
                "id":          state.new_id(),
                "traffic_id":  traffic_id,
                "kind":        "sink",
                "name":        sink_name,
                "attack":      attack_type,
                "confidence":  "medium",
                "source_url":  source_url,
                "line":        line,
                "snippet":     _snippet(js_content, line),
            })
            break   # One finding per sink type per script

    # ---- postMessage handler -----------------------------------------------
    for m in _POSTMSG_HANDLER.finditer(js_content):
        line = _extract_line(js_content, m)
        results.append({
            "id":          state.new_id(),
            "traffic_id":  traffic_id,
            "kind":        "postmessage_handler",
            "name":        "postMessage handler",
            "attack":      "postMessage Abuse",
            "confidence":  "medium",
            "source_url":  source_url,
            "line":        line,
            "snippet":     _snippet(js_content, line),
        })
        break

    return results
