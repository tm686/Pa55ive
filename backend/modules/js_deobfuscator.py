"""
Pa55ive - JavaScript Deobfuscator / Unpacker
Detects and partially unpacks common JavaScript obfuscation techniques.

Techniques handled:
  - p,a,c,k,e,r  (Dean Edwards packer) — partial unpack via lookup table
  - eval(atob()) — base64 detection and decode
  - Hex / unicode escape sequences — convert to readable
  - Source map URL extraction
  - JSFuck / AAencode patterns — flag only (too complex to reverse)

Returns:
  (readable_source: str, flags: list[str])

readable_source is either the original (if nothing unpacked) or a
partially decoded version that gives the analyzer better surface area.
flags is a list of human-readable labels describing what was detected.
"""

import re
import base64
import binascii
from typing import Optional

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# Dean Edwards p,a,c,k,e,r
_PACKER_RE = re.compile(
    r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)"
    r"\s*\{[^}]+\}\s*\('((?:[^'\\]|\\.)*)'\s*,"      # packed string
    r"\s*(\d+)\s*,\s*(\d+)\s*,"                        # base, count
    r"\s*'((?:[^'\\]|\\.)*)'\.split\s*\(",             # words list
    re.S
)

# eval(atob('base64_data'))
_ATOB_RE = re.compile(r"eval\s*\(\s*atob\s*\(\s*['\"`]([A-Za-z0-9+/=\n]{20,})['\"`]\s*\)\s*\)", re.S)

# atob('base64') without eval — still reveals hidden strings
_ATOB_BARE_RE = re.compile(r"\batob\s*\(\s*['\"`]([A-Za-z0-9+/=\n]{20,})['\"`]\s*\)", re.S)

# Hex escape runs: \x41\x42...
_HEX_ESC_RE = re.compile(r"((?:\\x[0-9a-fA-F]{2}){4,})")

# Unicode escape runs: \u0041\u0042...
_UNICODE_ESC_RE = re.compile(r"((?:\\u[0-9a-fA-F]{4}){4,})")

# JSFuck — uses only []()!+ characters
_JSFUCK_RE = re.compile(r"(?:\[\]|\(\)|\!|\+){30,}")

# Source map
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)")

# base64 data URIs in strings
_DATAURI_RE = re.compile(r"data:[a-z/]+;base64,([A-Za-z0-9+/=]{40,})", re.I)

# String.fromCharCode chains
_FROMCHARCODE_RE = re.compile(r"String\.fromCharCode\s*\(([0-9,\s]+)\)")

# Large number arrays often used for obfuscation
_NUM_ARRAY_RE = re.compile(r"\[(?:\s*\d{2,3}\s*,\s*){10,}\s*\d{2,3}\s*\]")


# ---------------------------------------------------------------------------
# Dean Edwards unpacker (simplified — works for standard packed output)
# ---------------------------------------------------------------------------

def _base_decode(num: int, base: int) -> str:
    """Convert integer to base-n string using 0-9a-z character set."""
    if num == 0:
        return "0"
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    result = ""
    while num:
        result = digits[num % base] + result
        num //= base
    return result


def _try_unpack_packer(js: str) -> Optional[str]:
    """
    Attempt to unpack Dean Edwards p,a,c,k,e,r encoded JavaScript.
    Returns unpacked source or None if pattern not found / unpack fails.
    """
    m = _PACKER_RE.search(js)
    if not m:
        return None
    try:
        packed  = m.group(1).replace("\\'", "'")
        base    = int(m.group(2))
        count   = int(m.group(3))
        words_s = m.group(4).replace("\\'", "'")
        words   = words_s.split("|")

        if len(words) != count:
            return None

        def lookup(match: re.Match) -> str:
            key = match.group(0)
            idx = int(_base_decode_inv(key, base))
            if 0 <= idx < len(words) and words[idx]:
                return words[idx]
            return key

        def _base_decode_inv(sym: str, base: int) -> int:
            """Convert base-n symbol back to integer."""
            digits = "0123456789abcdefghijklmnopqrstuvwxyz"
            result = 0
            for ch in sym:
                result = result * base + digits.index(ch)
            return result

        # Replace each symbol in the packed string with its word
        unpacked = re.sub(r'\b[0-9a-z]+\b', lookup, packed)
        return unpacked
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Base64 decoder
# ---------------------------------------------------------------------------

def _try_decode_base64(b64: str) -> Optional[str]:
    """Attempt to decode a base64 string to readable text. Returns None on failure."""
    try:
        # Clean whitespace/newlines that may have crept in
        clean = b64.replace("\n", "").replace(" ", "")
        # Pad if needed
        clean += "=" * (-len(clean) % 4)
        decoded = base64.b64decode(clean).decode("utf-8", errors="replace")
        # Only return if it looks like readable text (>50% printable ASCII)
        printable = sum(1 for c in decoded if 32 <= ord(c) < 127)
        if printable / max(len(decoded), 1) > 0.5:
            return decoded
        return None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Hex/unicode escape decoder
# ---------------------------------------------------------------------------

def _decode_hex_escapes(s: str) -> str:
    """Replace \\xNN sequences with their ASCII character."""
    def replace_hex(m: re.Match) -> str:
        run = m.group(1)
        try:
            return bytes.fromhex(run.replace("\\x", "")).decode("utf-8", errors="replace")
        except Exception:
            return m.group(0)
    return _HEX_ESC_RE.sub(replace_hex, s)


def _decode_unicode_escapes(s: str) -> str:
    """Replace \\uNNNN sequences with their Unicode character."""
    def replace_uni(m: re.Match) -> str:
        run = m.group(1)
        try:
            chars = [chr(int(x, 16)) for x in re.findall(r'\\u([0-9a-fA-F]{4})', run)]
            return "".join(chars)
        except Exception:
            return m.group(0)
    return _UNICODE_ESC_RE.sub(replace_uni, s)


def _decode_fromcharcode(s: str) -> str:
    """Replace String.fromCharCode(65,66,...) with literal string."""
    def replace_fcc(m: re.Match) -> str:
        try:
            nums = [int(n.strip()) for n in m.group(1).split(",") if n.strip()]
            return "'" + "".join(chr(n) for n in nums if 0 <= n < 65536) + "'"
        except Exception:
            return m.group(0)
    return _FROMCHARCODE_RE.sub(replace_fcc, s)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def deobfuscate(js: str) -> tuple[str, list[str]]:
    """
    Attempt to make the JS more readable for analysis.

    Returns (processed_js, flags) where:
    - processed_js is the (possibly unpacked) source
    - flags is a list of detected obfuscation technique strings
    """
    flags: list[str] = []
    result = js

    # 1. Detect JSFuck
    if _JSFUCK_RE.search(js):
        flags.append("JSFuck obfuscation — uses only []()!+ chars (not reversible here)")

    # 2. Try to unpack p,a,c,k,e,r
    unpacked = _try_unpack_packer(js)
    if unpacked:
        flags.append("p,a,c,k,e,r packed — successfully unpacked")
        result = unpacked
    elif _PACKER_RE.search(js):
        flags.append("p,a,c,k,e,r packed — unpack failed (non-standard variant)")

    # 3. eval(atob()) — decode base64 payload
    for m in _ATOB_RE.finditer(result):
        decoded = _try_decode_base64(m.group(1))
        if decoded:
            flags.append("eval(atob()) — base64 payload decoded")
            result = result.replace(m.group(0), decoded, 1)

    # 4. Bare atob() calls — reveal hidden strings
    for m in _ATOB_BARE_RE.finditer(result):
        decoded = _try_decode_base64(m.group(1))
        if decoded:
            flags.append("atob() call — base64 string decoded")
            result = result.replace(m.group(0), f'/* atob decoded: */ "{decoded}"', 1)

    # 5. Hex escape sequences
    if _HEX_ESC_RE.search(result):
        flags.append("Hex escape obfuscation — decoding \\xNN sequences")
        result = _decode_hex_escapes(result)

    # 6. Unicode escape sequences
    if _UNICODE_ESC_RE.search(result):
        flags.append("Unicode escape obfuscation — decoding \\uNNNN sequences")
        result = _decode_unicode_escapes(result)

    # 7. String.fromCharCode — convert to readable
    if _FROMCHARCODE_RE.search(result):
        flags.append("String.fromCharCode() — char code arrays decoded")
        result = _decode_fromcharcode(result)

    # 8. Source map URL
    sm_m = _SOURCEMAP_RE.search(js)
    if sm_m:
        flags.append(f"Source map reference: {sm_m.group(1)}")

    # 9. Data URI base64
    for m in _DATAURI_RE.finditer(js):
        decoded = _try_decode_base64(m.group(1))
        if decoded and len(decoded) > 20:
            flags.append(f"data URI base64 blob ({len(decoded)} bytes decoded)")

    # 10. Large numeric arrays (suspicious)
    if _NUM_ARRAY_RE.search(js):
        flags.append("Large numeric array detected — possible char-code obfuscation")

    return result, flags


def extract_sourcemap_url(js: str) -> Optional[str]:
    """Return the sourceMappingURL value if present, else None."""
    m = _SOURCEMAP_RE.search(js)
    return m.group(1) if m else None


def is_minified(js: str) -> bool:
    """
    Heuristic: if average line length > 500 chars, consider it minified.
    """
    if not js:
        return False
    lines = js.splitlines()
    if not lines:
        return False
    avg_len = sum(len(l) for l in lines) / len(lines)
    return avg_len > 500


def analysis_summary(js: str) -> dict:
    """
    Return a quick summary of JS file characteristics.
    """
    lines  = js.splitlines()
    return {
        "size_bytes":   len(js.encode("utf-8", errors="replace")),
        "line_count":   len(lines),
        "is_minified":  is_minified(js),
        "has_sourcemap": bool(_SOURCEMAP_RE.search(js)),
        "has_packer":   bool(_PACKER_RE.search(js)),
        "has_eval_atob": bool(_ATOB_RE.search(js)),
        "has_jsfuck":   bool(_JSFUCK_RE.search(js)),
        "sourcemap_url": extract_sourcemap_url(js),
    }
