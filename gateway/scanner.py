"""Sensitive-data scanner. Finds cards, ID numbers, secrets and confidentiality markers in text,
including simple obfuscation (unicode digits, zero-width characters, URL-encoding, base64, hex).
Checksums (Luhn, Verhoeff) keep random numbers from triggering it."""
import base64
import re
import unicodedata
import urllib.parse

from pydantic import BaseModel

ZERO_WIDTH = {ord(c): None for c in "\u200b\u200c\u200d\u2060\ufeff\u00ad"}


class Detection(BaseModel):
    kind: str
    category: str  # "pii", "secret" or "marker"
    preview: str  # masked: never the full value
    where: str


KIND_LABEL = {
    "credit_card": "credit card number",
    "aadhaar": "Aadhaar-style ID number",
    "pan": "PAN-style tax ID",
    "aws_access_key": "AWS access key",
    "google_api_key": "Google API key",
    "openai_style_key": "secret API key",
    "github_token": "GitHub token",
    "slack_token": "Slack token",
    "jwt": "login token (JWT)",
    "bearer_token": "bearer token",
    "private_key": "private key",
    "password": "password or secret value",
    "marker": "confidentiality marker",
}

CATEGORY = {
    "credit_card": "pii",
    "aadhaar": "pii",
    "pan": "pii",
    "aws_access_key": "secret",
    "google_api_key": "secret",
    "openai_style_key": "secret",
    "github_token": "secret",
    "slack_token": "secret",
    "jwt": "secret",
    "bearer_token": "secret",
    "private_key": "secret",
    "password": "secret",
    "marker": "marker",
}


# ---------------------------------------------------------------- checksums

def luhn_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def _card_ok(d: str) -> bool:
    if len(d) == 15:
        return d[:2] in ("34", "37") and luhn_valid(d)
    if len(d) == 16:
        p2, p4 = int(d[:2]), int(d[:4])
        known_prefix = (
            d[0] == "4" or 51 <= p2 <= 55 or 2221 <= p4 <= 2720
            or d[:4] == "6011" or d[:2] in ("65", "60", "81", "82") or d[:3] == "508"
        )
        return known_prefix and luhn_valid(d)
    return False


# ---------------------------------------------------------------- normalization and decoding

def normalize(text: str) -> str:
    """Make look-alike text comparable: fullwidth and other unicode digits become 0-9,
    zero-width characters are removed."""
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    return "".join(str(unicodedata.decimal(c)) if c.isdecimal() else c for c in t)


def _printable(s: str) -> bool:
    return len(s) >= 8 and sum(c.isprintable() or c in "\n\t" for c in s) / len(s) >= 0.9


def _try_b64(token: str):
    try:
        raw = base64.b64decode(token.replace("-", "+").replace("_", "/") + "=" * (-len(token) % 4))
        s = raw.decode("utf-8")
    except Exception:
        return None
    return s if _printable(s) else None


def _try_hex(token: str):
    try:
        s = bytes.fromhex(token).decode("utf-8")
    except Exception:
        return None
    return s if _printable(s) else None


def _variants(text: str):
    """The text itself plus one level of URL-, base64- and hex-decoded versions."""
    base = normalize(text)
    out = [("", base)]
    unquoted = normalize(urllib.parse.unquote(base))
    if unquoted != base:
        out.append((" (url-decoded)", unquoted))
    for tok in re.findall(r"[A-Za-z0-9+/_\-]{24,}={0,2}", base):
        dec = _try_b64(tok)
        if dec:
            out.append((" (base64-decoded)", normalize(dec)))
    for tok in re.findall(r"(?:[0-9a-fA-F]{2}){16,}", base):
        dec = _try_hex(tok)
        if dec:
            out.append((" (hex-decoded)", normalize(dec)))
    return out


# ---------------------------------------------------------------- detectors

CARD_RE = re.compile(r"\d(?:[\s\-._]{0,2}\d){14,18}")
# 12 digits starting 2-9, not part of a longer digit run (also not 'digit + separator' before or after)
AADHAAR_RE = re.compile(r"(?<!\d)(?<!\d[\s\-])[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)(?![\s\-]\d)")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")

KEY_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/\-]{16,}=*", re.IGNORECASE)),
]
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
PASSWORD_RES = [
        re.compile(
        r"\b(?:\w*_)?(?:password|passwd|pwd|passcode|secret|token|api[_\- ]?key)(?:_\w*)?\b[\"']?\s*[=:]\s*"
        r"(?![\"']?[*xX#.\-]{4,}[\"']?[}\]),;]*(?:\s|$))[\"']?\S{6,}",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:password|passwd|passcode)\s+is\s+(?=\S*[\d!@#$%^&*])\S{6,}", re.IGNORECASE),
]
MARKER_RE = re.compile(
    r"\b(?:strictly\s+confidential|confidential|top\s+secret|internal\s+use\s+only|internal\s+only"
    r"|do\s+not\s+(?:distribute|share|forward)|not\s+for\s+(?:external\s+)?distribution)\b",
    re.IGNORECASE,
)


def _scan_one(t: str, where: str) -> list[Detection]:
    found = []

    for m in CARD_RE.finditer(t):
        digits = re.sub(r"\D", "", m.group())
        hit = None
        for length in (16, 15):
            for i in range(len(digits) - length + 1):
                if _card_ok(digits[i:i + length]):
                    hit = digits[i:i + length]
                    break
            if hit:
                break
        if hit:
            found.append(Detection(kind="credit_card", category="pii", preview="****" + hit[-4:], where=where))

    for m in AADHAAR_RE.finditer(t):
        digits = re.sub(r"\D", "", m.group())
        if verhoeff_valid(digits):
            found.append(Detection(kind="aadhaar", category="pii", preview="****" + digits[-4:], where=where))

    for m in PAN_RE.finditer(t.upper()):
        v = m.group()
        found.append(Detection(kind="pan", category="pii", preview=v[:2] + "*" * (len(v) - 3) + v[-1:], where=where))

    for kind, rx in KEY_PATTERNS:
        for m in rx.finditer(t):
            found.append(Detection(kind=kind, category="secret", preview=m.group()[:4] + "...", where=where))

    if PRIVATE_KEY_RE.search(t):
        found.append(Detection(kind="private_key", category="secret", preview="private key header", where=where))

    for rx in PASSWORD_RES:
        if rx.search(t):
            found.append(Detection(kind="password", category="secret", preview="value hidden", where=where))
            break

    for m in MARKER_RE.finditer(t):
        found.append(Detection(kind="marker", category="marker", preview=m.group().lower(), where=where))

    return found


def scan_text(text: str, where: str = "text") -> list[Detection]:
    """Scan text and its decoded variants. Returns de-duplicated detections with masked previews."""
    seen = set()
    out = []
    for suffix, t in _variants(text):
        for d in _scan_one(t, where + suffix):
            key = (d.kind, d.preview)
            if key not in seen:
                seen.add(key)
                out.append(d)
    return out


# ---------------------------------------------------------------- redaction

PAN_RE_ANYCASE = re.compile(PAN_RE.pattern, re.IGNORECASE)
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)", re.DOTALL
)


def redact_text(text: str) -> tuple[str, int]:
    """Replace cards, ID numbers and secrets in plain text with [REDACTED ...] tags.
    Returns (new_text, number_of_redactions). If nothing is found the text comes back untouched.
    Only plain text is handled: encoded or hidden copies (for example base64) are left alone,
    so the gateway re-checks the result and refuses if anything sensitive remains."""
    t = normalize(text)
    spans = []

    for m in CARD_RE.finditer(t):
        digits = re.sub(r"\D", "", m.group())
        found = any(
            _card_ok(digits[i:i + length])
            for length in (16, 15)
            for i in range(len(digits) - length + 1)
        )
        if found:
            spans.append((m.start(), m.end(), "[REDACTED CARD]"))
    for m in AADHAAR_RE.finditer(t):
        if verhoeff_valid(re.sub(r"\D", "", m.group())):
            spans.append((m.start(), m.end(), "[REDACTED ID]"))
    for m in PAN_RE_ANYCASE.finditer(t):
        spans.append((m.start(), m.end(), "[REDACTED ID]"))
    for _, rx in KEY_PATTERNS:
        for m in rx.finditer(t):
            spans.append((m.start(), m.end(), "[REDACTED KEY]"))
    for m in PRIVATE_KEY_BLOCK_RE.finditer(t):
        spans.append((m.start(), m.end(), "[REDACTED KEY]"))
    for rx in PASSWORD_RES:
        for m in rx.finditer(t):
            spans.append((m.start(), m.end(), "[REDACTED SECRET]"))

    if not spans:
        return text, 0

    spans.sort(key=lambda x: (x[0], -x[1]))
    merged = []
    for start, end, label in spans:
        if merged and start < merged[-1][1]:  # overlaps the previous one: skip it
            continue
        merged.append((start, end, label))

    out, pos = [], 0
    for start, end, label in merged:
        out.append(t[pos:start])
        out.append(label)
        pos = end
    out.append(t[pos:])
    return "".join(out), len(merged)
