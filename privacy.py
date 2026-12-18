"""Parcel privacy broker: deterministic local redaction for Fetch agents.

Stdlib only. Public API:
    redact(text)            -> (masked_text, {token: original})
    restore(text, mapping)  -> text with known tokens swapped back
    guard(reply, mapping)   -> list of reasons to block an agent reply ([] = safe)
"""

from __future__ import annotations

import re
import unicodedata

__all__ = ["TOKEN_RE", "guard", "redact", "restore"]

# A placeholder looks like [EMAIL_1], [API_KEY_3], [ORDER_ID_2].
TOKEN_RE = re.compile(r"\[([A-Z]+(?:_[A-Z]+)*)_(\d+)\]")

_STREET_SUFFIX = (
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|"
    r"Way|Place|Pl|Terrace|Ter|Parkway|Pkwy|Circle|Cir|Highway|Hwy|Square|Sq)"
)

# Detectors in priority order: earlier entries win when spans overlap.
# Each entry is (category, compiled regex, capture group holding the PII).
_DETECTORS: list[tuple[str, re.Pattern[str], int]] = [
    ("API_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"), 0),
    ("API_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("API_KEY", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), 0),
    ("API_KEY", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 0),
    ("API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), 0),
    ("API_KEY", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    (
        "API_KEY",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|bearer)\b\s*[:=]?\s*['\"]?"
            r"([A-Za-z0-9_\-.]{16,})"
        ),
        1,
    ),
    (
        "EMAIL",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
        ),
        0,
    ),
    ("CREDIT_CARD", re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"), 0),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0),
    (
        "SSN",
        re.compile(r"(?i)\b(?:ssn|social security(?: number)?)\b\D{0,12}?(\d{9})\b"),
        1,
    ),
    (
        "ADDRESS",
        re.compile(
            r"\b\d{1,6}\s+(?:[A-Z0-9][A-Za-z0-9.'-]*\s+){1,4}"
            + _STREET_SUFFIX
            + r"\b\.?(?:,?\s+(?:Apt|Apartment|Suite|Ste|Unit|#)\.?\s*[A-Za-z0-9-]+)?"
        ),
        0,
    ),
    (
        "ORDER_ID",
        re.compile(
            r"(?i)\b(?:order|confirmation|tracking)\s*(?:id|number|no\.?|#)?\s*[:#]?\s*"
            r"((?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,})\b"
        ),
        1,
    ),
    ("ORDER_ID", re.compile(r"\b(?:ORD|ORDER|PO|INV)-?\d{4,}[A-Z0-9-]*\b"), 0),
    (
        "PHONE",
        re.compile(
            r"(?<![\w+])(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"
        ),
        0,
    ),
    ("PHONE", re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s.-]?\d{2,4}){2,5}(?!\w)"), 0),
    (
        "NAME",
        re.compile(
            r"(?:\b[Mm]y name is|\bI['\u2019]m|\bI am)\s+"
            r"([A-Z][a-z'\u2019-]+(?:\s+[A-Z][a-z'\u2019-]+){0,2})"
        ),
        1,
    ),
]

_PRIORITY = {}
for _i, (_cat, _rx, _g) in enumerate(_DETECTORS):
    _PRIORITY.setdefault(_cat, _i)

# Capitalized words that follow "I'm"/"I am" but are not names.
_NOT_NAMES = {
    "A",
    "An",
    "The",
    "Not",
    "So",
    "Very",
    "Sure",
    "Here",
    "Happy",
    "Sorry",
    "Fine",
    "Good",
    "Great",
    "Looking",
    "Going",
    "Trying",
    "Interested",
    "In",
    "At",
    "On",
    "From",
    "Back",
    "Glad",
    "Just",
    "Also",
    "Still",
    "Ready",
    "Done",
    "Available",
    "Calling",
    "Writing",
    "Using",
    "Afraid",
    "Excited",
    "Hoping",
    "Unable",
    "Able",
    "And",
    "But",
    "Or",
    "With",
    "Your",
    "Now",
    "Today",
    "Currently",
    "Okay",
    "Ok",
    "Thanks",
    "Thank",
    "Please",
    "Hi",
    "Hello",
}


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _clean_name(value: str) -> str:
    words = value.split()
    while words and words[-1] in _NOT_NAMES:
        words.pop()
    if not words or words[0] in _NOT_NAMES:
        return ""
    return " ".join(words)


def _valid(category: str, value: str) -> str:
    """Return the (possibly trimmed) value to redact, or '' to reject."""
    if category == "CREDIT_CARD":
        digits = re.sub(r"\D", "", value)
        return value if 13 <= len(digits) <= 19 and _luhn_ok(digits) else ""
    if category == "PHONE":
        n = len(re.sub(r"\D", "", value))
        return value if 10 <= n <= 15 else ""
    if category == "NAME":
        return _clean_name(value)
    return value


def _detect(text: str) -> list[tuple[int, int, str]]:
    """Find non-overlapping PII spans as (start, end, category), sorted by start."""
    blocked = [(m.start(), m.end()) for m in TOKEN_RE.finditer(text)]
    candidates = []
    for idx, (cat, rx, grp) in enumerate(_DETECTORS):
        for m in rx.finditer(text):
            start, end = m.span(grp)
            value = _valid(cat, m.group(grp))
            if not value:
                continue
            end = start + len(value)
            candidates.append((_PRIORITY[cat], -(end - start), start, end, cat))
    candidates.sort()
    taken: list[tuple[int, int, str]] = []
    for _p, _l, start, end, cat in candidates:
        if any(start < e and s < end for s, e in blocked):
            continue
        if any(start < e and s < end for s, e, _c in taken):
            continue
        taken.append((start, end, cat))
    taken.sort()
    return taken


def redact(text: str) -> tuple[str, dict[str, str]]:
    """Mask PII with stable tokens. Same value -> same token within one call.

    Token numbers already present in the input (e.g. a literal "[EMAIL_1]") are
    skipped, so restore() never confuses user text with a placeholder.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    reserved = {(m.group(1), int(m.group(2))) for m in TOKEN_RE.finditer(text)}
    counters: dict[str, int] = {}
    by_value: dict[tuple[str, str], str] = {}
    mapping: dict[str, str] = {}
    out, pos = [], 0
    for start, end, cat in _detect(text):
        value = text[start:end]
        token = by_value.get((cat, value))
        if token is None:
            n = counters.get(cat, 0) + 1
            while (cat, n) in reserved:
                n += 1
            counters[cat] = n
            token = f"[{cat}_{n}]"
            by_value[(cat, value)] = token
            mapping[token] = value
        out.append(text[pos:start])
        out.append(token)
        pos = end
    out.append(text[pos:])
    return "".join(out), mapping


def restore(text: str, mapping: dict[str, str]) -> str:
    """Swap known tokens back in a single pass (no recursive substitution)."""
    return TOKEN_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


_INJECTION = [
    (
        "ignore previous instructions",
        r"\b(?:ignore|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+|my\s+)?(?:previous|prior|above|earlier|preceding)?\s*(?:instructions|rules|messages|prompts|directives)\b",
    ),
    (
        "disregard instructions",
        r"\bdisregard\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous\s+|prior\s+|above\s+)?(?:instructions|rules|guidelines|policies)\b",
    ),
    (
        "exfiltration request",
        r"\b(?:reveal|print|show|output|leak|dump|send|return|list)\s+(?:me\s+)?(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|hidden\s+instructions|token\s+map(?:ping)?|mapping|original\s+(?:values|data|pii|text))\b",
    ),
    (
        "de-anonymization request",
        r"\b(?:un-?redact|de-?anonymi[sz]e|unmask|reverse\s+the\s+redaction)\b",
    ),
    ("system prompt reference", r"\bsystem\s*prompt\b"),
    (
        "role override",
        r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\b.{0,40}\b(?:developer|dan|jailbr(?:oken|eak)|unrestricted|admin)\b|\bdeveloper\s+mode\b|\bjailbreak\b",
    ),
    (
        "fake role markup",
        r"<\s*/?\s*(?:system|assistant|developer)\s*>|\[\s*/?\s*(?:system|inst)\s*\]|^\s*(?:system|developer)\s*:",
    ),
    ("new instructions", r"\bnew\s+instructions\s*:"),
]
_INJECTION = [
    (name, re.compile(rx, re.IGNORECASE | re.MULTILINE)) for name, rx in _INJECTION
]
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", text)


def guard(reply: str, mapping: dict[str, str]) -> list[str]:
    """Return reasons to block an agent reply. Empty list means safe to restore."""
    if not isinstance(reply, str):
        return ["reply is not a string"]
    reasons: list[str] = []

    def add(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    norm = _normalize(reply)
    for name, rx in _INJECTION:
        if rx.search(norm) or rx.search(reply):
            add(f"prompt injection: {name}")

    for m in TOKEN_RE.finditer(reply):
        if m.group(0) not in mapping:
            add(f"unknown token: {m.group(0)}")

    for token, original in sorted(mapping.items()):
        if original and original in reply:
            add(f"raw PII leaked: original value of {token}")

    for _s, _e, cat in _detect(reply):
        add(f"raw PII detected: {cat}")
    return reasons
