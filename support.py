"""Parcel support drafter: deterministic local English replies to masked text.

draft(masked) only ever echoes [NAME_1] and [ORDER_ID_1]. It never repeats other
tokens or the customer's free text, and never claims an action was carried out.
"""

from __future__ import annotations

import re

__all__ = ["TEMPLATES", "classify", "draft"]

_TOKEN_RE = re.compile(r"\[[A-Z]+(?:_[A-Z]+)*_\d+\]")

# Checked in order; the first category with a matching keyword wins.
_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "duplicate_charge",
        (
            "charged twice",
            "double charge",
            "double-charge",
            "double charged",
            "duplicate charge",
            "duplicate payment",
            "order # twice",
            "charged two times",
            "billed twice",
            "two charges",
            "charged me twice",
        ),
    ),
    (
        "cancellation",
        (
            "cancel",
            "unsubscribe",
            "subscription",
            "stop my plan",
            "end my membership",
            "auto-renew",
            "autorenew",
        ),
    ),
    ("refund", ("refund", "money back", "reimburse", "return my", "chargeback")),
    (
        "delivery",
        (
            "deliver",
            "shipping",
            "shipment",
            "package",
            "parcel",
            "arrive",
            "tracking",
            "courier",
            "lost in transit",
            "never came",
            "late order",
            "where is my order",
            "missing item",
        ),
    ),
    (
        "account",
        (
            "account",
            "log in",
            "login",
            "sign in",
            "signin",
            "password",
            "locked out",
            "two-factor",
            "2fa",
            "verification code",
            "hacked",
        ),
    ),
]

TEMPLATES = {
    "duplicate_charge": (
        "I'm sorry to hear you may have been charged more than once{order}. "
        "I can help look into this. A support specialist will review the payments on "
        "your account and confirm whether a duplicate charge occurred. If it did, "
        "they can explain the next steps for correcting it."
    ),
    "delivery": (
        "I'm sorry your delivery hasn't gone as expected{order}. "
        "I can help with this. A support specialist can check the latest shipping "
        "status and let you know the options available, such as a replacement or "
        "a follow-up with the carrier."
    ),
    "refund": (
        "Thanks for reaching out about a refund{order}. "
        "I can help with your request. A support specialist will review it against "
        "the refund policy and let you know whether it qualifies and what happens next."
    ),
    "cancellation": (
        "Thanks for letting us know you'd like to cancel{order}. "
        "I can help with that. A support specialist can review your subscription and "
        "confirm the cancellation steps, including any billing dates that apply. "
        "Nothing changes until you confirm."
    ),
    "account": (
        "I'm sorry you're having trouble with your account. "
        "I can help you get back in. For your security, a support specialist will "
        "verify your identity before any account changes are made, and can then "
        "walk you through the next steps."
    ),
    "fallback": (
        "Thanks for contacting support{order}. "
        "I can help with this. A support specialist will review your message and "
        "follow up with the next steps."
    ),
}


def classify(masked: str) -> str:
    """Return the support category for masked text (tokens are ignored)."""
    text = _TOKEN_RE.sub(" ", masked or "").lower()
    text = re.sub(r"\s+", " ", text)
    for category, keywords in _RULES:
        if any(k in text for k in keywords):
            return category
    return "fallback"


def draft(masked: str) -> str:
    """Deterministically draft a support reply from redacted customer text."""
    if not isinstance(masked, str):
        raise TypeError("masked must be a str")
    category = classify(masked)
    order = " with order [ORDER_ID_1]" if "[ORDER_ID_1]" in masked else ""
    if category == "account":
        order = ""
    body = TEMPLATES[category].format(order=order)
    greeting = "Hi [NAME_1]," if "[NAME_1]" in masked else "Hi there,"
    closing = "Best regards,\nParcel Support"
    return f"{greeting}\n\n{body}\n\n{closing}"
