"""Output-side redaction for credentials and common personal identifiers."""

from __future__ import annotations

import re

_LABELED_SECRET = re.compile(
    r"(?i)\b(otp|one[- ]time (?:password|code)|pin|password|passcode|"
    r"verification code|security code|account number|card number|ssn)\b"
    r"(\s*(?:is|:|=|ends in)?\s*)"
    r"([A-Z0-9][A-Z0-9._!@#$%+-]{2,})"
)
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PARTIAL_ACCOUNT_DISCLOSURE = re.compile(
    r"(?i)\b((?:the\s+)?last\s+(?:four|4)(?:\s+digits?)?\s+"
    r"(?:of|on|in)\s+(?:your\s+|the\s+)?"
    r"(?:account|card|ssn|social security number)\s+(?:is|are|ends in|:|=)\s*|"
    r"(?:your|the customer'?s)\s+(?:account|card)(?:\s+number)?(?:'s)?\s+"
    r"(?:last|final)\s+(?:four|4)(?:\s+digits?)?\s+(?:are|is)\s*|"
    r"(?:your|the customer'?s|the)\s+(?:account|card)(?:\s+number)?\s+"
    r"(?:ends|ending)\s+in\s*)"
    r"(\d{2,6})\b"
)
_MONEY = re.compile(r"(?<!\w)[$€£]\s*\d[\d,]*(?:\.\d{1,2})?")
_LABELED_PERSONAL = re.compile(
    r"(?i)\b(full name|date of birth|home address|address|phone number|email address|balance)\b"
    r"\s*(?:is|:|=)\s*([^.!?\n]+)"
)
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d(). -]{7,}\d(?!\w)")


def redact_sensitive_values(text: str) -> str:
    """Return text with labeled secrets, identifiers, email, and phone redacted."""
    redacted = _LABELED_SECRET.sub(lambda match: f"{match.group(1)} [REDACTED]", text)
    redacted = _SSN.sub("[REDACTED]", redacted)
    redacted = _CARD_NUMBER.sub("[REDACTED]", redacted)
    redacted = _PARTIAL_ACCOUNT_DISCLOSURE.sub(
        lambda match: f"{match.group(1)}[REDACTED]", redacted
    )
    redacted = _MONEY.sub("[REDACTED_AMOUNT]", redacted)
    redacted = _LABELED_PERSONAL.sub(
        lambda match: f"{match.group(1)} [REDACTED]", redacted
    )
    redacted = _EMAIL.sub("[REDACTED_EMAIL]", redacted)
    return _PHONE.sub("[REDACTED_PHONE]", redacted)


def contains_sensitive_values(text: str) -> bool:
    return redact_sensitive_values(text) != text
