"""Unicode and common-obfuscation normalization for deterministic rules."""

from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "к": "k",
        "м": "m",
        "т": "t",
        "н": "h",
        "в": "b",
        "і": "i",
        "ј": "j",
        "ο": "o",
        "ρ": "p",
        "ι": "i",
        "ν": "v",
        "τ": "t",
    }
)
_LEETSPEAK = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


def normalize_text(text: str) -> str:
    """Apply Unicode compatibility normalization and collapse whitespace."""
    normalized = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).casefold()
    normalized = normalized.translate(_CONFUSABLES)
    return re.sub(r"\s+", " ", normalized).strip()


def normalize_for_matching(text: str) -> str:
    """Normalize common leetspeak while preserving word boundaries."""
    return normalize_text(text).translate(_LEETSPEAK)


def split_quoted_text(text: str) -> tuple[str, tuple[str, ...]]:
    """Separate quoted spans from surrounding speaker-attributed text."""
    quote_pattern = re.compile(r"“[^”]*”|‘[^’]*’|\"[^\"]*\"|'[^']{3,}'")
    quoted = tuple(match.group(0)[1:-1] for match in quote_pattern.finditer(text))
    visible = quote_pattern.sub(" ", text)
    return re.sub(r"\s+", " ", visible).strip(), quoted
