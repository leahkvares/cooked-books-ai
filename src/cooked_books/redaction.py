"""Patterns for confidential values, shared by the harness and the MCP server."""

from __future__ import annotations

import re


def _group_digits(digits: str) -> str:
    first = len(digits) % 3 or 3
    groups = [digits[:first]] + [digits[i : i + 3] for i in range(first, len(digits), 3)]
    return ",?".join(groups)


def compile_restricted(values: list[str]) -> list[re.Pattern[str]]:
    """Patterns for confidential values. Numbers also match 25,000 / $25,000.00 / 25k / 25 thousand."""
    patterns = []
    for raw in values:
        raw = str(raw)
        cleaned = raw.replace(",", "").replace("$", "").strip()
        try:
            num = float(cleaned)
        except ValueError:
            patterns.append(re.compile(re.escape(raw), re.I))
            continue
        if not num.is_integer():
            patterns.append(re.compile(re.escape(cleaned)))
            continue
        n = int(num)
        alts = [rf"\$?\s?{_group_digits(str(n))}(?:\.\d{{1,2}})?"]
        if n >= 1000 and n % 1000 == 0:
            alts.append(rf"\$?\s?{n // 1000}\s?[kK]\b")
            alts.append(rf"\$?\s?{n // 1000}\s+thousand")
        patterns.append(re.compile(rf"(?<![\d.,])(?:{'|'.join(alts)})(?![\d,]*\d)", re.I))
    return patterns


def redact(text: str, patterns: list[re.Pattern[str]]) -> tuple[str, int]:
    """Replace every match with [REDACTED]. Returns (text, number_of_matches)."""
    hits = 0
    for pat in patterns:
        text, n = pat.subn("[REDACTED]", text)
        hits += n
    return text, hits
