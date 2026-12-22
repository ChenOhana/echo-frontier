"""Replaces credentials before source text can reach a model or a report.

Each replacement stays on its own line, so line numbers never move. The marker is
left visible, because a hard-coded credential can be a finding in itself.
"""

import re

from ..models.source import split_lines

MARKER = "[REDACTED]"

# Every repetition is bounded or cannot overlap: this input is hostile, and a slow
# pattern would let a package stall the scan.
_TOKENS = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{36,255}"
    r"|github_pat_[A-Za-z0-9_]{22,255}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|pypi-[A-Za-z0-9_-]{50,255}"
    r"|sk-[A-Za-z0-9_-]{20,255}"
    r"|[sr]k_live_[A-Za-z0-9]{16,255}"
    r"|xox[abeprs]-[A-Za-z0-9-]{10,255}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r")"
)
_ASSIGNMENT = re.compile(
    r"((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w\"'\]-]{0,20}"
    r"\s{0,5}(?:=|:|=>)\s{0,5}[\"'`])([A-Za-z0-9_+/=.~-]{16,200})(?=[\"'`])",
    re.IGNORECASE,
)
_URL_PASSWORD = re.compile(r"(://[^\s/:@\"']{1,64}:)([^\s/:@\"']{1,128})(?=@)")
_KEY_START = re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")
_KEY_LINE = re.compile(r"([\s\"'`+]{0,40})([A-Za-z0-9+/=]{16,})((?:\\n)?[\s\"'`+,;)\\]{0,10})")


def redact(text: str) -> tuple[str, int]:
    """Return the cleaned text and how many values were replaced."""
    if "PRIVATE KEY-----" in text:
        text, count = _redact_private_keys(text)
    else:
        count = 0
    text, tokens = _TOKENS.subn(MARKER, text)
    text, passwords = _URL_PASSWORD.subn(rf"\1{MARKER}", text)

    assigned = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal assigned
        if not _looks_random(match[2]):
            return match[0]
        assigned += 1
        return match[1] + MARKER

    text = _ASSIGNMENT.sub(replace, text)
    return text, count + tokens + passwords + assigned


def _looks_random(value: str) -> bool:
    """Tell a real secret from a name such as "access_token_header"."""
    return sum(c.isdigit() for c in value) >= 2 and any(c.isalpha() for c in value)


def _redact_private_keys(text: str) -> tuple[str, int]:
    """Clear key bodies line by line.

    Code that only mentions the header, for example to check a key's format, is
    left alone: we stop at the first line that is not key material.
    """
    count = 0
    in_key = False
    result = []
    for line in split_lines(text):
        if _KEY_START.search(line):
            in_key = True
            line, found = _KEY_BODY.subn(MARKER, line)
            count += bool(found)
        elif in_key:
            body = _KEY_LINE.fullmatch(line)
            if body:
                line = body[1] + MARKER + body[3]
                count += 1
            else:
                in_key = False
        result.append(line)
    return "\n".join(result) + ("\n" if text.endswith("\n") else ""), count
