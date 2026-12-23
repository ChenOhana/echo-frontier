"""Makes package and model text safe to place in Markdown.

A hostile package could otherwise add links, remote images that report who opened the file, or
headings that look like ours. Only bold, inline code and simple lists keep their meaning.
"""

import re
import textwrap

_SPECIAL = re.compile(r"([\\`*_\[\]<>|~&#$])")
_CODE_SPAN = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\\\*\\\*(?=\S)(.+?)(?<=\S)\\\*\\\*")
_LIST_ITEM = re.compile(r"[-*•]\s+(.*)")
_LINE_START = re.compile(r"^(?:([-+=])|(\d+)([.)]))")


def inline(text: str) -> str:
    """One line of text, with no active formatting at all. Safe in tables and headings."""
    escaped = _SPECIAL.sub(r"\\\1", " ".join(_visible(text).split()))
    # Some viewers turn bare addresses into links.
    return escaped.replace("://", "\\://").replace("www.", "www\\.")


def block(text: str) -> str:
    """Paragraphs and simple lists. Everything else is shown as plain characters."""
    lines: list[str] = []
    for raw in text.split("\n"):
        line = _visible(raw).strip()
        if item := _LIST_ITEM.fullmatch(line):
            if lines and not lines[-1].startswith("- "):
                lines.append("")
            lines.append(f"- {_formatted(item[1])}")
        elif line:
            lines += ["", _formatted(line)] if lines else [_formatted(line)]
    return "\n".join(lines)


def code(text: str) -> str:
    """A code block whose fence is longer than any run of backticks inside it."""
    lines = [_visible(line.expandtabs(4)) for line in textwrap.dedent(text).split("\n")]
    body = "\n".join(lines)
    fence = "`" * max(3, *(len(run) + 1 for run in re.findall(r"`+", body)), 0)
    return f"{fence}text\n{body}\n{fence}"


def _formatted(line: str) -> str:
    parts = _CODE_SPAN.split(line)  # odd positions are the contents of code spans
    shown = [f"`{part}`" if i % 2 else _plain(part) for i, part in enumerate(parts)]
    return _LINE_START.sub(lambda m: f"\\{m[1]}" if m[1] else f"{m[2]}\\{m[3]}", "".join(shown))


def _plain(text: str) -> str:
    lead, tail = text[: len(text) - len(text.lstrip())], text[len(text.rstrip()) :]
    return f"{lead}{_BOLD.sub(r'**\1**', inline(text))}{tail}" if text.strip() else text


def _visible(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in text)
