"""Turns package and model text into safe HTML. Everything from outside is untrusted."""

import re
import textwrap

from markupsafe import Markup, escape

_TOKEN = re.compile(r"`([^`]+)`|\*\*(?=\S)(.+?)(?<=\S)\*\*")
_LIST_ITEM = re.compile(r"[-*•]\s+(.*)")


def clean(value: object) -> object:
    """Drop invisible and control characters, which can hide or reorder text.

    Jinja calls this for every value it prints, and escapes the result afterwards.
    """
    if isinstance(value, str) and not isinstance(value, Markup):
        return "".join(c if c.isprintable() or c == "\n" else " " for c in value)
    return value


def rich(text: str) -> Markup:
    """Paragraphs, simple lists, bold and inline code. Anything else stays plain characters."""
    html, items = Markup(), []

    def end_list() -> Markup:
        done = Markup("<ul>{}</ul>").format(Markup().join(items)) if items else Markup()
        items.clear()
        return done

    for raw in str(clean(text)).split("\n"):
        text = raw.strip()
        if item := _LIST_ITEM.fullmatch(text):
            items.append(Markup("<li>{}</li>").format(_inline(item[1])))
        elif text:
            html += end_list() + Markup("<p>{}</p>").format(_inline(text))
    return html + end_list()


def line(text: str) -> Markup:
    """Bold and inline code only, for headings and list items."""
    return _inline(str(clean(text)))


def code(text: str) -> str:
    return textwrap.dedent(text.expandtabs(4)).strip("\n")


def _inline(text: str) -> Markup:
    html, position = Markup(), 0
    for match in _TOKEN.finditer(text):
        html += escape(text[position : match.start()])
        if match[1]:
            html += Markup("<code>{}</code>").format(match[1])
        else:
            html += Markup("<strong>{}</strong>").format(_inline(match[2]))
        position = match.end()
    return html + escape(text[position:])
