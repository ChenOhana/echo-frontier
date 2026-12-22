"""Splits files into chunks the model can read, and converts its citations back.

Boundaries come from line patterns, not a parser. Python's own documentation warns
that ast.parse can crash the interpreter on crafted input, and packages are hostile.
"""

import hashlib
import re
from itertools import islice

from ..models.source import Language, LineRange, SourceChunk, SourceFile, split_lines
from .signals import find_signals

_OVERLAP_LINES = 12
_MAX_CONTEXT_LINES = 25
_MAX_CONTEXT_WIDTH = 160

_PY_IMPORT = re.compile(r"(?:from|import)\s")
_JS_IMPORT = re.compile(r"import\s|(?:const|let|var)\s.{0,120}\brequire\(|export\s.{0,120}\sfrom\s")
_PY_START = re.compile(r"(?:async\s+def|def|class|@|if\s)")
_JS_START = re.compile(
    r"(?:export|async|function|class|const|let|var|module|exports|interface|type|enum|/\*\*)\b|/\*\*"
)
_MEMBER_START = re.compile(r"(?:\t|  {1,3})(?:async\s|def\s|@|static\s|function\s|get\s|set\s|[\w$]+\s?\()")


def chunk_file(file: SourceFile, max_chars: int) -> list[SourceChunk]:
    lines = file.lines
    return [_make_chunk(file, lines, *part) for part in split_file(file, max_chars)]


def split_file(file: SourceFile, max_chars: int) -> list[tuple[int, int]]:
    """Cover every line of the file. Parts overlap only where a definition had to be cut."""
    lines = file.lines
    parts = []
    start = 0
    while start < len(lines):
        end, clean = _find_end(lines, start, max_chars, file.language)
        parts.append((start, end))
        if end >= len(lines):
            break
        start = end if clean else max(end - _OVERLAP_LINES, start + 1)
    return parts


def number_lines(chunk: SourceChunk) -> str:
    """Show the chunk with the line numbers that the model must use when citing it."""
    lines = split_lines(chunk.text)
    width = len(str(len(lines)))
    return "\n".join(f"{i:>{width}}| {line}" for i, line in enumerate(lines, start=1))


def to_file_lines(chunk: SourceChunk, start: int, end: int) -> LineRange | None:
    """Convert a citation from chunk lines to file lines. None if the chunk has no such lines."""
    last = chunk.end_line - chunk.start_line + 1
    if not 1 <= start <= end <= last:
        return None
    return LineRange(start=chunk.start_line + start - 1, end=chunk.start_line + end - 1)


def _find_end(lines: list[str], start: int, max_chars: int, language: Language) -> tuple[int, bool]:
    """Return the first line after the chunk, and whether it is a clean place to cut."""
    size = 0
    limit = start
    while limit < len(lines) and (limit == start or size + len(lines[limit]) + 1 <= max_chars):
        size += len(lines[limit]) + 1
        limit += 1
    if limit == len(lines):
        return limit, True
    # Look back for a definition to start the next chunk with, but keep at least half.
    earliest = start + max((limit - start) // 2, 1)
    top_level = _PY_START if language is Language.PYTHON else _JS_START
    for pattern in (top_level, _MEMBER_START):
        for i in range(limit, earliest - 1, -1):
            if pattern.match(lines[i]) and not lines[i - 1].lstrip().startswith("@"):
                return i, True
    return limit, False


def _make_chunk(file: SourceFile, lines: list[str], start: int, end: int) -> SourceChunk:
    # The final newline keeps a blank last line countable, so end_line stays exact.
    text = "\n".join(lines[start:end]) + "\n"
    identity = f"{file.path}\0{start}\0{end}\0{text}".encode(errors="replace")
    return SourceChunk(
        chunk_id=f"chunk-{hashlib.sha256(identity).hexdigest()[:12]}",
        path=file.path,
        language=file.language,
        start_line=start + 1,
        text=text,
        signals=find_signals(text, file.language)[1],
        context=_context(lines, start, file.language),
    )


def import_lines(lines: list[str], language: Language) -> list[int]:
    """Numbers of the first import lines, which say what the names in the code refer to."""
    pattern = _PY_IMPORT if language is Language.PYTHON else _JS_IMPORT
    found = (number for number, line in enumerate(lines, start=1) if pattern.match(line))
    return list(islice(found, _MAX_CONTEXT_LINES))


def _context(lines: list[str], start: int, language: Language) -> tuple[str, ...]:
    if start == 0 or language is Language.MANIFEST:
        return ()
    imports = [lines[number - 1] for number in import_lines(lines[:start], language)]
    enclosing = []
    if lines[start][:1].isspace():
        top_level = _PY_START if language is Language.PYTHON else _JS_START
        for i in range(start - 1, -1, -1):
            if top_level.match(lines[i]):
                enclosing = [lines[i]]
                break
    return tuple(line[:_MAX_CONTEXT_WIDTH] for line in imports + enclosing)
