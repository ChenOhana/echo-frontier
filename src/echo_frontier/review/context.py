"""Chooses which code the reviewer sees: a check that stops an attack is often in another file."""

import re
from pathlib import PurePosixPath

from ..models.finding import Finding
from ..models.source import SourceFile, SourceInventory
from ..source_analysis import import_lines

MAX_CODE_CHARS = 120_000  # roughly 40,000 tokens
_NEARBY_LINES = 40
_IMPORT = re.compile(r"\b(?:import|require|from)\b")

Shown = list[tuple[SourceFile, list[int]]]  # each file with the numbers of the lines to show


def choose_code(finding: Finding, inventory: SourceInventory) -> Shown:
    """Take the cited files, then the files they import, then the smallest others.

    A cited file that does not fit is reduced to its imports and the code around the
    evidence. Any other file is shown whole or not at all.
    """
    shown = _around_evidence(finding, inventory)
    cited = [file for file, _ in shown]
    left = MAX_CODE_CHARS - sum(_size(file, numbers) for file, numbers in shown)
    chosen = []
    for file, numbers in shown + [(file, []) for file in _others(cited, inventory)]:
        used = _size(file, numbers)
        if len(file.text) - used <= left:  # a cheap test first: packages can have many files
            whole = list(range(1, len(file.lines) + 1))
            extra = _size(file, whole) - used
            if extra <= left:
                numbers = whole
                left -= extra
        if numbers:
            chosen.append((file, numbers))
    return chosen


def show_line(number: int, text: str) -> str:
    return f"{number}| {text}"


def _around_evidence(finding: Finding, inventory: SourceInventory) -> Shown:
    wanted: dict[str, set[int]] = {}
    for check in finding.evidence_checks:
        item = finding.candidate.evidence[check.evidence_index]
        lines = check.observed_lines or item.lines
        if item.path and lines:
            near = range(max(1, lines.start - _NEARBY_LINES), lines.end + _NEARBY_LINES + 1)
            wanted.setdefault(item.path, set()).update(near)
    shown = []
    for path, numbers in wanted.items():
        if file := inventory.get(path):
            numbers |= set(import_lines(file.lines, file.language))
            shown.append((file, sorted(n for n in numbers if n <= len(file.lines))))
    return shown


def _others(cited: list[SourceFile], inventory: SourceInventory) -> list[SourceFile]:
    imports = "\n".join(line for file in cited for line in file.lines if _IMPORT.search(line))
    names = set(re.findall(r"[\w-]+", imports))
    paths = {file.path for file in cited}
    others = [file for file in inventory.files if file.path not in paths]
    others.sort(key=lambda f: (PurePosixPath(f.path).stem not in names, len(f.text), f.path))
    return others


def _size(file: SourceFile, numbers: list[int]) -> int:
    lines = file.lines
    return sum(len(show_line(number, lines[number - 1])) + 1 for number in numbers)
