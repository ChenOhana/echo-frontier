"""Turns source files into ordered, line-accurate chunks, and accounts for the rest."""

from .chunking import import_lines, number_lines, to_file_lines
from .prepare import measure_coverage, prepare
from .readme import show_readme

__all__ = [
    "import_lines",
    "measure_coverage",
    "number_lines",
    "prepare",
    "show_readme",
    "to_file_lines",
]
