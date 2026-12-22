import time

import pytest

from echo_frontier.models.source import SourceFile, split_lines
from echo_frontier.source_analysis.chunking import chunk_file, number_lines, to_file_lines


def source(text, path="a.py", language="python"):
    return SourceFile(path=path, language=language, text=text, sha256="a" * 64)


PYTHON = "import os\nfrom x import y\n\n" + "".join(
    f"def function_{i}(value):\n    a = value\n\n    return a + {i}\n\n" for i in range(40)
)
JAVASCRIPT = 'const fs = require("fs");\n' + "".join(
    f"function f{i}(a) {{\n  return a + {i};\n}}\n" for i in range(60)
)


@pytest.mark.parametrize(
    "file",
    [
        source(PYTHON),
        source(JAVASCRIPT, "a.js", "javascript"),
        source("x\n" * 500),
        source("one long line " * 500),
        source("a\n\n\n\x0c\nb"),
    ],
)
def test_every_line_is_covered_and_matches_the_file(file):
    covered = set()
    for chunk in chunk_file(file, 400):
        expected = file.lines[chunk.start_line - 1 : chunk.end_line]
        assert split_lines(chunk.text) == expected
        covered.update(range(chunk.start_line, chunk.end_line + 1))
    assert covered == set(range(1, len(file.lines) + 1))


@pytest.mark.parametrize("file", [source(PYTHON), source(JAVASCRIPT, "a.js", "javascript")])
def test_chunks_start_at_definitions(file):
    chunks = chunk_file(file, 400)
    assert len(chunks) > 3
    assert all(c.text.startswith(("def ", "function ")) for c in chunks[1:])


def test_cut_definitions_overlap_and_name_their_parent():
    body = "import os\n\nclass Big:\n" + "        x = 1\n" * 100
    chunks = chunk_file(source(body), 400)
    assert chunks[1].start_line <= chunks[0].end_line
    assert chunks[1].context == ("import os", "class Big:")


def test_first_chunk_needs_no_context():
    assert chunk_file(source(PYTHON), 400)[0].context == ()


def test_ids_are_stable_and_unique():
    first, second = chunk_file(source(PYTHON), 400), chunk_file(source(PYTHON), 400)
    assert [c.chunk_id for c in first] == [c.chunk_id for c in second]
    assert len({c.chunk_id for c in first}) == len(first)


def test_citations_convert_back_to_the_same_text():
    file = source(PYTHON)
    chunk = chunk_file(file, 400)[2]
    shown = number_lines(chunk).split("\n")
    number, text = shown[3].split("| ", 1)
    lines = to_file_lines(chunk, int(number), int(number))
    assert file.lines[lines.start - 1] == text


@pytest.mark.parametrize(("start", "end"), [(0, 1), (2, 1), (1, 9999), (-3, -1)])
def test_impossible_citations_are_not_repaired(start, end):
    assert to_file_lines(chunk_file(source(PYTHON), 400)[0], start, end) is None


@pytest.mark.parametrize("text", ["(" * 400_000, "a\n" * 200_000, " " * 400_000, "const " * 80_000])
def test_hostile_files_cannot_stall_the_scan(text):
    started = time.perf_counter()
    chunk_file(source(text, "a.js", "javascript"), 16_000)
    assert time.perf_counter() - started < 3
