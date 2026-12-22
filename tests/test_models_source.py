import pytest
from pydantic import ValidationError

from echo_frontier.models.source import (
    CoverageStatus,
    LineRange,
    ScanCoverage,
    SkippedFile,
    SkipReason,
    SourceChunk,
    SourceFile,
)


def make_file(text, path="src/a.py"):
    return SourceFile(path=path, language="python", text=text, sha256="a" * 64)


def coverage(**overrides):
    counts = dict(
        files_in_package=5,
        files_total=2,
        files_analyzed=1,
        chunks_total=3,
        chunks_analyzed=3,
        code_files_analyzed=1,
        lines_total=30,
        lines_analyzed=30,
    )
    return ScanCoverage(**(counts | overrides))


@pytest.mark.parametrize("path", ["/etc/passwd", "../a.py", "src/../../a.py", "a\\b.py", ""])
def test_rejects_unsafe_paths(path):
    with pytest.raises(ValidationError, match="safe relative path"):
        make_file("x", path=path)


def test_lines_match_editor_numbering():
    source = make_file("one\r\ntwo\x0cstill two\nthree\u2028still three\n")
    assert source.lines == ["one", "two\x0cstill two", "three\u2028still three"]


@pytest.mark.parametrize(("start", "end"), [(0, 1), (5, 4), (-1, 2)])
def test_rejects_impossible_line_ranges(start, end):
    with pytest.raises(ValidationError):
        LineRange(start=start, end=end)


def test_chunk_end_line_is_inclusive():
    chunk = SourceChunk(chunk_id="c1", path="a.py", language="python", start_line=10, text="a\nb\nc")
    assert chunk.end_line == 12


def test_nothing_analysed_is_inconclusive():
    assert coverage(chunks_analyzed=0, code_files_analyzed=0).status is CoverageStatus.INCONCLUSIVE


def test_skipping_tests_does_not_reduce_coverage():
    skipped = (SkippedFile(path="tests/test_a.py", reason=SkipReason.TEST_CODE),)
    assert coverage(skipped=skipped).status is CoverageStatus.COMPLETE


@pytest.mark.parametrize("reason", [SkipReason.FILE_LIMIT, SkipReason.MINIFIED])
def test_gaps_make_coverage_partial(reason):
    skipped = (SkippedFile(path="a.js", reason=reason),)
    assert coverage(skipped=skipped).status is CoverageStatus.PARTIAL


def test_unread_files_are_counted_apart_from_limits():
    skipped = [SkippedFile(path=r, reason=r) for r in ("too_large", "minified", "file_limit", "empty")]
    assert coverage(skipped=skipped).files_unread == 2


def test_unanalysed_chunks_make_coverage_partial():
    assert coverage(chunks_analyzed=2).status is CoverageStatus.PARTIAL


def test_status_is_serialised():
    assert coverage().model_dump()["status"] == "complete"


@pytest.mark.parametrize("field", ["files_analyzed", "chunks_analyzed", "lines_analyzed"])
def test_rejects_impossible_counts(field):
    with pytest.raises(ValidationError, match="than exist"):
        coverage(**{field: 99})
