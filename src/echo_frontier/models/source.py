from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Annotated

from pydantic import AfterValidator, Field, computed_field, field_validator, model_validator

from .base import FrozenModel
from .package import PackageRef


def _check_relative(value: str) -> str:
    path = PurePosixPath(value)
    if not value or path.is_absolute() or ".." in path.parts or "\\" in value or "\0" in value:
        raise ValueError(f"{value!r} is not a safe relative path")
    return value


RelativePath = Annotated[str, AfterValidator(_check_relative)]


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    MANIFEST = "manifest"


class LineRange(FrozenModel):
    """1-based and inclusive at both ends, as editors show it."""

    start: int = Field(ge=1)
    end: int = Field(ge=1)

    @model_validator(mode="after")
    def _check_order(self) -> "LineRange":
        if self.end < self.start:
            raise ValueError("line range ends before it starts")
        return self


def split_lines(text: str) -> list[str]:
    """Split on newlines only.

    str.splitlines() also breaks on form feeds and U+2028, which would shift
    every later line number away from what an editor shows.
    """
    lines = text.split("\n")
    return lines[:-1] if lines[-1] == "" else lines


class SourceFile(FrozenModel):
    path: RelativePath
    language: Language
    text: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")  # of the original bytes
    redaction_count: int = Field(default=0, ge=0)

    @field_validator("text")
    @classmethod
    def _normalise_newlines(cls, value: str) -> str:
        return value.replace("\r\n", "\n")

    @property
    def lines(self) -> list[str]:
        return split_lines(self.text)


class SkipReason(StrEnum):
    # Left out by policy: analysing these would add noise, not coverage.
    TEST_CODE = "test_code"
    EXAMPLE_OR_DOCS = "example_or_docs"
    DUPLICATE = "duplicate"
    TYPE_DECLARATION = "type_declaration"
    NOT_SOURCE_CODE = "not_source_code"
    EMPTY = "empty"
    # Gaps: code or content we would have wanted to look at but did not.
    UNSUPPORTED_LANGUAGE = "unsupported_language"
    BINARY = "binary"
    MINIFIED = "minified"
    GENERATED = "generated"
    VENDORED = "vendored"
    SENSITIVE = "sensitive"
    TOO_LARGE = "too_large"
    UNREADABLE = "unreadable"
    LINK_OR_SPECIAL = "link_or_special"
    UNSAFE_NAME = "unsafe_name"
    FILE_LIMIT = "file_limit"
    CHUNK_LIMIT = "chunk_limit"
    MODEL_FAILURE = "model_failure"

    @property
    def is_gap(self) -> bool:
        return self not in _POLICY_SKIPS

    @property
    def is_unread(self) -> bool:
        """We never saw the content, so it is missing from every line count too."""
        return self.is_gap and self not in _LIMITS


_POLICY_SKIPS = {
    SkipReason.TEST_CODE,
    SkipReason.EXAMPLE_OR_DOCS,
    SkipReason.DUPLICATE,
    SkipReason.TYPE_DECLARATION,
    SkipReason.NOT_SOURCE_CODE,
    SkipReason.EMPTY,
}


_LIMITS = {SkipReason.FILE_LIMIT, SkipReason.CHUNK_LIMIT, SkipReason.MODEL_FAILURE}


class SkippedFile(FrozenModel):
    path: str
    reason: SkipReason
    detail: str = ""


class ExtractedPackage(FrozenModel):
    """Files unpacked from an archive, before anything decides which are source code."""

    ref: PackageRef
    root: Path = Field(exclude=True)
    files: tuple[RelativePath, ...]  # relative to root
    skipped: tuple[SkippedFile, ...] = ()


class Readme(FrozenModel):
    """What the package tells its users. The author can write anything here, true or not."""

    path: RelativePath
    lines: tuple[tuple[int, str], ...]  # line number and text
    complete: bool


class SourceInventory(FrozenModel):
    ref: PackageRef
    files: tuple[SourceFile, ...]
    skipped: tuple[SkippedFile, ...] = ()
    readme: Readme | None = None

    def get(self, path: str) -> SourceFile | None:
        return next((f for f in self.files if f.path == path), None)


class SourceChunk(FrozenModel):
    chunk_id: str = Field(min_length=1)
    path: RelativePath
    language: Language
    start_line: int = Field(ge=1)
    text: str
    signals: tuple[str, ...] = ()  # heuristic hints for ordering, never proof
    # Imports and the enclosing definition, when the chunk starts below them. This
    # helps the model read the chunk. It cannot be cited as evidence.
    context: tuple[str, ...] = ()

    @property
    def end_line(self) -> int:
        return self.start_line + max(len(split_lines(self.text)), 1) - 1


class PreparedSource(FrozenModel):
    """The chunks chosen for analysis, and an account of everything that was not."""

    ref: PackageRef
    chunks: tuple[SourceChunk, ...]  # most security-relevant first
    entry_points: tuple[str, ...] = ()
    readme: Readme | None = None
    files_in_package: int = Field(ge=0)
    files_total: int = Field(ge=0)  # readable source files, before limits
    chunks_total: int = Field(ge=0)
    lines_total: int = Field(ge=0)
    skipped: tuple[SkippedFile, ...] = ()


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"


class ScanCoverage(FrozenModel):
    files_in_package: int = Field(ge=0)
    files_total: int = Field(ge=0)
    files_analyzed: int = Field(ge=0)
    chunks_total: int = Field(ge=0)
    chunks_analyzed: int = Field(ge=0)
    code_files_analyzed: int = Field(ge=0)  # without manifests
    lines_total: int = Field(ge=0)
    lines_analyzed: int = Field(ge=0)
    skipped: tuple[SkippedFile, ...] = ()

    @model_validator(mode="after")
    def _check_counts(self) -> "ScanCoverage":
        if (
            self.files_analyzed > self.files_total
            or self.chunks_analyzed > self.chunks_total
            or self.lines_analyzed > self.lines_total
        ):
            raise ValueError("cannot analyse more files, chunks or lines than exist")
        return self

    @computed_field
    @property
    def files_unread(self) -> int:
        """Gaps that the line counts cannot show, such as files over the size limit."""
        return sum(skip.reason.is_unread for skip in self.skipped)

    @computed_field
    @property
    def status(self) -> CoverageStatus:
        """INCONCLUSIVE keeps "we looked at nothing" from reading as "nothing found"."""
        if self.code_files_analyzed == 0:
            return CoverageStatus.INCONCLUSIVE
        if self.chunks_analyzed < self.chunks_total or any(s.reason.is_gap for s in self.skipped):
            return CoverageStatus.PARTIAL
        return CoverageStatus.COMPLETE
