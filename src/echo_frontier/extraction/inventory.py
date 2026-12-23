import hashlib

from ..config import Limits
from ..models.source import (
    ExtractedPackage,
    Language,
    SkippedFile,
    SkipReason,
    SourceFile,
    SourceInventory,
)
from .classify import classify_path, content_problem, language_from_shebang
from .readme import read_readme
from .redact import redact


def build_inventory(package: ExtractedPackage, limits: Limits) -> SourceInventory:
    """Read the source files. Every file left out is recorded with a reason."""
    files: list[SourceFile] = []
    skipped = list(package.skipped)
    seen: dict[str, str] = {}

    for path in sorted(package.files):
        result = _read(package, path, limits)
        if isinstance(result, SourceFile) and result.sha256 in seen:
            result = SkippedFile(
                path=path, reason=SkipReason.DUPLICATE, detail=f"same as {seen[result.sha256]}"
            )
        if isinstance(result, SkippedFile):
            skipped.append(result)
        else:
            seen[result.sha256] = path
            files.append(result)

    return SourceInventory(
        ref=package.ref,
        files=tuple(files),
        skipped=tuple(skipped),
        readme=read_readme(package),
    )


def _read(package: ExtractedPackage, path: str, limits: Limits) -> SourceFile | SkippedFile:
    kind = classify_path(path)
    if isinstance(kind, SkipReason):
        return SkippedFile(path=path, reason=kind)

    file = package.root / path
    if kind is None:
        with file.open("rb") as stream:
            kind = language_from_shebang(stream.read(128))
        if kind is None:
            return SkippedFile(path=path, reason=SkipReason.NOT_SOURCE_CODE)

    size = file.stat().st_size
    if size > limits.max_file_bytes:
        return SkippedFile(path=path, reason=SkipReason.TOO_LARGE, detail=f"{size:,} bytes")
    data = file.read_bytes()
    if b"\0" in data:
        return SkippedFile(path=path, reason=SkipReason.BINARY)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")  # common in old packages, and cannot fail

    problem = None if kind is Language.MANIFEST else content_problem(path.lower(), text)
    if problem or not text.strip():
        return SkippedFile(path=path, reason=problem or SkipReason.EMPTY)

    text, redactions = redact(text)
    return SourceFile(
        path=path,
        language=kind,
        text=text,
        sha256=hashlib.sha256(data).hexdigest(),
        redaction_count=redactions,
    )
