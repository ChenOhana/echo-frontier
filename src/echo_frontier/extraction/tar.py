import bz2
import gzip
import tarfile
from pathlib import Path
from typing import IO

from ..config import Limits
from ..errors import ArchiveLimitError, CorruptArchiveError
from ..models.source import SkipReason
from .writer import SafeWriter

Opener = type[gzip.GzipFile] | type[bz2.BZ2File]

_BLOCK = 1 << 20
# Headers and padding come on top of file contents: allow for them, but stay bounded.
_OVERHEAD_PER_ENTRY = 2048


def extract_tar(archive: Path, opener: Opener, writer: SafeWriter, limits: Limits) -> None:
    """Unpack a compressed tar.

    It is decompressed to a file first. That bounds everything a crafted archive
    could expand, headers included, and lets us check what follows the last entry.
    """
    plain = archive.with_name(archive.name + ".tar")
    try:
        with opener(archive, "rb") as source, plain.open("wb") as target:
            _copy_bounded(source, target, limits)
        with plain.open("rb") as file, tarfile.open(fileobj=file, mode="r:") as tar:
            for member in tar:
                _extract_member(tar, member, writer)
            _require_clean_end(file, tar.offset)
    finally:
        plain.unlink(missing_ok=True)


def _extract_member(tar: tarfile.TarFile, member: tarfile.TarInfo, writer: SafeWriter) -> None:
    path = writer.admit(member.name)
    if path is None or member.isdir():
        return
    if not member.isreg() or member.issparse():
        writer.skip(member.name, SkipReason.LINK_OR_SPECIAL)
        return
    stream = tar.extractfile(member)
    assert stream is not None  # only None for non-regular members
    writer.write(path, member.size, stream)


def _copy_bounded(source: IO[bytes], target: IO[bytes], limits: Limits) -> None:
    limit = limits.max_extracted_bytes + limits.max_archive_entries * _OVERHEAD_PER_ENTRY
    size = 0
    while block := source.read(_BLOCK):
        size += len(block)
        if size > limit:
            raise ArchiveLimitError(
                f"The archive expands to more than {limits.max_extracted_bytes:,} bytes."
            )
        target.write(block)


def _require_clean_end(file: IO[bytes], offset: int) -> None:
    """Refuse data after the point where tarfile stopped reading.

    tarfile treats a damaged header as the end of the archive, without an error.
    Other tar readers may carry on, so files could be installed that we never saw.
    """
    file.seek(offset)
    while block := file.read(_BLOCK):
        if block.count(0) != len(block):
            raise CorruptArchiveError("The archive has unreadable data after its last entry.")
