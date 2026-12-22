"""The security boundary around downloaded packages. Unpacks files, and never runs them."""

import bz2
import gzip
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from ..config import Limits
from ..errors import CorruptArchiveError
from ..models.package import ArtifactKind, DownloadedArtifact
from ..models.source import ExtractedPackage
from .inventory import build_inventory
from .tar import extract_tar
from .writer import SafeWriter
from .zip import extract_zip

__all__ = ["build_inventory", "extract"]

# What the archive readers raise on damaged input. OSError includes a bad gzip
# checksum and a path used as both file and directory.
_DAMAGE = (
    tarfile.TarError,
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    ValueError,
    RuntimeError,  # encrypted ZIP entries, and NotImplementedError
)


def extract(artifact: DownloadedArtifact, dest: Path, limits: Limits) -> ExtractedPackage:
    """Unpack into `dest`, which must not exist yet."""
    writer = SafeWriter(dest, limits)
    try:
        with artifact.path.open("rb") as file:
            magic = file.read(4)
        # Trust the content, not the file name the registry gave.
        if magic.startswith(b"\x1f\x8b"):
            extract_tar(artifact.path, gzip.GzipFile, writer, limits)
        elif magic.startswith(b"BZh"):
            extract_tar(artifact.path, bz2.BZ2File, writer, limits)
        elif magic.startswith(b"PK"):
            extract_zip(artifact.path, writer)
        else:
            raise CorruptArchiveError("The download is not a gzip, bzip2 or ZIP archive.")
    except _DAMAGE as error:
        raise CorruptArchiveError(
            f"The archive is damaged or unsupported ({type(error).__name__})."
        ) from error

    top = None if artifact.kind is ArtifactKind.PYPI_WHEEL else _single_top(writer.files)
    if top is None:
        return ExtractedPackage(
            ref=artifact.ref, root=dest, files=tuple(writer.files), skipped=tuple(writer.skipped)
        )
    prefix = f"{top}/"
    return ExtractedPackage(
        ref=artifact.ref,
        root=dest / top,
        files=tuple(path.removeprefix(prefix) for path in writer.files),
        skipped=tuple(
            s.model_copy(update={"path": s.path.removeprefix(prefix)}) for s in writer.skipped
        ),
    )


def _single_top(paths: dict[str, None]) -> str | None:
    """npm tarballs and sdists wrap everything in one directory, which is just noise."""
    parts = [PurePosixPath(path).parts for path in paths]
    tops = {p[0] for p in parts}
    return tops.pop() if len(tops) == 1 and all(len(p) > 1 for p in parts) else None
