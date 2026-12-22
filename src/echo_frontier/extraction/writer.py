import re
from pathlib import Path, PurePosixPath
from typing import IO

from ..config import Limits
from ..errors import ArchiveLimitError, UnsafeArchiveError
from ..models.source import SkippedFile, SkipReason

_BLOCK = 1 << 20
_DRIVE = re.compile(r"[A-Za-z]:[/\\]")


class SafeWriter:
    """The only code that turns archive entries into files on disk.

    An entry that tries to leave the directory fails the whole archive: no honest
    package does that. Links and odd names also occur in honest packages, so those
    entries are skipped and recorded. Links are never created, so no later entry
    can be written through one.
    """

    def __init__(self, dest: Path, limits: Limits) -> None:
        dest.mkdir(parents=True)  # must be new, so nothing in it can be overwritten
        self._dest = dest
        self._limits = limits
        self._entries = 0
        self._bytes = 0
        self.files: dict[str, None] = {}  # an ordered set
        self.skipped: list[SkippedFile] = []

    def admit(self, name: str) -> str | None:
        """Check one entry of any type. Return its clean path, or None if it was skipped."""
        self._entries += 1
        if self._entries > self._limits.max_archive_entries:
            raise ArchiveLimitError(
                f"The archive has more than {self._limits.max_archive_entries:,} entries."
            )
        unified = name.replace("\\", "/")
        if unified.startswith("/") or _DRIVE.match(name) or ".." in unified.split("/"):
            raise UnsafeArchiveError(
                f"The archive has an entry that points outside the package: {_printable(name)}"
            )
        path = PurePosixPath(name)
        too_long = len(name.encode(errors="replace")) > 1000 or any(
            len(part.encode(errors="replace")) > 255 for part in path.parts
        )
        if not name.isprintable() or "\\" in name or too_long:
            self.skip(name, SkipReason.UNSAFE_NAME)
            return None
        return str(path)

    def skip(self, name: str, reason: SkipReason, detail: str = "") -> None:
        self.skipped.append(SkippedFile(path=_printable(name), reason=reason, detail=detail))

    def write(self, path: str, declared_size: int, stream: IO[bytes]) -> None:
        """Copy one regular file. A repeated path overwrites, as npm and pip do."""
        if self._bytes + declared_size > self._limits.max_extracted_bytes:
            self._too_large()
        target = self._dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as file:  # default permissions: never executable
            while block := stream.read(_BLOCK):
                self._bytes += len(block)
                if self._bytes > self._limits.max_extracted_bytes:
                    self._too_large()
                file.write(block)
        self.files[path] = None

    def _too_large(self) -> None:
        raise ArchiveLimitError(
            f"The archive expands to more than {self._limits.max_extracted_bytes:,} bytes."
        )


def _printable(name: str) -> str:
    """Escape names that could corrupt a terminal or a report."""
    shown = name if name.isprintable() else name.encode("unicode_escape").decode("ascii")
    return shown if len(shown) <= 200 else shown[:200] + "..."
