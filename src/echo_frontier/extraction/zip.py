import stat
import zipfile
from pathlib import Path

from ..models.source import SkipReason
from .writer import SafeWriter


def extract_zip(archive: Path, writer: SafeWriter) -> None:
    with zipfile.ZipFile(archive) as source:
        for info in source.infolist():
            path = writer.admit(info.filename)
            if path is None or info.is_dir():
                continue
            # The upper half holds Unix mode bits. Zero means "not recorded": a plain file.
            file_type = stat.S_IFMT(info.external_attr >> 16)
            if file_type not in (0, stat.S_IFREG):
                writer.skip(info.filename, SkipReason.LINK_OR_SPECIAL)
                continue
            with source.open(info) as stream:
                writer.write(path, info.file_size, stream)
