"""Builds small archives in memory, including hostile ones no normal tool would write."""

import bz2
import gzip
import io
import tarfile
import zipfile
from datetime import UTC, datetime

from factories import make_ref

from echo_frontier.models.package import DownloadedArtifact, PackageMetadata

HARMLESS = {"package/index.js": b"ok", "package/lib/a.js": b"a"}


def member(name, data=b"", **attributes):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    for key, value in attributes.items():
        setattr(info, key, value)
    return info, data


def tar_bytes(*members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def tgz(*members):
    return gzip.compress(tar_bytes(*members), compresslevel=1)


def tbz(*members):
    return bz2.compress(tar_bytes(*members))


def zipped(files):
    """`files` maps a name or ZipInfo to its content."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def artifact(path, data, kind="npm_tarball"):
    path.write_bytes(data)
    return DownloadedArtifact(
        ref=make_ref(),
        metadata=PackageMetadata(resolved_name="synthetic-pkg", resolved_version="1.0.0"),
        kind=kind,
        filename="ignored.bin",
        url="https://registry.npmjs.org/x",
        size_bytes=len(data),
        sha256="a" * 64,
        registry_digest_algorithm="sha512",
        downloaded_at=datetime.now(UTC),
        path=path,
    )
