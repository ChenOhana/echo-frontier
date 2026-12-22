from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ValidationError

from ..config import Limits
from ..errors import (
    ArtifactTooLargeError,
    IntegrityError,
    RegistryResponseError,
    UnsupportedArtifactError,
)
from ..models.package import ArtifactKind, DownloadedArtifact, PackageMetadata, PackageRef
from .http import RegistryClient

API_HOST = "pypi.org"
FILE_HOST = "files.pythonhosted.org"
# In order of preference, for the few old releases that published more than one.
_SDIST_SUFFIXES = (".tar.gz", ".tgz", ".zip", ".tar.bz2")


class _Digests(BaseModel):
    sha256: str


class _File(BaseModel):
    filename: str
    packagetype: str
    size: int
    url: str
    digests: _Digests


class _Info(BaseModel):
    name: str
    version: str
    summary: str | None = None
    license: str | None = None
    license_expression: str | None = None
    project_urls: dict[str, str] | None = None
    yanked: bool = False
    yanked_reason: str | None = None


class _Release(BaseModel):
    info: _Info
    urls: list[_File]


class PypiAdapter:
    def __init__(self, client: RegistryClient, limits: Limits) -> None:
        self._client = client
        self._limits = limits

    def fetch(self, ref: PackageRef, dest: Path) -> DownloadedArtifact:
        name = canonicalize_name(ref.name)
        url = f"https://{API_HOST}/pypi/{name}/{quote(ref.version, safe='')}/json"
        try:
            release = _Release.model_validate(self._client.get_json(url))
        except ValidationError as error:
            raise RegistryResponseError("PyPI returned incomplete package metadata.") from error
        info = release.info
        if canonicalize_name(info.name) != name or not _same_version(info.version, ref.version):
            raise RegistryResponseError(f"PyPI answered with a different package than {ref}.")

        file, kind = _choose_file(ref, release.urls)
        if file.size > self._limits.max_archive_bytes:
            raise ArtifactTooLargeError(
                f"{ref} is {file.size:,} bytes, over the {self._limits.max_archive_bytes:,} limit."
            )
        size, digests = self._client.download(
            file.url,
            dest,
            host=FILE_HOST,
            max_bytes=self._limits.max_archive_bytes,
            algorithms={"sha256"},
        )
        if digests["sha256"] != file.digests.sha256:
            raise IntegrityError(f"The {ref} download does not match PyPI's sha256 hash.")

        return DownloadedArtifact(
            ref=ref,
            metadata=PackageMetadata(
                resolved_name=info.name,
                resolved_version=info.version,
                summary=info.summary or None,
                license=info.license_expression or info.license or None,
                repository_url=_repository(info.project_urls or {}),
                withdrawn_reason=(info.yanked_reason or "yanked") if info.yanked else None,
            ),
            kind=kind,
            filename=file.filename,
            url=file.url,
            size_bytes=size,
            sha256=digests["sha256"],
            registry_digest_algorithm="sha256",
            downloaded_at=datetime.now(UTC),
            path=dest,
        )


def _choose_file(ref: PackageRef, files: list[_File]) -> tuple[_File, ArtifactKind]:
    """Prefer the source distribution, then a wheel that holds only Python code."""
    for suffix in _SDIST_SUFFIXES:
        for file in files:
            if file.packagetype == "sdist" and file.filename.endswith(suffix):
                return file, ArtifactKind.PYPI_SDIST
    for file in files:
        if file.packagetype == "bdist_wheel" and _is_universal(file.filename):
            return file, ArtifactKind.PYPI_WHEEL
    if not files:
        raise UnsupportedArtifactError(f"{ref} exists, but PyPI has no files for it.")
    found = ", ".join(sorted({f.packagetype for f in files}))
    raise UnsupportedArtifactError(
        f"{ref} has no source distribution or pure-Python wheel, only: {found}. "
        "Compiled packages are not supported."
    )


def _is_universal(filename: str) -> bool:
    try:
        tags = parse_wheel_filename(filename)[3]
    except (InvalidWheelFilename, InvalidVersion):
        return False
    return any(
        t.abi == "none" and t.platform == "any" and t.interpreter.startswith("py3") for t in tags
    )


def _same_version(resolved: str, requested: str) -> bool:
    """PEP 440 treats 3.10 and 3.10.0 as one release. The report shows both spellings."""
    try:
        return Version(resolved) == Version(requested)
    except InvalidVersion:
        return False


def _repository(urls: dict[str, str]) -> str | None:
    wanted = ("source", "source code", "repository", "code", "github", "homepage")
    by_label = {label.lower(): url for label, url in urls.items()}
    return next((by_label[label] for label in wanted if label in by_label), None)
