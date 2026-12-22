import re
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from packaging.version import InvalidVersion, Version
from pydantic import Field, model_validator

from .base import FrozenModel

_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9~-][\w.~-]*/)?[A-Za-z0-9~-][\w.~-]*", re.ASCII)
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?", re.ASCII)
_SEMVER = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)


class Ecosystem(StrEnum):
    NPM = "npm"
    PYPI = "pypi"


class PackageRef(FrozenModel):
    """One exact published version.

    npm serves `latest` as if it were a version, so tags and ranges are refused
    here, before any request could resolve them to something the user did not ask for.
    """

    ecosystem: Ecosystem
    name: str = Field(max_length=214)
    version: str = Field(max_length=128)

    @model_validator(mode="after")
    def _check_name_and_version(self) -> "PackageRef":
        name_pattern = _NPM_NAME if self.ecosystem is Ecosystem.NPM else _PYPI_NAME
        if not name_pattern.fullmatch(self.name):
            raise ValueError(f"{self.name!r} is not a valid {self.ecosystem} package name")
        if not self._is_exact_version():
            raise ValueError(
                f"{self.version!r} is not an exact {self.ecosystem} version; "
                "tags such as 'latest' and ranges are not accepted"
            )
        return self

    def _is_exact_version(self) -> bool:
        if self.ecosystem is Ecosystem.NPM:
            return _SEMVER.fullmatch(self.version) is not None
        try:
            Version(self.version)
        except InvalidVersion:
            return False
        return self.version == self.version.strip()

    def __str__(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


class PackageMetadata(FrozenModel):
    """What the registry says about the version. Untrusted text."""

    resolved_name: str
    resolved_version: str
    summary: str | None = None
    license: str | None = None
    repository_url: str | None = None
    withdrawn_reason: str | None = None  # npm "deprecated" or PyPI "yanked"


class ArtifactKind(StrEnum):
    NPM_TARBALL = "npm_tarball"
    PYPI_SDIST = "pypi_sdist"
    PYPI_WHEEL = "pypi_wheel"


class DownloadedArtifact(FrozenModel):
    ref: PackageRef
    metadata: PackageMetadata
    kind: ArtifactKind
    filename: str
    url: str
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    # Algorithm of the registry's own hash that the download matched. None if it
    # published none, so a reader can tell "matched sha1" from "matched sha512".
    registry_digest_algorithm: str | None
    downloaded_at: datetime
    # A local temporary path: useful to the next stage, meaningless in a report.
    path: Path = Field(exclude=True)
