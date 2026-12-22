import base64
import binascii
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pydantic import BaseModel, ValidationError

from ..config import Limits
from ..errors import IntegrityError, RegistryResponseError
from ..models.package import ArtifactKind, DownloadedArtifact, PackageMetadata, PackageRef
from .http import RegistryClient

HOST = "registry.npmjs.org"
_STRONGEST_FIRST = ("sha512", "sha384", "sha256", "sha1")


class _Dist(BaseModel):
    tarball: str
    integrity: str | None = None
    shasum: str | None = None


class _Manifest(BaseModel):
    name: str
    version: str
    dist: _Dist
    # Publishers put many shapes in these, so they are read leniently below.
    description: Any = None
    license: Any = None
    repository: Any = None
    deprecated: Any = None


class NpmAdapter:
    def __init__(self, client: RegistryClient, limits: Limits) -> None:
        self._client = client
        self._limits = limits

    def fetch(self, ref: PackageRef, dest: Path) -> DownloadedArtifact:
        url = f"https://{HOST}/{quote(ref.name, safe='@')}/{quote(ref.version, safe='')}"
        try:
            manifest = _Manifest.model_validate(self._client.get_json(url))
        except ValidationError as error:
            raise RegistryResponseError("npm returned incomplete package metadata.") from error
        if (manifest.name, manifest.version) != (ref.name, ref.version):
            raise RegistryResponseError(f"npm answered with a different package than {ref}.")

        algorithm, accepted = _published_digests(manifest.dist)
        size, digests = self._client.download(
            manifest.dist.tarball,
            dest,
            host=HOST,
            max_bytes=self._limits.max_archive_bytes,
            algorithms={"sha256", algorithm} if algorithm else {"sha256"},
        )
        if algorithm and digests[algorithm] not in accepted:
            raise IntegrityError(f"The {ref} download does not match npm's {algorithm} hash.")

        return DownloadedArtifact(
            ref=ref,
            metadata=PackageMetadata(
                resolved_name=manifest.name,
                resolved_version=manifest.version,
                summary=_text(manifest.description),
                license=_text(manifest.license, "type"),
                repository_url=_text(manifest.repository, "url"),
                withdrawn_reason=_text(manifest.deprecated),
            ),
            kind=ArtifactKind.NPM_TARBALL,
            filename=manifest.dist.tarball.rsplit("/", 1)[-1],
            url=manifest.dist.tarball,
            size_bytes=size,
            sha256=digests["sha256"],
            registry_digest_algorithm=algorithm,
            downloaded_at=datetime.now(UTC),
            path=dest,
        )


def _published_digests(dist: _Dist) -> tuple[str | None, set[str]]:
    """Return the strongest algorithm npm published and its accepted hex digests."""
    found: dict[str, set[str]] = {}
    for entry in (dist.integrity or "").split():
        algorithm, _, encoded = entry.partition("-")
        try:
            digest = base64.b64decode(encoded.split("?")[0], validate=True).hex()
        except binascii.Error as error:
            raise RegistryResponseError("npm published an unreadable integrity hash.") from error
        found.setdefault(algorithm, set()).add(digest)
    if dist.shasum:
        found.setdefault("sha1", set()).add(dist.shasum.lower())
    return next(((name, found[name]) for name in _STRONGEST_FIRST if name in found), (None, set()))


def _text(value: Any, key: str | None = None) -> str | None:
    if key and isinstance(value, dict):
        value = value.get(key)
    return value if isinstance(value, str) and value else None
