from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from echo_frontier.models.package import (
    ArtifactKind,
    DownloadedArtifact,
    PackageMetadata,
    PackageRef,
)


@pytest.mark.parametrize(
    ("ecosystem", "name", "version"),
    [
        ("npm", "is-number", "7.0.0"),
        ("npm", "@babel/core", "7.24.0"),
        ("npm", "JSONStream", "1.3.5"),
        ("npm", "next", "15.0.0-canary.1"),
        ("pypi", "idna", "3.10"),
        ("pypi", "zope.interface", "7.0"),
        ("pypi", "Django", "5.0rc1"),
    ],
)
def test_accepts_exact_versions(ecosystem, name, version):
    ref = PackageRef(ecosystem=ecosystem, name=name, version=version)
    assert str(ref) == f"{ecosystem}:{name}@{version}"


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [
        ("npm", "latest"),
        ("npm", "^7.0.0"),
        ("npm", "7"),
        ("npm", "7.0.0\n"),
        ("npm", "v7.0.0"),
        ("npm", ""),
        ("pypi", "latest"),
        ("pypi", ">=3.0"),
        ("pypi", "3.*"),
        ("pypi", " 3.10"),
    ],
)
def test_rejects_tags_and_ranges(ecosystem, version):
    with pytest.raises(ValidationError, match="not an exact"):
        PackageRef(ecosystem=ecosystem, name="idna", version=version)


@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
@pytest.mark.parametrize("name", ["../etc", "a/b/c", "a b", "a?x=1", "", ".hidden", "idna\n"])
def test_rejects_names_that_could_alter_a_registry_url(ecosystem, name):
    with pytest.raises(ValidationError, match="not a valid"):
        PackageRef(ecosystem=ecosystem, name=name, version="1.0.0")


def test_rejects_unknown_ecosystem():
    with pytest.raises(ValidationError):
        PackageRef(ecosystem="cargo", name="serde", version="1.0.0")


def test_local_path_is_not_serialised():
    artifact = DownloadedArtifact(
        ref=PackageRef(ecosystem="pypi", name="idna", version="3.10"),
        metadata=PackageMetadata(resolved_name="idna", resolved_version="3.10"),
        kind=ArtifactKind.PYPI_SDIST,
        filename="idna-3.10.tar.gz",
        url="https://files.pythonhosted.org/idna-3.10.tar.gz",
        size_bytes=10,
        sha256="a" * 64,
        registry_digest_algorithm="sha512",
        downloaded_at=datetime.now(UTC),
        path=Path("/tmp/secret-location/idna.tar.gz"),
    )
    assert "secret-location" not in artifact.model_dump_json()
