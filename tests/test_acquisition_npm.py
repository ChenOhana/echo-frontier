import hashlib

import pytest
from factories import make_ref
from registry import ARCHIVE, NPM_FILE, NPM_META, FakeRegistry, npm_manifest, sri

from echo_frontier.acquisition.npm import NpmAdapter
from echo_frontier.config import Limits
from echo_frontier.errors import IntegrityError, RegistryResponseError


def fetch(registry, tmp_path, ref=None, limits=None):
    with registry.client() as client:
        return NpmAdapter(client, limits or Limits()).fetch(ref or make_ref(), tmp_path / "artifact")


def serve(manifest, data=ARCHIVE):
    return FakeRegistry({NPM_META: manifest, NPM_FILE: data})


def test_downloads_and_describes_the_exact_version(tmp_path):
    manifest = npm_manifest(
        license="MIT", repository={"url": "git+https://example.com/x.git"}, deprecated="use y"
    )
    artifact = fetch(serve(manifest), tmp_path)
    assert artifact.path.read_bytes() == ARCHIVE
    assert artifact.sha256 == hashlib.sha256(ARCHIVE).hexdigest()
    assert artifact.registry_digest_algorithm == "sha512"
    assert artifact.filename == "synthetic-pkg-1.0.0.tgz"
    assert artifact.metadata.license == "MIT"
    assert artifact.metadata.repository_url == "git+https://example.com/x.git"
    assert artifact.metadata.withdrawn_reason == "use y"


def test_scoped_names_stay_one_path_segment(tmp_path):
    ref = make_ref(name="@scope/pkg")
    url = "https://registry.npmjs.org/@scope%2Fpkg/1.0.0"
    registry = FakeRegistry({url: npm_manifest(name="@scope/pkg"), NPM_FILE: ARCHIVE})
    assert fetch(registry, tmp_path, ref).metadata.resolved_name == "@scope/pkg"


@pytest.mark.parametrize("change", [{"version": "1.0.1"}, {"name": "other"}])
def test_substituted_package_is_refused_before_download(change, tmp_path):
    registry = serve(npm_manifest(**change))
    with pytest.raises(RegistryResponseError, match="different package"):
        fetch(registry, tmp_path)
    assert registry.requested == [NPM_META]


def test_tampered_download_is_refused(tmp_path):
    with pytest.raises(IntegrityError, match="sha512"):
        fetch(serve(npm_manifest(), data=b"tampered"), tmp_path)


def test_weak_hash_cannot_replace_a_failed_strong_one(tmp_path):
    dist = {"integrity": sri(b"other"), "shasum": hashlib.sha1(ARCHIVE).hexdigest()}
    with pytest.raises(IntegrityError, match="sha512"):
        fetch(serve(npm_manifest(dist=dist)), tmp_path)


def test_old_packages_fall_back_to_sha1(tmp_path):
    artifact = fetch(serve(npm_manifest(dist={"integrity": None})), tmp_path)
    assert artifact.registry_digest_algorithm == "sha1"


def test_missing_registry_hash_is_recorded(tmp_path):
    artifact = fetch(serve(npm_manifest(dist={"integrity": None, "shasum": None})), tmp_path)
    assert artifact.registry_digest_algorithm is None


@pytest.mark.parametrize("answer", [{}, [[]], {"name": "synthetic-pkg", "version": "1.0.0"}])
def test_incomplete_metadata_is_reported(answer, tmp_path):
    with pytest.raises(RegistryResponseError, match="incomplete"):
        fetch(serve(answer), tmp_path)


def test_unexpected_optional_fields_are_ignored(tmp_path):
    manifest = npm_manifest(license=["MIT"], repository=7, deprecated=False, description={})
    metadata = fetch(serve(manifest), tmp_path).metadata
    assert metadata.license is metadata.repository_url is metadata.withdrawn_reason is None
