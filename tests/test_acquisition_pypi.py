import pytest
from factories import make_ref
from registry import ARCHIVE, PYPI_FILES, PYPI_META, FakeRegistry, pypi_file, pypi_release

from echo_frontier.acquisition.pypi import PypiAdapter
from echo_frontier.config import Limits
from echo_frontier.errors import (
    ArtifactTooLargeError,
    IntegrityError,
    RegistryResponseError,
    UnsupportedArtifactError,
)

SDIST = "synthetic_pkg-1.0.tar.gz"
WHEEL = "synthetic_pkg-1.0-py3-none-any.whl"
COMPILED = "synthetic_pkg-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"


def serve(release, meta=PYPI_META, data=ARCHIVE):
    files = {PYPI_FILES + name: data for name in (SDIST, WHEEL, COMPILED)}
    return FakeRegistry({meta: release} | files)


def fetch(registry, tmp_path, version="1.0", name="synthetic-pkg", limits=None):
    ref = make_ref(ecosystem="pypi", name=name, version=version)
    with registry.client() as client:
        return PypiAdapter(client, limits or Limits()).fetch(ref, tmp_path / "artifact")


def test_prefers_source_distribution(tmp_path):
    release = pypi_release(pypi_file(WHEEL, "bdist_wheel"), pypi_file(SDIST))
    artifact = fetch(serve(release), tmp_path)
    assert (artifact.kind, artifact.filename) == ("pypi_sdist", SDIST)
    assert artifact.path.read_bytes() == ARCHIVE


def test_falls_back_to_a_pure_python_wheel(tmp_path):
    release = pypi_release(pypi_file(COMPILED, "bdist_wheel"), pypi_file(WHEEL, "bdist_wheel"))
    artifact = fetch(serve(release), tmp_path)
    assert (artifact.kind, artifact.filename) == ("pypi_wheel", WHEEL)


def test_compiled_only_packages_are_unsupported(tmp_path):
    registry = serve(pypi_release(pypi_file(COMPILED, "bdist_wheel")))
    with pytest.raises(UnsupportedArtifactError, match="only: bdist_wheel"):
        fetch(registry, tmp_path)
    assert registry.requested == [PYPI_META]


def test_release_without_files_is_explained(tmp_path):
    with pytest.raises(UnsupportedArtifactError, match="no files"):
        fetch(serve(pypi_release()), tmp_path)


def test_equivalent_version_spelling_keeps_both(tmp_path):
    meta = "https://pypi.org/pypi/synthetic-pkg/1.0.0/json"
    artifact = fetch(serve(pypi_release(pypi_file(SDIST)), meta), tmp_path, version="1.0.0")
    assert (artifact.ref.version, artifact.metadata.resolved_version) == ("1.0.0", "1.0")


def test_name_is_normalised_for_the_request(tmp_path):
    artifact = fetch(serve(pypi_release(pypi_file(SDIST))), tmp_path, name="Synthetic.Pkg")
    assert artifact.ref.name == "Synthetic.Pkg"


@pytest.mark.parametrize("info", [{"version": "1.1"}, {"name": "other"}, {"version": "junk"}])
def test_substituted_package_is_refused(info, tmp_path):
    with pytest.raises(RegistryResponseError, match="different package"):
        fetch(serve(pypi_release(pypi_file(SDIST), **info)), tmp_path)


def test_tampered_download_is_refused(tmp_path):
    with pytest.raises(IntegrityError):
        fetch(serve(pypi_release(pypi_file(SDIST)), data=b"tampered"), tmp_path)


def test_oversized_file_is_refused_before_download(tmp_path):
    registry = serve(pypi_release(pypi_file(SDIST, size=11)))
    with pytest.raises(ArtifactTooLargeError):
        fetch(registry, tmp_path, limits=Limits(max_archive_bytes=10))
    assert registry.requested == [PYPI_META]


def test_yanked_release_is_flagged(tmp_path):
    release = pypi_release(pypi_file(SDIST), yanked=True, yanked_reason="broken build")
    assert fetch(serve(release), tmp_path).metadata.withdrawn_reason == "broken build"
