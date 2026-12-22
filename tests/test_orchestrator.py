import pytest
from archives import member, tgz
from factories import make_ref
from registry import NPM_FILE, NPM_META, FakeRegistry, npm_manifest

from echo_frontier.config import Limits
from echo_frontier.errors import UnsafeArchiveError
from echo_frontier.orchestrator import load_source, open_package


def client_for(data):
    return FakeRegistry({NPM_META: npm_manifest(data), NPM_FILE: data}).client()


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    return tmp_path


def test_files_exist_only_inside_the_context(workspace):
    client = client_for(tgz(member("package/a.js", b"x")))
    with open_package(make_ref(), Limits(), client) as (artifact, extracted):
        assert artifact.ref == extracted.ref == make_ref()
        assert (extracted.root / "a.js").read_bytes() == b"x"
    assert list(workspace.iterdir()) == []


def test_files_are_deleted_after_a_failure(workspace):
    with pytest.raises(UnsafeArchiveError):
        with open_package(make_ref(), Limits(), client_for(tgz(member("../evil", b"x")))):
            pass
    assert list(workspace.iterdir()) == []


def test_loaded_source_outlives_the_deleted_files(workspace):
    data = tgz(member("package/a.js", b"one()\ntwo()\n"), member("package/README.md", b"x"))
    _, inventory, source = load_source(make_ref(), Limits(), client_for(data))
    assert [c.text for c in source.chunks] == ["one()\ntwo()\n"]
    assert inventory.get("a.js").lines == ["one()", "two()"]
    assert source.files_in_package == 2
    assert list(workspace.iterdir()) == []
