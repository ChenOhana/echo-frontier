import pytest
from archives import member, tgz
from factories import make_candidate, make_ref
from registry import NPM_FILE, NPM_META, FakeRegistry, npm_manifest

from echo_frontier.config import Limits
from echo_frontier.discovery.answer import CandidateAnswer
from echo_frontier.errors import UnsafeArchiveError
from echo_frontier.llm import Completion
from echo_frontier.orchestrator import load_source, open_package, scan_package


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


def test_both_models_see_the_readme(workspace):
    class Model:
        def __init__(self, name, **answer):
            self.name, self.answer, self.prompts = name, answer, []

        def complete(self, system, user, schema):
            self.prompts.append(user)
            chunk = user.partition("=== CHUNK ")[2].split(" ")[0]
            for claim in self.answer.get("candidates", []):
                claim["evidence"][0]["chunk_id"] = chunk
            return Completion(schema(**self.answer), self.name)

    sink = dict(role="sink", cited_start=1, cited_end=1, quote="exec(cmd)", explanation="")
    claim = make_candidate().model_dump(include=set(CandidateAnswer.model_fields)) | {
        "model_reported_confidence": 1,
        "evidence": [sink],
    }
    finder = Model("finder", candidates=[claim], dismissed=[])
    reviewer = Model(
        "reviewer", verdict="retain", rationale="r", data_flow_exists="yes", impact_plausible="yes",
        input_attacker_controlled="yes", effective_controls_exist="no", cited_control=None,
        suggested_severity=None, missing_evidence=[],
    )  # fmt: skip
    data = tgz(member("package/a.js", b"exec(cmd)\n"), member("package/README.md", b"Trusted input only"))
    scan_package(make_ref(), Limits(), finder, reviewer, client=client_for(data))
    for model in (finder, reviewer):
        assert "readme 1| Trusted input only" in model.prompts[0]
