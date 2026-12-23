import re

import pytest
from archives import member, tgz
from factories import make_candidate, make_ref
from registry import NPM_FILE, NPM_META, FakeRegistry, npm_manifest

from echo_frontier.config import Limits
from echo_frontier.discovery.answer import CandidateAnswer
from echo_frontier.errors import ModelAccessError, ModelUnavailableError, UnsafeArchiveError
from echo_frontier.llm import Completion
from echo_frontier.models.source import CoverageStatus, SkipReason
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


class Scripted:
    """Reports `exec(cmd)` in every file it sees. Raises instead when told to, by request number."""

    def __init__(self, name, failures=None):
        self.name, self.failures, self.requests = name, failures or {}, 0

    def complete(self, system, user, schema):
        self.requests += 1
        if error := self.failures.get(self.requests):
            raise error
        if "verdict" in schema.model_fields:
            answer = dict(
                verdict="retain", rationale="r", data_flow_exists="yes", impact_plausible="yes",
                input_attacker_controlled="yes", effective_controls_exist="no", cited_control=None,
                suggested_severity=None, missing_evidence=[],
            )  # fmt: skip
            return Completion(schema(**answer), self.name)
        claim = make_candidate().model_dump(include=set(CandidateAnswer.model_fields))
        quote = dict(cited_start=1, cited_end=1, quote="exec(cmd)", explanation="")
        found = [
            claim
            | {"model_reported_confidence": 1}
            | {"evidence": [quote | {"role": role, "chunk_id": chunk} for role in ("source", "sink")]}
            for chunk in re.findall("=== CHUNK (\\S+)", user)
        ]
        return Completion(schema(candidates=found, dismissed=[]), self.name)


def scan(finder, reviewer, **options):
    files = [
        member(f"package/{name}.js", f"exec(cmd)\n{name}()\n".encode() + b"x()\n" * 30)
        for name in "abc"
    ]
    limits = Limits(max_request_chars=200)  # one file in each request
    return scan_package(make_ref(), limits, finder, reviewer, client=client_for(tgz(*files)), **options)


def test_one_failed_request_costs_only_its_file():
    report = scan(Scripted("one", {2: ModelUnavailableError("too slow")}), Scripted("two"))
    assert report.coverage.status is CoverageStatus.PARTIAL
    assert [s.reason for s in report.coverage.skipped] == [SkipReason.MODEL_FAILURE]
    assert report.metadata.errors == ("1 chunks not analysed: too slow",)
    assert len(report.actionable) == 2
    assert all(finding.review for finding in report.actionable)


def test_findings_survive_when_the_limit_runs_out_during_discovery():
    finder, reviewer = Scripted("one", {2: ModelAccessError("limit used up")}), Scripted("two")
    report = scan(finder, reviewer)
    assert finder.requests == 2  # the third is never sent
    assert report.coverage.chunks_analyzed == 1
    assert len(report.actionable) == 1


def test_findings_survive_when_the_limit_runs_out_during_review():
    report = scan(Scripted("one"), Scripted("two", {2: ModelAccessError("limit used up")}))
    assert report.coverage.status is CoverageStatus.COMPLETE
    assert len(report.actionable) == 3
    reviewed = [f for f in report.actionable if f.review]
    assert reviewed == [report.actionable[0]]  # a challenged claim ranks above the others
    assert all(f.advisory for f in report.actionable)
    assert len(report.metadata.errors) == 2


def test_progress_is_told_step_by_step():
    lines = []
    scan(Scripted("one"), Scripted("two"), tell=lines.append)
    assert lines[0] == "Downloading the package"
    assert lines[1] == "Reading the code: 1 of 3 requests done"
    assert lines[3] == "Reading the code: 3 of 3 requests done"
    assert lines[-1] == "Challenging the claims: 3 of 3 requests done"


def test_nothing_more_is_sent_after_an_interruption(workspace):
    finder = Scripted("one", {1: KeyboardInterrupt()})
    with pytest.raises(KeyboardInterrupt):
        scan(finder, None)
    assert finder.requests == 1
    assert list(workspace.iterdir()) == []
