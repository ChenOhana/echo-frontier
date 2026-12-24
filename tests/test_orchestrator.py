import pytest
from archives import member, tgz
from factories import make_ref
from registry import NPM_FILE, NPM_META, OSV, FakeRegistry, npm_manifest

from echo_frontier.config import Limits
from echo_frontier.errors import ModelAccessError, ModelUnavailableError, UnsafeArchiveError
from echo_frontier.models.source import CoverageStatus, SkipReason
from echo_frontier.orchestrator import load_source, open_package, scan_package


def client_for(data, osv=None):
    answers = {NPM_META: npm_manifest(data), NPM_FILE: data, OSV: osv or {}}
    return FakeRegistry(answers).client()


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


FILES = {
    "a": """\
const { exec } = require("child_process");
/** Compress the folder whose name the website visitor typed. */
exports.compress = (name, done) => exec("tar -czf out.tgz uploads/" + name, done);
""",
    "b": """\
const fs = require("fs");
/** Return a document from the public folder. `name` comes from the URL. */
exports.read = (name) => fs.readFileSync("/srv/public/" + name);
""",
    "c": """\
/** Fill in a text. The website visitor writes the template. */
exports.fill = (template, data) => new Function("data", "return `" + template + "`")(data);
""",
}


def scan(finder, reviewer, osv=None, **options):
    """Scan a small package with obvious problems, one file in each request."""
    files = [member(f"package/{name}.js", text.encode()) for name, text in FILES.items()]
    data = tgz(*files, member("package/README.md", b"Helpers for a public website."))
    limits = Limits(max_request_chars=1)
    return scan_package(make_ref(), limits, finder, reviewer, client=client_for(data, osv), **options)


@pytest.fixture(scope="module")
def full(finder, reviewer):
    """The complete scan that the damaged ones are compared with."""
    models = finder(), reviewer()
    return scan(*models, concurrency=4), *models


def files_of(findings):
    return {finding.candidate.evidence[0].path for finding in findings}


def titles(findings):
    return {finding.candidate.title for finding in findings}


def test_a_real_scan_finds_reviews_ranks_and_drafts(full):
    report, _, _ = full
    assert report.metadata.mode == "live"
    assert report.metadata.errors == ()
    assert report.coverage.status is CoverageStatus.COMPLETE
    kept = report.actionable + report.watchlist
    assert files_of(kept) == {"a.js", "b.js", "c.js"}
    assert all(finding.review and finding.advisory for finding in kept)
    assert not set(report.metadata.discovery_models) & set(report.metadata.review_models)


def test_both_models_see_the_readme(full):
    for model in full[1:]:
        assert model.prompts
        for prompt in model.prompts:
            assert "readme 1| Helpers for a public website." in prompt


def test_one_failed_request_costs_only_its_file(full, finder, reviewer):
    report = scan(finder(failures={2: ModelUnavailableError("too slow")}), reviewer())
    assert report.coverage.status is CoverageStatus.PARTIAL
    (skipped,) = report.coverage.skipped[-1:]
    assert skipped.reason is SkipReason.MODEL_FAILURE
    assert report.metadata.errors == ("1 chunks not analysed: too slow",)
    others = [f for f in full[0].findings if files_of([f]) != {skipped.path}]
    assert titles(report.findings) == titles(others)


def test_findings_survive_when_the_limit_runs_out_during_discovery(full, finder, reviewer):
    model = finder(failures={2: ModelAccessError("limit used up")})
    report = scan(model, reviewer())
    assert len(model.prompts) == 2  # the third is never sent
    assert report.coverage.chunks_analyzed == 1
    assert len(files_of(report.actionable + report.watchlist)) == 1


def test_findings_survive_when_the_limit_runs_out_during_review(full, finder, reviewer):
    report = scan(finder(), reviewer(failures={2: ModelAccessError("limit used up")}))
    assert report.coverage.status is CoverageStatus.COMPLETE
    assert titles(report.findings) == titles(full[0].findings)
    waiting = [f for f in report.findings if not f.review and not f.status.is_removed]
    assert len([f for f in report.findings if f.review]) == 1
    assert len(report.metadata.errors) == len(waiting) >= 2
    assert all(finding.advisory for finding in waiting)


def test_progress_is_told_step_by_step(full, finder, reviewer):
    lines = []
    scan(finder(), reviewer(), tell=lines.append)
    assert lines[0] == "Downloading the package"
    assert lines[1] == "Looking up published advisories"
    assert lines[2] == "Reading the code: 1 of 3 requests done"
    assert lines[4] == "Reading the code: 3 of 3 requests done"
    total = len(full[2].prompts)
    assert lines[-1] == f"Challenging the claims: {total} of {total} requests done"


def test_a_known_type_of_problem_is_not_called_a_possible_zero_day(full, finder, reviewer):
    vulnerability = {"id": "GHSA-1", "database_specific": {"cwe_ids": ["CWE-78"]}}
    report = scan(finder(), reviewer(), {"vulns": [vulnerability]})
    assert len(report.published) == 1
    before = {f.candidate.title: f for f in full[0].findings}
    matches = [f for f in report.findings if f.maybe_published_as]
    assert matches
    for finding in report.findings:
        same = before[finding.candidate.title]
        assert same.maybe_published_as == ()
        assert finding.prioritization == same.prioritization  # a hint never changes the rank
        if finding.maybe_published_as:
            assert finding.candidate.family == "command_injection"
            assert finding.status != "POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED"
        else:
            assert finding.status == same.status


def test_a_scan_survives_a_failed_lookup(full, finder, reviewer):
    report = scan(finder(), reviewer(), 500)
    assert report.published is None
    assert "could not be looked up" in report.metadata.errors[-1]
    assert [f.status for f in report.findings] == [f.status for f in full[0].findings]


def test_nothing_more_is_sent_after_an_interruption(finder, workspace):
    model = finder(failures={1: KeyboardInterrupt()})
    with pytest.raises(KeyboardInterrupt):
        scan(model, None)
    assert len(model.prompts) == 1
    assert list(workspace.iterdir()) == []
