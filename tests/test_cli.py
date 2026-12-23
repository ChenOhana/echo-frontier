import json
from tarfile import SYMTYPE

import pytest
from archives import member, tgz
from registry import NPM_FILE, NPM_META, FakeRegistry, npm_manifest
from typer.testing import CliRunner

from echo_frontier.cli import app
from echo_frontier.errors import ModelAccessError
from echo_frontier.llm import Completion
from echo_frontier.reporting import check_folder

runner = CliRunner()
SCAN = ["scan", "--ecosystem", "npm", "--package", "is-number", "--version"]


def test_help_lists_every_command():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "inspect", "demo", "version"):
        assert command in result.output


def test_scan_rejects_a_tag_before_asking_for_a_key():
    result = runner.invoke(app, [*SCAN, "latest"])
    assert result.exit_code == 2
    assert "not an exact npm version" in result.output


def test_scan_names_missing_configuration():
    result = runner.invoke(app, [*SCAN, "7.0.0"])
    assert result.exit_code == 2
    assert "OPENAI_API_KEY" in result.output


def test_scan_explains_an_invalid_reviewer(monkeypatch):
    monkeypatch.setenv("OPENAI_MODEL", "model-a")
    monkeypatch.setenv("OPENAI_REVIEW_MODEL", "model-a")
    result = runner.invoke(app, [*SCAN, "7.0.0"])
    assert result.exit_code == 2
    assert "not independent review" in result.output


@pytest.fixture
def served(monkeypatch):
    """Point the CLI at a fake registry. Call it with the archive and manifest changes."""

    def serve(data, **manifest):
        registry = FakeRegistry({NPM_META: npm_manifest(data, **manifest), NPM_FILE: data})
        monkeypatch.setattr("echo_frontier.orchestrator.RegistryClient", registry.client)

    return serve


INSPECT = ["inspect", "-e", "npm", "-p", "synthetic-pkg", "-v", "1.0.0"]


def test_inspect_describes_the_package(served):
    risky = b"require('child_process').exec(cmd)\n"
    served(tgz(member("package/a.js", risky), member("package/l", type=SYMTYPE, linkname="/")))
    result = runner.invoke(app, INSPECT)
    assert result.exit_code == 0
    for text in (
        "matches (sha512)",
        "1 of 1 readable source files (2 files in the package)",
        "1 more files, not counted above",
        "partial",
        "1 link or special",
        "a.js:1-1 (process execution)",
    ):
        assert text in result.output


def test_inspect_shows_a_short_reading_order_without_a_count(served):
    served(tgz(*(member(f"package/{n}.js", b"x(%d)\n" % n) for n in range(8))))
    output = runner.invoke(app, INSPECT).output
    assert "Reading order, by priority\n" in output
    assert "7.js:1-1 (no signals)" in output


def test_inspect_says_when_the_reading_order_is_cut_off(served):
    served(tgz(*(member(f"package/{n}.js", b"x(%d)\n" % n) for n in range(9))))
    output = runner.invoke(app, INSPECT).output
    assert "Reading order, by priority (first 8 of 9)\n" in output
    assert "7.js:1-1" in output
    assert "8.js:1-1" not in output


@pytest.mark.parametrize(
    ("manifest", "reason"),
    [
        (b'{"name": "x"}\n', "configuration, always included"),
        (b'{"scripts": {"postinstall": "node a.js"}}\n', "install script"),
    ],
)
def test_inspect_explains_why_a_manifest_is_listed(served, manifest, reason):
    served(tgz(member("package/package.json", manifest), member("package/a.js", b"x()\n")))
    output = runner.invoke(app, INSPECT).output
    assert f"package.json:1-1 ({reason})" in output
    assert "a.js:1-1 (no signals)" in output


def test_inspect_limits_can_be_changed(served):
    served(tgz(member("package/a.js", b"x()\n"), member("package/b.js", b"y()\n")))
    assert "1 of 2 readable source files" in runner.invoke(app, [*INSPECT, "--max-files", "1"]).output


def test_inspect_does_not_present_an_unreadable_package_as_safe(served):
    served(tgz(member("package/a.min.js", b"x()\n")))
    output = runner.invoke(app, INSPECT).output
    assert "inconclusive" in output
    assert "nothing about the package's safety" in output


def test_inspect_does_not_print_control_characters(served):
    served(tgz(member("package/a.js", b"x")), deprecated="\x1b[2Jgone")
    assert "\x1b" not in runner.invoke(app, INSPECT).output


def test_inspect_explains_a_hostile_archive(served):
    served(tgz(member("../evil", b"x")))
    result = runner.invoke(app, INSPECT)
    assert result.exit_code == 1
    assert "outside the package" in result.output


def test_demo_labels_its_output():
    result = runner.invoke(app, ["demo"])
    assert result.exit_code == 0
    for text in ("SYNTHETIC SAMPLE", "LOOK AT FIRST, UNVERIFIED (2)", "lib/backup.js:7", "REMOVED (3)", "CONFIDENTIAL"):
        assert text in result.output


SEEN = dict(chunk_id="?", line=1, operation="exec(cmd)", reason="the caller passes a command")


@pytest.fixture
def scanned(served, monkeypatch):
    """Scan a one-file package with a model that gives `reply`, or raises it."""

    def scan(reply):
        class Fake:
            def complete(self, system, user, schema):
                if isinstance(reply, BaseException):
                    raise reply
                return Completion(schema(candidates=reply, dismissed=[SEEN]), "real-model")

        served(tgz(member("package/a.js", b"exec(cmd)\n")))
        monkeypatch.setenv("LLM_PROVIDER", "claude")
        monkeypatch.setenv("CLAUDE_MODEL", "opus")
        monkeypatch.setattr("echo_frontier.cli.create_provider", lambda *_: Fake())
        return runner.invoke(app, ["scan", *INSPECT[1:]])

    return scan


def test_scan_without_candidates_does_not_claim_safety(scanned):
    result = scanned([])
    assert result.exit_code == 0
    assert "real-model" in result.output
    assert "does not mean the package is safe" in result.output
    assert "Why not: the caller passes a command" in result.output


def test_scan_saves_a_live_report(scanned, tmp_path):
    result = scanned([])
    (folder,) = (tmp_path / "reports/scans").iterdir()
    report = json.loads((folder / "report.json").read_text())
    assert report["metadata"]["mode"] == "live"
    assert report["metadata"]["discovery_models"] == ["real-model"]
    assert folder.name in result.output
    assert "SYNTHETIC" not in (folder / "researcher-report.html").read_text()
    assert not (folder / "customer-advisory.html").exists()
    assert "not created, because no finding is strong enough" in result.output


def test_the_result_is_printed_even_if_it_cannot_be_saved(tmp_path):
    (tmp_path / "file").write_text("")
    result = runner.invoke(app, ["demo", "--output-dir", "file/reports"])
    assert result.exit_code == 1
    assert "LOOK AT FIRST" in result.output
    assert "could not be saved" in result.output


def test_an_unusable_folder_is_found_before_the_model_is_paid(scanned, monkeypatch, tmp_path):
    (tmp_path / "reports").write_text("")
    result = scanned(AssertionError("the model must not be called"))
    assert result.exit_code == 2
    assert "cannot write to reports/scans" in result.output


def test_a_read_only_folder_is_refused(tmp_path):
    check_folder(tmp_path / "new")
    (tmp_path / "locked").mkdir(mode=0o500)
    with pytest.raises(PermissionError):
        check_folder(tmp_path / "locked")


def test_an_interrupted_scan_says_that_nothing_was_saved(scanned, tmp_path):
    result = scanned(KeyboardInterrupt())
    assert result.exit_code == 130
    assert "nothing was saved" in result.output
    assert list((tmp_path / "reports/scans").iterdir()) == []


def test_scan_fails_when_the_model_never_answered(scanned, tmp_path):
    result = scanned(ModelAccessError("limit used up"))
    assert result.exit_code == 1
    (report,) = tmp_path.glob("reports/scans/*/researcher-report.html")
    assert "<b>Inconclusive.</b>" in report.read_text()
    assert "limit used up" in result.output
    assert "says nothing about the package" in result.output


@pytest.fixture
def claude_models(monkeypatch):
    """Configure the Claude provider, with a fake that answers as the given real models."""

    def configure(names, **settings):
        for key, value in settings.items():
            monkeypatch.setenv(key, value)

        class Fake:
            def __init__(self, model):
                self.model = model

            def complete(self, system, user, schema):
                return Completion(schema(answer=42), names[self.model])

        monkeypatch.setattr("echo_frontier.cli.create_provider", lambda _, model: Fake(model))

    monkeypatch.setenv("LLM_PROVIDER", "claude")
    return configure


def test_check_model_reports_what_answered(claude_models):
    claude_models({"opus": "claude-opus-5-6"}, CLAUDE_MODEL="opus")
    result = runner.invoke(app, ["check-model"])
    assert result.exit_code == 0
    assert "opus works (answered as claude-opus-5-6)" in result.output


def test_check_model_sees_through_aliases(claude_models):
    same = "claude-opus-5-6"
    claude_models({"opus": same, same: same}, CLAUDE_MODEL="opus", CLAUDE_REVIEW_MODEL=same)
    result = runner.invoke(app, ["check-model"])
    assert result.exit_code == 2
    assert "not independent" in result.output
