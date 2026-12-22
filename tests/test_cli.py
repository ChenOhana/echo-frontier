from tarfile import SYMTYPE

import pytest
from archives import member, tgz
from registry import NPM_FILE, NPM_META, FakeRegistry, npm_manifest
from typer.testing import CliRunner

from echo_frontier.cli import app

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
    served(tgz(member("package/a.js", b"x"), member("package/l", type=SYMTYPE, linkname="/")))
    result = runner.invoke(app, INSPECT)
    assert result.exit_code == 0
    for text in ("matches (sha512)", "1 files", "l (link_or_special)", "No package code was run"):
        assert text in result.output


def test_inspect_does_not_print_control_characters(served):
    served(tgz(member("package/a.js", b"x")), deprecated="\x1b[2Jgone")
    assert "\x1b" not in runner.invoke(app, INSPECT).output


def test_inspect_explains_a_hostile_archive(served):
    served(tgz(member("../evil", b"x")))
    result = runner.invoke(app, INSPECT)
    assert result.exit_code == 1
    assert "outside the package" in result.output


def test_unfinished_demo_fails_loudly():
    result = runner.invoke(app, ["demo"])
    assert result.exit_code == 1
    assert "not implemented yet" in result.output
