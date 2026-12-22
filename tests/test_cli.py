import pytest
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


@pytest.mark.parametrize("args", [["demo"], ["inspect", *SCAN[1:], "7.0.0"]])
def test_unfinished_commands_fail_loudly(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "not implemented yet" in result.output
