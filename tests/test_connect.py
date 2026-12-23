import stat

import pytest
from live import LiveModel
from typer.testing import CliRunner

from echo_frontier.cli import app
from echo_frontier.config import LLMSettings, Provider
from echo_frontier.connect import _save

runner = CliRunner()
COMMANDS = [
    ["demo"],
    ["check-model"],
    ["inspect", "-e", "npm", "-p", "is-number", "-v", "7.0.0"],
    ["scan", "-e", "npm", "-p", "is-number", "-v", "7.0.0"],
]


@pytest.fixture
def terminal(monkeypatch):
    """Pretend that a person sits at the terminal, so that the tool may ask."""
    monkeypatch.setattr("echo_frontier.connect._can_ask", lambda: True)


@pytest.fixture
def subscription(settings, monkeypatch):
    if settings.llm_provider is not Provider.CLAUDE:
        pytest.skip("tests the Claude subscription, but an API key is configured")
    monkeypatch.setattr(
        "echo_frontier.connect.create_provider", lambda _, model: LiveModel(settings, model)
    )
    return settings


@pytest.mark.parametrize("command", COMMANDS, ids=lambda command: command[0])
def test_no_command_runs_without_a_model(command, tmp_path):
    result = runner.invoke(app, command)
    assert result.exit_code == 2
    assert "No model is connected" in result.output
    for way in ("echo-frontier setup", "Claude subscription", "API key"):
        assert way in result.output
    assert list(tmp_path.iterdir()) == []


def test_help_and_version_need_no_model():
    assert runner.invoke(app, ["--help"]).exit_code == 0
    assert runner.invoke(app, ["version"]).exit_code == 0


def test_a_subscription_is_tested_saved_and_used_right_away(terminal, subscription, tmp_path):
    models = f"{subscription.model}\n{subscription.review_model}\n"
    result = runner.invoke(app, ["demo"], input=f"3\n1\n{models}")
    assert result.exit_code == 0, result.output
    assert result.output.count("Choose 1 or 2") == 2  # 3 is not a choice
    assert f"Discovery: {subscription.model} works" in result.output
    assert "LOOK AT FIRST" in result.output  # the command goes on
    assert LLMSettings().llm_provider is Provider.CLAUDE
    assert LLMSettings().model == subscription.model
    assert stat.S_IMODE((tmp_path / ".env").stat().st_mode) == 0o600
    assert "Choose 1 or 2" not in runner.invoke(app, ["demo"]).output


def test_a_choice_that_does_not_work_is_not_saved(terminal, monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_MAX_RETRIES", "0")
    nobody_listens = "http://localhost:9/v1"
    result = runner.invoke(app, ["setup"], input=f"2\n{nobody_listens}\ninvented-key\nmodel-a\n\n")
    assert result.exit_code == 1
    assert "Nothing was saved" in result.output
    assert "invented-key" not in result.output
    assert not (tmp_path / ".env").exists()


def test_an_unsafe_address_is_refused(terminal, tmp_path):
    result = runner.invoke(app, ["setup"], input="2\nhttp://example.com/v1\nkey\nmodel-a\n\n")
    assert result.exit_code == 2
    assert "must use https" in result.output
    assert not (tmp_path / ".env").exists()


def test_saving_keeps_other_lines_and_odd_characters(tmp_path):
    (tmp_path / ".env").write_text("# my notes\nLLM_CONCURRENCY=2\nLLM_PROVIDER=claude\n")
    key = "a#b $c'd\"e\\f=g"
    _save({"LLM_PROVIDER": "openai", "OPENAI_API_KEY": key, "OPENAI_REVIEW_MODEL": ""})
    settings = LLMSettings()
    assert settings.openai_api_key.get_secret_value() == key
    assert (settings.llm_provider, settings.llm_concurrency) == ("openai", 2)
    assert settings.openai_review_model is None
    assert "# my notes" in (tmp_path / ".env").read_text()
