import json
import subprocess
from pathlib import Path

import pytest
from pydantic import BaseModel

from echo_frontier.errors import ModelAccessError, ModelOutputError, ModelUnavailableError
from echo_frontier.llm.claude_cli import ClaudeCliProvider

# Event shapes copied from Claude Code 2.1.356.
INIT = {
    "type": "system",
    "subtype": "init",
    "tools": ["StructuredOutput"],
    "mcp_servers": [],
    "apiKeySource": "none",
}
RESULT = {
    "type": "result",
    "subtype": "success",
    "is_error": False,
    "structured_output": {"value": 1},
    "modelUsage": {"claude-opus-5-6": {}},
}


class Answer(BaseModel):
    value: int


def output(*events, stderr=""):
    lines = "\n".join(json.dumps(e) for e in events)
    return subprocess.CompletedProcess([], 0, stdout=lines, stderr=stderr)


def failed(text="", status=None, subtype="success"):
    error = {"is_error": True, "result": text, "api_error_status": status, "subtype": subtype}
    return output(INIT, RESULT | error)


class Cli:
    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def ask(self):
        provider = ClaudeCliProvider(
            "opus", "claude", timeout=5, retries=2, run=self._run, sleep=lambda _: None
        )
        return provider.complete("system text", "user text", Answer)

    def _run(self, arguments, **options):
        options["files"] = list(Path(options["cwd"]).iterdir())
        self.calls.append((arguments, options))
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, Exception):
            raise result
        return result


def test_returns_the_answer_and_the_real_model():
    completion = Cli(output(INIT, RESULT)).ask()
    assert (completion.value.value, completion.model) == (1, "claude-opus-5-6")


def test_runs_locked_down_in_an_empty_directory():
    cli = Cli(output(INIT, RESULT))
    cli.ask()
    arguments, options = cli.calls[0]
    for flag in ("--tools=", "--setting-sources=", "--strict-mcp-config", "--safe-mode", "--restricted"):
        assert flag in arguments
    assert options["files"] == []
    assert not Path(options["cwd"]).exists()


def test_prompt_is_passed_on_stdin():
    cli = Cli(output(INIT, RESULT))
    cli.ask()
    arguments, options = cli.calls[0]
    assert options["input"] == "user text"
    assert not any("user text" in argument for argument in arguments)


def test_api_keys_never_replace_the_subscription(monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "OPENAI_API_KEY"):
        monkeypatch.setenv(name, "secret")
    cli = Cli(output(INIT, RESULT))
    cli.ask()
    environment = cli.calls[0][1]["env"]
    assert "secret" not in environment.values()
    assert "HOME" in environment


@pytest.mark.parametrize(
    "setup",
    [
        INIT | {"tools": ["StructuredOutput", "Bash"]},
        INIT | {"mcp_servers": [{"name": "files"}]},
        INIT | {"apiKeySource": "ANTHROPIC_API_KEY"},
        {"type": "system", "subtype": "init"},
    ],
)
def test_answers_from_an_unlocked_session_are_refused(setup):
    cli = Cli(output(setup, RESULT))
    with pytest.raises(ModelAccessError):
        cli.ask()
    assert len(cli.calls) == 1


def test_missing_setup_event_is_refused():
    with pytest.raises(ModelAccessError, match="Could not confirm"):
        Cli(output(RESULT)).ask()


@pytest.mark.parametrize(
    ("result", "hint"),
    [
        (failed("Not logged in · Please run /login"), "/login"),
        (failed("Login expired · Please run /login"), "/login"),
        (failed("Invalid API key", 401), "/login"),
        (failed("issue with the selected model", 404), "CLAUDE_MODEL"),
        (failed("Request rejected", 429), "limit"),
        (failed("You've hit your session limit"), "limit"),
        (output(stderr="error: unknown option '--safe-mode'"), "claude update"),
        (FileNotFoundError(), "CLAUDE_CLI"),
    ],
)
def test_setup_problems_are_explained_and_not_retried(result, hint):
    cli = Cli(result)
    with pytest.raises(ModelAccessError, match=hint):
        cli.ask()
    assert len(cli.calls) == 1


@pytest.mark.parametrize(
    ("result", "error"),
    [
        (subprocess.TimeoutExpired("claude", 5), ModelUnavailableError),
        (failed("Overloaded", 529), ModelUnavailableError),
        (output(), ModelUnavailableError),
        (output(INIT, RESULT | {"structured_output": {"value": "x"}}), ModelOutputError),
        (output(INIT, RESULT | {"structured_output": None}), ModelOutputError),
        (failed(subtype="error_max_structured_output_retries"), ModelOutputError),
    ],
)
def test_other_failures_get_bounded_retries(result, error):
    cli = Cli(result)
    with pytest.raises(error):
        cli.ask()
    assert len(cli.calls) == 3


def test_an_interrupted_request_is_not_sent_again():
    text = {"type": "text", "text": "[Request interrupted by user]"}
    event = {"type": "user", "message": {"role": "user", "content": [text]}}
    stopped = RESULT | {"is_error": True, "structured_output": None}
    killed = subprocess.CompletedProcess([], -2, stdout="", stderr="")
    for result in (output(INIT, event, stopped), killed):
        cli = Cli(result)
        with pytest.raises(ModelAccessError, match="Stopped"):
            cli.ask()
        assert len(cli.calls) == 1
