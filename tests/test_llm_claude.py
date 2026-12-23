"""Runs the real Claude Code command. Faults are real where one can be caused on purpose.

The others (a used-up limit, an overloaded server) are made by editing the output of a
real run, because nobody can order them.
"""

import json
import signal
import subprocess
import time
from pathlib import Path

import pytest
from pydantic import BaseModel

from echo_frontier.config import Provider
from echo_frontier.errors import ConfigError, ModelAccessError, ModelOutputError, ModelUnavailableError
from echo_frontier.llm import check_login, claude_cli
from echo_frontier.llm.claude_cli import ClaudeCliProvider


class Answer(BaseModel):
    value: int


@pytest.fixture(scope="module", autouse=True)
def subscription(settings):
    if settings.llm_provider is not Provider.CLAUDE:
        pytest.skip("tests the Claude subscription, but an API key is configured")
    return settings


class Essay(BaseModel):
    text: str


class Recorder:
    """Runs the command and keeps what went in and out."""

    def __init__(self, run=subprocess.run):
        self.run, self.calls, self.waits = run, [], []

    def __call__(self, arguments, **options):
        files = list(Path(options["cwd"]).iterdir())
        done = self.run(arguments, **options)
        self.calls.append((arguments, options, files, done))
        return done


def ask(settings, recorder, model=None, command=None, timeout=120, retries=0, schema=Answer,
        question="What is 6 times 7?"):  # fmt: skip
    provider = ClaudeCliProvider(
        model or settings.review_model or settings.model, command or settings.claude_cli,
        timeout, retries, run=recorder, sleep=recorder.waits.append,
    )  # fmt: skip
    return provider.complete("You answer questions.", question, schema)


@pytest.fixture(scope="module")
def answered(subscription):
    """One real answer, asked while API keys lie around that would not work."""
    with pytest.MonkeyPatch.context() as patch:
        for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY"):
            patch.setenv(name, "invented-key")
        recorder = Recorder()
        return ask(subscription, recorder), *recorder.calls[0]


def test_returns_the_answer_and_the_real_model(answered):
    completion = answered[0]
    assert completion.value.value == 42
    assert completion.model.startswith("claude-")


def test_runs_locked_down_in_an_empty_directory(answered):
    _, arguments, options, files, done = answered
    for flag in ("--tools=", "--setting-sources=", "--strict-mcp-config", "--safe-mode", "--restricted"):
        assert flag in arguments
    assert files == []
    assert not Path(options["cwd"]).exists()
    setup = next(event for event in map(json.loads, done.stdout.splitlines()) if event.get("tools"))
    assert setup["tools"] == ["StructuredOutput"]
    assert setup["mcp_servers"] == []


def test_prompt_is_passed_on_stdin(answered):
    _, arguments, options, _, _ = answered
    assert options["input"] == "What is 6 times 7?"
    assert not any("6 times 7" in argument for argument in arguments)


def test_api_keys_never_replace_the_subscription(answered):
    options = answered[2]
    assert "invented-key" not in options["env"].values()
    assert "HOME" in options["env"]


def test_a_session_with_tools_is_refused(subscription, monkeypatch):
    unlocked = [flag for flag in claude_cli._LOCKDOWN if flag != "--tools="]
    monkeypatch.setattr(claude_cli, "_LOCKDOWN", (*unlocked, "--tools=Read"))
    with pytest.raises(ModelAccessError, match="tools or MCP servers"):
        ask(subscription, Recorder())


def test_a_missing_login_is_noticed_before_and_during_a_request(subscription, monkeypatch, tmp_path):
    check_login(subscription.claude_cli)
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME", "CLAUDE_CODE_OAUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError, match="claude auth login"):
        check_login(subscription.claude_cli)
    with pytest.raises(ModelAccessError, match="claude auth login"):
        ask(subscription, Recorder())


def test_an_unknown_model_is_explained_and_not_retried(subscription):
    recorder = Recorder()
    with pytest.raises(ModelAccessError, match="CLAUDE_MODEL"):
        ask(subscription, recorder, model="no-such-model", retries=2)
    assert len(recorder.calls) == 1


def test_a_version_without_a_safety_flag_is_refused(subscription, monkeypatch):
    monkeypatch.setattr(claude_cli, "_LOCKDOWN", (*claude_cli._LOCKDOWN, "--flag-of-the-future"))
    with pytest.raises(ModelAccessError, match="claude update"):
        ask(subscription, Recorder())


def test_a_missing_command_is_explained(subscription):
    with pytest.raises(ConfigError, match="CLAUDE_CLI"):
        check_login("no-such-command")
    with pytest.raises(ModelAccessError, match="CLAUDE_CLI"):
        ask(subscription, Recorder(), command="no-such-command")


def test_another_program_is_not_taken_for_claude(subscription):
    with pytest.raises(ConfigError, match="claude update"):
        check_login("true")


def test_a_slow_answer_gets_bounded_retries(subscription):
    recorder = Recorder()
    with pytest.raises(ModelUnavailableError, match="did not answer within"):
        ask(subscription, recorder, timeout=0.2, retries=2)
    assert recorder.waits == [1, 2]


def test_an_interrupted_request_is_not_sent_again(subscription):
    def interrupted(arguments, *, input, timeout, capture_output, **options):
        pipes = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.PIPE)
        with subprocess.Popen(arguments, **pipes, **options) as process:
            process.stdin.write(input)
            process.stdin.close()
            process.stdin = None
            time.sleep(3)  # it is writing by now
            process.send_signal(signal.SIGINT)
            out, err = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(arguments, process.returncode, out, err)

    recorder = Recorder(interrupted)
    with pytest.raises(ModelAccessError, match="Stopped"):
        ask(subscription, recorder, retries=2, schema=Essay, question="Write 2000 words about rivers.")
    assert len(recorder.calls) == 1


def edited(answered, setup=None, result=None):
    """The output of the real run, with some fields of its first and last event replaced."""
    done = answered[4]
    events = [json.loads(line) for line in done.stdout.splitlines()]
    for event in events:
        if event.get("subtype") == "init":
            event |= setup or {}
        if event.get("type") == "result":
            event |= result or {}
    lines = "\n".join(map(json.dumps, events))
    return Recorder(lambda *_, **__: subprocess.CompletedProcess([], 0, lines, ""))


@pytest.mark.parametrize(
    "setup",
    [
        {"mcp_servers": [{"name": "files"}]},
        {"apiKeySource": "ANTHROPIC_API_KEY"},
        {"tools": None},
        {"subtype": "renamed"},
    ],
)
def test_an_answer_without_proof_of_the_lockdown_is_refused(subscription, answered, setup):
    recorder = edited(answered, setup=setup)
    with pytest.raises(ModelAccessError):
        ask(subscription, recorder, retries=2)
    assert recorder.waits == []


@pytest.mark.parametrize(
    ("result", "error", "hint"),
    [
        (dict(result="Login expired · Please run /login"), ModelAccessError, "claude auth login"),
        (dict(result="Invalid API key", api_error_status=401), ModelAccessError, "claude auth login"),
        (dict(result="Request rejected", api_error_status=429), ModelAccessError, "limit"),
        (dict(result="You've hit your session limit"), ModelAccessError, "limit"),
        (dict(result="Overloaded", api_error_status=529), ModelUnavailableError, "529"),
        (dict(subtype="error_max_structured_output_retries"), ModelOutputError, "format"),
    ],
)
def test_problems_that_cannot_be_caused_on_purpose_are_explained(
    subscription, answered, result, error, hint
):
    recorder = edited(answered, result={"is_error": True, "structured_output": None} | result)
    with pytest.raises(error, match=hint):
        ask(subscription, recorder, retries=2)
    assert len(recorder.calls) == (1 if error is ModelAccessError else 3)


@pytest.mark.parametrize("damage", [{"value": "x"}, None])
def test_a_damaged_answer_is_refused(subscription, answered, damage):
    recorder = edited(answered, result={"structured_output": damage})
    with pytest.raises(ModelOutputError):
        ask(subscription, recorder, retries=2)
    assert len(recorder.calls) == 3
