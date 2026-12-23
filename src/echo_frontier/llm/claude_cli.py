"""Answers through the Claude Code CLI, using the login the user already has.

The CLI is an agent. We send it source code from packages we do not trust, so it
runs with no tools, no project files, no user settings and an empty directory. A
prompt injection can then only change the answer, which is validated like any other.
"""

import json
import os
import signal
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any

from ..errors import ConfigError, ModelAccessError, ModelError, ModelOutputError, ModelUnavailableError
from .base import Completion, Sleep, T, parse_answer, real_sleep, with_retries

_LOCKDOWN = (
    "--safe-mode",
    "--restricted",
    "--strict-mcp-config",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--no-chrome",
    "--permission-mode=dontAsk",
    "--tools=",
    "--setting-sources=",
)
# How the CLI returns structured output. It cannot do anything else.
_ALLOWED_TOOLS = {"StructuredOutput"}

# Everything else is dropped. In particular ANTHROPIC_API_KEY, which the CLI would
# use instead of the subscription, so the user would be billed without knowing.
_PASSED_ENV = (
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "TMPDIR", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
)  # fmt: skip

_NOT_FOUND = "Could not find the Claude Code CLI ({!r}). Install it, or set CLAUDE_CLI to its path."
_NOT_LOGGED_IN = "Claude Code is not logged in. Run `claude auth login`."

Run = Callable[..., "subprocess.CompletedProcess[str]"]


def check_login(command: str) -> None:
    """Ask the CLI whether it is logged in. This sends nothing to a model."""
    try:
        done = subprocess.run(
            [command, "auth", "status"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            env=_environment(),
        )
        is_logged_in = json.loads(done.stdout)["loggedIn"]
    except FileNotFoundError as error:
        raise ConfigError(_NOT_FOUND.format(command)) from error
    except (subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as error:
        raise ConfigError("Could not read the login of Claude Code. Run `claude update`.") from error
    if not is_logged_in:
        raise ConfigError(_NOT_LOGGED_IN)


def _environment() -> dict[str, str]:
    return {name: os.environ[name] for name in _PASSED_ENV if name in os.environ}


class ClaudeCliProvider:
    def __init__(
        self,
        model: str,
        command: str,
        timeout: float,
        retries: int,
        run: Run = subprocess.run,
        sleep: Sleep = real_sleep,
    ) -> None:
        self._model = model
        self._command = command
        self._timeout = timeout
        self._retries = retries
        self._run = run
        self._sleep = sleep

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        return with_retries(lambda: self._ask(system, user, schema), self._retries, self._sleep)

    def _ask(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        arguments = [
            self._command,
            "--print",
            *_LOCKDOWN,
            "--output-format=stream-json",
            "--verbose",  # required by stream-json, which reports the available tools
            f"--model={self._model}",
            f"--system-prompt={system}",
            f"--json-schema={json.dumps(schema.model_json_schema())}",
        ]
        try:
            with tempfile.TemporaryDirectory(prefix="echo-frontier-llm-") as empty:
                done = self._run(
                    arguments,
                    input=user,  # not an argument, which other users could see in the process list
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self._timeout,
                    cwd=empty,
                    env=_environment(),
                )
        except FileNotFoundError as error:
            raise ModelAccessError(_NOT_FOUND.format(self._command)) from error
        except subprocess.TimeoutExpired as error:
            raise ModelUnavailableError(
                f"Claude did not answer within {self._timeout:.0f} seconds."
            ) from error

        if "unknown option" in done.stderr:
            # Never retry without the flag: every one of them is there for safety.
            raise ModelAccessError("This Claude Code version is too old. Run `claude update`.")

        events = _events(done.stdout)
        setup = next((e for e in events if e.get("subtype") == "init"), None)
        result = next((e for e in events if e.get("type") == "result"), None)
        if not (result and result.get("structured_output")) and _was_interrupted(done, events):
            raise ModelAccessError("Stopped by the user.")
        if result is None:
            raise ModelUnavailableError("The Claude Code CLI stopped without giving a result.")
        if result.get("is_error"):
            raise _problem(result)
        _require_lockdown(setup)

        answer = result.get("structured_output")
        if answer is None:
            raise ModelOutputError("Claude gave no structured answer.")
        used = result.get("modelUsage")
        model = next(iter(used), self._model) if isinstance(used, dict) else self._model
        return Completion(parse_answer(json.dumps(answer), schema), model)


def _was_interrupted(
    done: "subprocess.CompletedProcess[str]", events: list[dict[str, Any]]
) -> bool:
    """Ctrl-C reaches the CLI as well. Without this check, we would send the request again."""
    return done.returncode in (-signal.SIGINT, 130) or any(
        event.get("type") == "user" and "[Request interrupted by user]" in json.dumps(event)
        for event in events
    )


def _events(output: str) -> list[dict[str, Any]]:
    events = []
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def _require_lockdown(setup: dict[str, Any] | None) -> None:
    """Check what the session really had, since managed settings could add to it."""
    if setup is None or not isinstance(setup.get("tools"), list):
        raise ModelAccessError("Could not confirm that Claude ran without tools. Stopping.")
    if set(setup["tools"]) - _ALLOWED_TOOLS or setup.get("mcp_servers"):
        raise ModelAccessError(
            "Claude had tools or MCP servers available, which is unsafe with untrusted code. "
            "Stopping."
        )
    if setup.get("apiKeySource") != "none":
        raise ModelAccessError(
            "Claude used an API key instead of your subscription login. Stopping."
        )


def _problem(result: dict[str, Any]) -> ModelError:
    status = result.get("api_error_status")
    text = str(result.get("result", ""))
    if "/login" in text or status in (401, 403):
        return ModelAccessError(_NOT_LOGGED_IN)
    if status == 404:
        return ModelAccessError("Your Claude plan does not offer this model. Check CLAUDE_MODEL.")
    if status == 429 or text.startswith("You've hit your"):
        return ModelAccessError("Your Claude subscription limit is used up. Try again later.")
    if str(result.get("subtype", "")).startswith("error_max_structured_output"):
        return ModelOutputError("Claude could not produce an answer in the required format.")
    return ModelUnavailableError(f"Claude failed to answer (status {status or 'unknown'}).")
