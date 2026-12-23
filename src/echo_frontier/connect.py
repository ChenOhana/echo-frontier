"""Makes sure that a model is connected, by asking for a subscription or an API key.

A choice is tested with a real question before it is saved. A typing error would
otherwise only show up in the middle of a scan.
"""

import sys
from pathlib import Path

import typer
from dotenv import set_key
from pydantic import BaseModel

from .config import DEFAULT_BASE_URL, LLMSettings, Provider
from .errors import ConfigError, ModelError, ModelOutputError
from .llm import check_login, create_provider

ENV_FILE = Path(".env")
_HOW = (
    "Run `echo-frontier setup` in a terminal, or copy .env.example to .env and fill in one of:\n"
    "  Claude subscription  LLM_PROVIDER=claude, CLAUDE_MODEL\n"
    "  API key              LLM_PROVIDER=openai, OPENAI_API_KEY, OPENAI_MODEL"
)


class _Probe(BaseModel):
    answer: int


def connected_settings() -> LLMSettings:
    """Return settings that can reach a model. Asks the user if there are none yet."""
    try:
        settings = LLMSettings()
        check_connection(settings)
    except ConfigError as error:
        if not _can_ask():
            raise ConfigError(f"{error}\n{_HOW}") from error
        typer.echo(f"{error}\n", err=True)
        return ask_for_model()
    return settings


def check_connection(settings: LLMSettings) -> None:
    """Quick enough for every command: it reads settings and the login, and asks no model."""
    settings.require_model()
    if settings.llm_provider is Provider.CLAUDE:
        check_login(settings.claude_cli)


def ask_for_model() -> LLMSettings:
    typer.echo("Echo Frontier needs an AI model. How do you want to reach one?", err=True)
    typer.echo("  1  Claude subscription, through the Claude Code command", err=True)
    typer.echo("  2  API key, for any OpenAI-compatible service", err=True)
    choice = _ask("Choose 1 or 2", choices=("1", "2"))
    if choice == "1":
        answers = {
            "LLM_PROVIDER": "claude",
            "CLAUDE_MODEL": _ask("Model that looks for problems", default="opus"),
            "CLAUDE_REVIEW_MODEL": _ask("Different model that challenges them", default="sonnet"),
        }
    else:
        answers = {
            "LLM_PROVIDER": "openai",
            "OPENAI_BASE_URL": _ask("Address of the service", default=DEFAULT_BASE_URL),
            "OPENAI_API_KEY": _ask("API key (hidden while you type)", hide_input=True),
            "OPENAI_MODEL": _ask("Model that looks for problems"),
            "OPENAI_REVIEW_MODEL": _ask("Different model that challenges them (optional)", default=""),
        }
    settings = LLMSettings(**{name.lower(): value or None for name, value in answers.items()})
    check_connection(settings)
    typer.echo("Testing it with one small question for each model...", err=True)
    for role, text in try_models(settings):
        typer.echo(f"  {role}: {text}", err=True)

    _save(answers)
    typer.echo(f"Saved to {ENV_FILE.resolve()}. `echo-frontier setup` changes it.\n", err=True)
    return settings


def try_models(settings: LLMSettings) -> list[tuple[str, str]]:
    """Ask each configured model a question, and return what answered. Raises if one is unusable."""
    rows = []
    answered = set()
    for role, model in (("Discovery", settings.model), ("Review", settings.review_model)):
        if model is None:
            rows.append((role, "not configured (optional)"))
            continue
        try:
            reply = create_provider(settings, model).complete(
                "You answer arithmetic questions.", "What is 6 times 7?", _Probe
            )
        except ModelError as error:
            raise type(error)(f"{role} model {model}: {error}") from error
        if reply.value.answer != 42:
            raise ModelOutputError(f"{model} gave a wrong answer to a simple question.")
        if reply.model in answered:
            raise ConfigError(
                f"Both names lead to {reply.model}, so the review would not be independent."
            )
        answered.add(reply.model)
        rows.append((role, f"{model} works (answered as {reply.model})"))
    return rows


def _can_ask() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _ask(question: str, choices: tuple[str, ...] = (), **options: object) -> str:
    while True:
        answer = str(typer.prompt(question, err=True, **options)).strip()
        if not choices or answer in choices:
            return answer


def _save(answers: dict[str, str]) -> None:
    ENV_FILE.touch(mode=0o600)
    ENV_FILE.chmod(0o600)  # it can hold a key
    for name, value in answers.items():
        set_key(ENV_FILE, name, value, quote_mode="auto")
