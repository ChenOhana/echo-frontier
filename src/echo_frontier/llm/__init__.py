"""One way to ask a model for structured data, whichever provider answers."""

from ..config import LLMSettings, Provider
from ..errors import ConfigError
from .base import Completion, LLMProvider
from .batch import OnAnswer, ask_all
from .claude_cli import ClaudeCliProvider, check_login
from .openai_compatible import OpenAICompatibleProvider

__all__ = ["Completion", "LLMProvider", "OnAnswer", "ask_all", "check_login", "create_provider"]


def create_provider(settings: LLMSettings, model: str) -> LLMProvider:
    if settings.llm_provider is Provider.CLAUDE:
        return ClaudeCliProvider(
            model, settings.claude_cli, settings.llm_timeout_seconds, settings.llm_max_retries
        )
    if settings.openai_api_key is None:
        raise ConfigError("The openai provider needs OPENAI_API_KEY.")
    return OpenAICompatibleProvider(
        model,
        settings.openai_api_key,
        settings.openai_base_url,
        settings.llm_timeout_seconds,
        settings.llm_max_retries,
    )
