from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .errors import ConfigError

DEFAULT_BASE_URL = "https://api.openai.com/v1"


class Limits(BaseModel):
    """Hard ceilings. The first group protects this machine, the second the budget."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_archive_bytes: int = Field(default=100_000_000, gt=0)
    max_extracted_bytes: int = Field(default=500_000_000, gt=0)
    max_archive_entries: int = Field(default=50_000, gt=0)
    max_file_bytes: int = Field(default=1_000_000, gt=0)

    max_files: int = Field(default=150, gt=0)
    max_chunks: int = Field(default=200, gt=0)
    max_chunk_chars: int = Field(default=16_000, gt=0)
    # The limit that tracks cost: roughly 200,000 tokens of source per scan.
    max_total_chars: int = Field(default=800_000, gt=0)
    max_request_chars: int = Field(default=48_000, gt=0)
    max_reviews: int = Field(default=30, gt=0)


class Provider(StrEnum):
    OPENAI = "openai"  # any OpenAI-compatible API, with a key
    CLAUDE = "claude"  # the Claude Code CLI, with the user's own subscription login


class LLMSettings(BaseSettings):
    """Model access, read from the environment or a local .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_ignore_empty=True,  # a copied .env.example has blank optional values
        extra="ignore",
        frozen=True,
    )

    llm_provider: Provider | None = None
    llm_timeout_seconds: float = Field(default=300, gt=0)
    llm_max_retries: int = Field(default=2, ge=0, le=5)
    llm_concurrency: int = Field(default=4, ge=1, le=16)

    openai_api_key: SecretStr | None = None
    openai_model: str | None = None
    openai_review_model: str | None = None
    openai_base_url: str = DEFAULT_BASE_URL

    claude_model: str | None = None
    claude_review_model: str | None = None
    claude_cli: str = "claude"

    @property
    def model(self) -> str | None:
        return self.claude_model if self.llm_provider is Provider.CLAUDE else self.openai_model

    @property
    def review_model(self) -> str | None:
        if self.llm_provider is Provider.CLAUDE:
            return self.claude_review_model
        return self.openai_review_model

    @model_validator(mode="before")
    @classmethod
    def _a_key_alone_is_a_choice(cls, values: dict[str, object]) -> dict[str, object]:
        if values.get("openai_api_key") and not values.get("llm_provider"):
            return values | {"llm_provider": Provider.OPENAI}
        return values

    @field_validator("openai_base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        url = urlsplit(value)
        is_local = url.hostname in {"localhost", "127.0.0.1", "::1"}
        if not url.hostname or not (url.scheme == "https" or (url.scheme == "http" and is_local)):
            raise ValueError("OPENAI_BASE_URL must use https, or http on localhost")
        return value.rstrip("/")

    @model_validator(mode="after")
    def _check_reviewer_differs(self) -> "LLMSettings":
        if self.llm_provider and self.model and self.review_model:
            prefix = self.llm_provider.upper()
            if self.model.strip().casefold() == self.review_model.strip().casefold():
                raise ValueError(
                    f"{prefix}_REVIEW_MODEL must differ from {prefix}_MODEL: "
                    "asking the same model twice is not independent review"
                )
        return self

    def require_model(self) -> None:
        """Fail early if no model could ever be reached with these settings."""
        if self.llm_provider is None:
            raise ConfigError("No model is connected.")
        if self.llm_provider is Provider.CLAUDE:
            needed = {"CLAUDE_MODEL": self.claude_model}
        else:
            needed = {"OPENAI_API_KEY": self.openai_api_key, "OPENAI_MODEL": self.openai_model}
        missing = [name for name, value in needed.items() if not value]
        if missing:
            raise ConfigError(
                f"The {self.llm_provider} provider needs {' and '.join(missing)}."
            )
