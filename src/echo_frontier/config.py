from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .errors import ConfigError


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


class LLMSettings(BaseSettings):
    """Model access, read from the environment or a local .env file."""

    model_config = SettingsConfigDict(
        env_prefix="OPENAI_",
        env_file=".env",
        env_ignore_empty=True,  # a copied .env.example has blank optional values
        extra="ignore",
        frozen=True,
    )

    api_key: SecretStr | None = None
    model: str | None = None
    base_url: str = "https://api.openai.com/v1"
    review_model: str | None = None
    timeout_seconds: float = Field(default=120, gt=0)
    max_retries: int = Field(default=2, ge=0, le=5)

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        url = urlsplit(value)
        is_local = url.hostname in {"localhost", "127.0.0.1", "::1"}
        if not url.hostname or not (url.scheme == "https" or (url.scheme == "http" and is_local)):
            raise ValueError("OPENAI_BASE_URL must use https, or http on localhost")
        return value.rstrip("/")

    @model_validator(mode="after")
    def _check_reviewer_differs(self) -> "LLMSettings":
        if self.model and self.review_model:
            if self.model.strip().casefold() == self.review_model.strip().casefold():
                raise ValueError(
                    "OPENAI_REVIEW_MODEL must differ from OPENAI_MODEL: "
                    "asking the same model twice is not independent review"
                )
        return self

    def require_live(self) -> None:
        """Fail before any download if a live scan could never finish."""
        missing = [
            name
            for name, value in (("OPENAI_API_KEY", self.api_key), ("OPENAI_MODEL", self.model))
            if not value
        ]
        if missing:
            raise ConfigError(
                f"A live scan needs {' and '.join(missing)}. "
                "Set it in the environment or .env, or run `echo-frontier demo` offline."
            )
