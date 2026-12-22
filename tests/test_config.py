from pathlib import Path

import pytest
from pydantic import ValidationError

from echo_frontier.config import Limits, LLMSettings
from echo_frontier.errors import ConfigError

ENV_EXAMPLE = Path(__file__).parent.parent / ".env.example"


def test_reads_environment(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_MODEL", "model-a")
    settings = LLMSettings()
    settings.require_live()
    assert settings.model == "model-a"


def test_unedited_env_example_behaves_like_no_configuration(tmp_path):
    (tmp_path / ".env").write_text(ENV_EXAMPLE.read_text())
    assert LLMSettings() == LLMSettings(_env_file=None)


def test_missing_settings_are_named():
    with pytest.raises(ConfigError, match="OPENAI_API_KEY and OPENAI_MODEL"):
        LLMSettings().require_live()


def test_key_is_not_printed():
    assert "test-key" not in repr(LLMSettings(api_key="test-key"))


@pytest.mark.parametrize("reviewer", ["model-a", "MODEL-A", " model-a "])
def test_reviewer_must_be_a_different_model(reviewer):
    with pytest.raises(ValidationError, match="not independent review"):
        LLMSettings(model="model-a", review_model=reviewer)


@pytest.mark.parametrize("url", ["http://example.com/v1", "ftp://example.com", "example.com"])
def test_key_is_never_sent_in_clear_text(url):
    with pytest.raises(ValidationError, match="must use https"):
        LLMSettings(base_url=url)


@pytest.mark.parametrize("url", ["https://example.com/v1/", "http://localhost:11434/v1"])
def test_accepts_https_and_local_servers(url):
    assert LLMSettings(base_url=url).base_url == url.rstrip("/")


def test_limits_must_be_positive():
    with pytest.raises(ValidationError):
        Limits(max_files=0)


def test_every_allowed_file_can_have_a_chunk():
    assert Limits().max_chunks >= Limits().max_files
