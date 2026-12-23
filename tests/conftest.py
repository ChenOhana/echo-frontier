import pytest
from live import LiveModel, load_settings
from pydantic import SecretStr

from echo_frontier.config import LLMSettings
from echo_frontier.errors import ConfigError

_connected = pytest.StashKey[LLMSettings]()


def pytest_configure(config):
    """The tests ask a real model, so like the tool itself they need one."""
    try:
        config.stash[_connected] = load_settings()
    except (ConfigError, ValueError) as error:
        pytest.exit(f"{error}\nThe tests use a real model. Run `echo-frontier setup` first.", 2)


@pytest.fixture(scope="session")
def settings(pytestconfig):
    return pytestconfig.stash[_connected]


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    """Start every test without configuration, so that it states what it needs."""
    for name in LLMSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def connected(settings, monkeypatch, isolated_settings):
    """Give a command the same configuration as in a terminal."""
    for name in settings.model_fields_set:
        value = getattr(settings, name)
        if value is not None:
            value = value.get_secret_value() if isinstance(value, SecretStr) else value
            monkeypatch.setenv(name.upper(), str(value))


@pytest.fixture(scope="session")
def finder(settings):
    """Build the discovery model."""
    return lambda **faults: LiveModel(settings, settings.model, **faults)


@pytest.fixture(scope="session")
def reviewer(settings):
    """Build the review model."""
    if not settings.review_model:
        pytest.fail("These tests need a review model. Run `echo-frontier setup`.")
    return lambda **faults: LiveModel(settings, settings.review_model, **faults)
