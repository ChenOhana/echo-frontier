import pytest


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    """Keep a developer's real keys and .env out of every test."""
    for name in ("API_KEY", "MODEL", "BASE_URL", "REVIEW_MODEL", "TIMEOUT_SECONDS", "MAX_RETRIES"):
        monkeypatch.delenv(f"OPENAI_{name}", raising=False)
    monkeypatch.chdir(tmp_path)
