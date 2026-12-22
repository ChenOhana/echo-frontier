# Echo Frontier

A prototype that downloads one npm or PyPI package version, asks an AI model to flag candidate
vulnerabilities, checks the evidence, and ranks the results for human review.

Every finding is unverified. The tool never runs package code, and reports stay on your machine.

**Status:** under construction. See the [implementation plan](docs/IMPLEMENTATION_PLAN.md) and the
[architecture](docs/ARCHITECTURE.md). For a visual overview, open `docs/progress.html` in a browser.

## Set up

Needs Python 3.11 or later. With [uv](https://docs.astral.sh/uv/):

```bash
uv sync
uv run pytest
uv run echo-frontier --help
```

With pip 25.1 or later:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e . --group dev
pytest
```

Live scans will need an API key. Copy `.env.example` to `.env` and fill it in. Never commit `.env`.
