# Echo Frontier

A prototype that downloads one npm or PyPI package version, asks an AI model to flag candidate
vulnerabilities, checks the evidence, and ranks the results for human review.

Every finding is unverified. The tool never runs package code, and reports stay on your machine.

## How it works

```mermaid
flowchart TD
    pkg([npm or PyPI package]) -->|exact version| download[Download]
    download -->|verified archive| extract[Extract]
    extract -->|package files| prepare[Prepare]
    prepare -->|numbered chunks| discover{{Discover: AI model}}
    discover -->|candidates| validate[Validate evidence]
    validate -->|checked quotes| review{{Review: different AI model}}
    review -->|kept claims| score[Score]
    score -->|actionable| report[Local report]
    score -->|watchlist| report
    report --> human([Security researcher])
    extract -.->|hostile archive| stop([Stop])
    validate -.->|invented quote| removed[Removed, reason kept]
    review -.->|rejected| removed
    removed -.-> report

    classDef built fill:#d9efea,stroke:#1d5a55,color:#022227
    classDef ai stroke:#8b85d1,stroke-width:3px
    class download,extract built
    class discover,review ai
```

Green stages are built. Stages with a purple border use an AI model, and the review is optional.
Ordinary code decides whether evidence is real and how a finding ranks.

## Status

Phases 0 to 2 are built. Phase 3 is next.

| Phase | What it adds | State |
|---|---|---|
| 0 | Architecture and plan | Built |
| 1 | Data models, configuration, command-line skeleton | Built |
| 2 | Download and safe extraction | Built |
| 3 | Source filtering, secret redaction, chunks, coverage | Next |
| 4 | AI discovery and offline demo | Planned |
| 5 | Evidence checks and independent review | Planned |
| 6 | Scoring and ranking | Planned |
| 7 | Customer advisories and reports | Planned |
| 8 | Full live scan | Planned |
| 9 | Submission documents | Planned |

| Command | Today |
|---|---|
| `inspect` | Downloads and unpacks a real package, and shows what it found |
| `demo` | Not implemented yet (phase 4) |
| `scan` | Checks its input and settings only (full scan in phase 8) |

More detail: [architecture](docs/ARCHITECTURE.md), [implementation plan](docs/IMPLEMENTATION_PLAN.md),
and a visual overview in `docs/progress.html` (open it in a browser).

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

## Try it

```bash
uv run echo-frontier inspect --ecosystem npm --package is-number --version 7.0.0
```

This downloads and unpacks the package without running it. No API key is needed. Tags such as
`latest` are refused, and so are packages that publish only compiled files, such as `torch`.

Live scans will need an API key. Copy `.env.example` to `.env` and fill it in. Never commit `.env`.
