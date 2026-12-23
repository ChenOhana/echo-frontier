# Echo Frontier

A prototype that downloads one npm or PyPI package version, asks an AI model to flag candidate
vulnerabilities, checks the evidence, and ranks the results for human review.

Every finding is unverified. The tool never runs package code, and reports stay on your machine.

## How it works

```mermaid
flowchart TD
    pkg([npm or PyPI package]) -->|exact version| fetch[Fetch]
    fetch -->|verified archive| extract[Extract]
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

    classDef code fill:#d9efea,stroke:#1d5a55,color:#022227
    classDef ai stroke:#8b85d1,stroke-width:3px
    class fetch,extract,prepare,discover,validate,review,score,report code
    class discover,review ai
```

Stages with a purple border use an AI model. Ordinary code decides whether evidence is real and how a finding
ranks. For a visual overview, open `docs/progress.html` in a browser.

## Set up

Needs [uv](https://docs.astral.sh/uv/), which downloads Python 3.14 if needed:

```bash
uv sync
uv run echo-frontier setup
```

Nothing runs without a model. `setup` asks for one of these, tests it and saves it to `.env`:

- **Claude subscription:** uses the [Claude Code](https://code.claude.com/docs) command. Run `claude auth login` first.
- **API key:** any OpenAI-compatible service. Not yet tried with a working key.

A second, different model challenges the claims of the first. To configure without a terminal, copy
`.env.example` to `.env` and fill it in. Never commit `.env`.

## Use

```bash
uv run echo-frontier demo
uv run echo-frontier scan --ecosystem npm --package is-number --version 7.0.0
```

| Command | What it does |
|---|---|
| `demo` | Creates a sample report with invented findings, to show everything a report can contain |
| `inspect` | Shows what a scan would read and skip, without asking a model. Same options as `scan` |
| `scan` | Scans a real package and saves a report. Needs an exact version, not `latest` |
| `check-model` | Tests the connected models with one tiny question each |
| `setup` | Changes how to reach a model |

A small package takes under a minute, a large one two or three. Large packages are only partly read, and
the report says how much. If some requests fail, the scan keeps the rest and reports the gap.

## What you get

Each scan creates a folder in `reports/scans/`:

| File | For |
|---|---|
| `researcher-report.html` | A security researcher: ranked findings with evidence, removed claims and gaps |
| `customer-advisory.html` | A customer: draft advisories, without code or file names. Only if a finding is strong enough |
| `report.json` | Other tools: everything in full |

**The researcher report is confidential.** It can describe unpublished vulnerabilities.

## How findings are ranked

`Priority = 0.45 × severity + 0.30 × reachability + 0.25 × confidence`, each from 0 to 100. It says what to
look at first. It is not a probability and not CVSS.

- Confidence comes from checked quotes and structured answers, not from how sure the model says it is.
- The reviewer can lower a score but not raise it. If the models disagree on severity, the lower counts.
- Weak or doubted claims go to a watchlist. Claims with invented quotes, rejected claims and duplicates are
  removed, and the reason stays in the report.

## Tests

```bash
uv run pytest
```

The tests ask the connected models too: about 30 small requests in two minutes. To measure how well known
vulnerabilities are found, see [evals](evals/README.md).
