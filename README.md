# Echo Frontier

A prototype that downloads one npm or PyPI package version, asks an AI model to flag candidate
vulnerabilities, checks the evidence, and ranks the results for human review.

Every finding is unverified. The tool never runs package code, and reports stay on your machine. Code goes
only to the model you connect, and only the package name and version to the public OSV database.

## How it works

1. **Fetch and extract:** download the exact version, check its hash and unpack it safely.
2. **Discover:** an AI model reads the code and flags candidates.
3. **Validate:** ordinary code checks that every quote is really in the package.
4. **Review:** a different AI model tries to disprove each claim. It sees the cited files and as much of the
   other code as fits.
5. **Compare:** ordinary code marks findings that may already be public, using the advisories in
   [OSV](https://osv.dev).
6. **Rank and report:** ordinary code scores what is left and writes the reports.

For a visual overview, open `docs/build-overview.html` in a browser.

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
- "May already be public" means that an advisory for this version describes the same type of problem. It does not
  change the rank, but such a finding is not flagged as a possible zero-day. A person has to compare the two.
- Weak or doubted claims go to a watchlist. Claims with invented quotes, rejected claims and duplicates are
  removed, and the reason stays in the report.

## Tests

```bash
uv run pytest
```

The tests ask the connected models too: about 30 small requests in two minutes. To measure how well known
vulnerabilities are found, see [evals](evals/README.md).
