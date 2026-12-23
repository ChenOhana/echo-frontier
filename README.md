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

    classDef built fill:#d9efea,stroke:#1d5a55,color:#022227
    classDef ai stroke:#8b85d1,stroke-width:3px
    class fetch,extract,prepare,discover,validate,review,score,report built
    class discover,review ai
```

Green stages are built. Stages with a purple border use an AI model, and the review is optional.
Ordinary code decides whether evidence is real and how a finding ranks.

## Status

Phases 0 to 8 are built. Phase 9 is in progress: the documents are written, and a test from an empty folder is left.

| Phase | What it adds | State |
|---|---|---|
| 0 | Architecture and plan | Built |
| 1 | Data models, configuration, command-line skeleton | Built |
| 2 | Fetch and safe extraction | Built |
| 3 | Source filtering, secret redaction, chunks, coverage | Built |
| 4 | AI discovery and sample report | Built |
| 5 | Evidence checks and independent review | Built |
| 6 | Scoring and ranking | Built |
| 7 | Customer advisories and reports | Built |
| 8 | Full live scan, and what happens when parts of it fail | Built |
| 9 | [Submission documents](submission) | In progress |

| Command | Today |
|---|---|
| `setup` | Asks how to reach a model, tests your choice and saves it |
| `check-model` | Sends one tiny question to each configured model, to test your setup |
| `inspect` | Downloads a real package, and shows what a scan would read, skip and miss |
| `demo` | Creates a sample report that shows everything a report can contain. It asks no model |
| `scan` | Asks a real model about a real package, checks and ranks its claims, and saves a report |

More detail: [architecture](docs/ARCHITECTURE.md), [implementation plan](docs/IMPLEMENTATION_PLAN.md),
and a visual overview in `docs/progress.html` (open it in a browser).

## Set up

Needs Python 3.14. With [uv](https://docs.astral.sh/uv/), which downloads it if needed:

```bash
uv sync
uv run echo-frontier setup
```

With pip 25.1 or later:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e . --group dev
echo-frontier setup
```

### Connect a model

Echo Frontier does not run without a model. `setup` asks for one of these two, tests your choice with one
small question for each model, and only then saves it to `.env`:

| Choice | Uses | It asks for |
|---|---|---|
| 1. Claude subscription | The [Claude Code](https://code.claude.com/docs) command with your own login. Run `claude auth login` first | Two models. The defaults are `opus` and `sonnet` |
| 2. API key | Any OpenAI-compatible service, paid for with a key | Address, key, model, and optionally a reviewer |

The second model challenges the claims of the first, so it must be a different one. Every other command checks
the setup first. If nothing is connected, it asks the same question. Without a terminal, for example in a
script, it stops with exit code 2 and says what to set. For that case, copy `.env.example` to `.env` and fill
it in. Never commit `.env`.

The subscription is for running the tool yourself, on your own login. It counts towards your plan's usage
limits. Claude runs without tools, in an empty directory, because the code it reads is untrusted.
An `ANTHROPIC_API_KEY` in your environment is ignored, so it is never billed by surprise.

### Run the tests

```bash
uv run pytest
```

The tests ask the connected models too, about 30 small requests in two minutes. To see
how a fault is handled, a test damages a real answer, or raises an error such as "limit used up".
Two servers are still simulated: npm and PyPI, so that hostile archives can be tested, and the API server in
`test_llm_openai.py`, which checks how HTTP errors and malformed replies are handled.

## Try it

```bash
uv run echo-frontier demo
```

This creates a sample report. No real scan shows everything at once, so the package, its nine claims and the
reviews are invented and labelled `[SYNTHETIC]`. The checks, the ranking and the pages are the real ones. You see:

- two claims to look at first, one of them marked for private review
- four on the watchlist, each for a different reason, such as a quote at the wrong line
- three removed: an invented quote, a check in the code that already stops the attack, and a duplicate
- files that were not analysed, a review that failed, and what the model saw but did not report

For real findings, scan a real package as shown below.

## How findings are ranked

`Priority = 0.45 × severity + 0.30 × reachability + 0.25 × confidence`, each from 0 to 100. It says what to
look at first. It is not a probability and not CVSS, and the output shows how each number was reached.

- Confidence comes from checks and structured answers, never from how sure the model says it is.
- The reviewer can lower a score but not raise it. If the two models disagree on severity, the lower counts.
- If the input and the dangerous code are not both backed by real quotes, reachability is at most 50.
- Confidence below 40, no way in, or a doubtful review puts a claim on the watchlist.
- A severe, well-supported claim that the reviewer kept is marked for private review. It is still unconfirmed.

## What a scan saves

Each `scan` or `demo` creates a new folder in `reports/scans/`, or in the one you give with `--output-dir`.
Only your user account can open it, and nothing is sent anywhere.

| File | For |
|---|---|
| `researcher-report.html` | A security researcher: summary, ranked findings with evidence, removed claims, gaps |
| `customer-advisory.html` | A customer: the draft advisories for the strongest findings, and nothing internal |
| `report.json` | Other tools: everything above in full, including every skipped file |

Open the pages in any browser. They work offline, contain no scripts, and can be saved as PDF from the print
menu. If no finding is strong enough to look at first, no customer file is created.

**The researcher report is confidential.** It can describe unpublished vulnerabilities.

Each open finding also gets a **draft customer advisory**. It says which package version may be affected, with
the SHA-256 of the examined archive, the kind of problem, the possible impact, who is affected and what to do now. It leaves out file names, code and
how an attack works. Fixed wording for each vulnerability family is used, and no text from a model, so
nothing can leak by accident. Drafts for watchlist findings stay in the researcher report. Every draft says `DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION`.

## Look at a real package

To see what a scan would cover:

```bash
uv run echo-frontier inspect --ecosystem npm --package is-number --version 7.0.0
```

This does not run the package or ask a model a question. For `express` 4.19.2 it prints, among other things:

```text
A scan would cover
  Status       complete
  Files        13 of 13 readable source files (16 files in the package)
  Lines        4,248 of 4,248 (100%)
  Chunks       14 of 14
```

Large packages are only partly covered. The report says by how much and lists every reason:
`--max-files` and `--max-chunks` change the limits. Tags such as `latest` are refused, and so are
packages that publish only compiled files, such as `torch`.

To scan it:

```bash
uv run echo-frontier scan --ecosystem npm --package is-number --version 7.0.0
```

A small package takes under a minute, and a large one such as Django takes two or three. The scan says how
far it is. It sends at most about 20 requests to read the code, then one for each claim, up to 30.

| If this happens | The scan |
|---|---|
| Some requests fail, or the usage limit runs out | Keeps what it has, and reports the rest as not analysed or not reviewed |
| No request succeeds | Is marked inconclusive, and exits with code 1 |
| A rate limit is reached | Waits as long as the server asks, at most a minute, and tries again |
| You press Ctrl-C | Stops, sends nothing more and saves nothing |
| The report folder cannot be used | Stops before anything is downloaded or paid for |

The output also lists the dangerous operations that the model saw but did not report, with its reason, so
an empty result can be questioned. It can describe unpublished vulnerabilities. Keep it private.

To measure discovery on packages with published vulnerabilities (one or more model calls per package):

```bash
uv run python evals/run.py my-label
```
