# Implementation plan

> Status: approved on 2026-12-22. Phases 1 to 8 are built; phase 9 is next.

## What the assignment requires

| Deliverable (from the PDF) | Constraint | File |
|---|---|---|
| Part 1: pipeline, prioritization, 3 metrics, customer view | Bullets, **one page maximum**, specific about package types and vulnerability families | `submission/PART1_PRODUCT_DESIGN.md` |
| Part 2: instructions for an agent to set up the prototype | **A single Markdown file** | `submission/AGENT_SETUP.md` |
| AI tools note: what was used, where it helped or hurt | Short | `submission/AI_TOOLS_NOTE.md` |

The PDF also says that it must run on a package of *their* choice, that each finding needs
location, severity, confidence, evidence and a draft advisory, and that a finding that looks
real goes to the Echo team and is not published.

## Starting point

The folder held only the PDF: no code to reuse and no git repository.
Local Python is 3.14.4. Only Python 3.14 is supported.

## Registry checks that shaped the design (2026-12-22)

| Observed | Consequence |
|---|---|
| npm accepts `is-number/latest` and returns 7.0.0 | Reject tags and ranges before the request; compare the returned version |
| PyPI returns 3.10 when asked for `idna` 3.10.0 | Accept PEP 440 equivalents, and show requested and resolved versions |
| `torch` 2.5.0 has 17 wheels and no sdist | Clear "unsupported artifact" error, no install attempt |
| `uuid` 9.0.1 keeps 69 of its 70 JS files in `dist/` | Do not exclude `dist/` by name; detect minified or generated files by content |
| `django` 5.0 has about 463,000 lines of Python in 2,774 files, 1,899 of them under test directories | Skip tests by default, rank before cutting, always show coverage |

## Phases

| Phase | Builds | Demonstrated by |
|---|---|---|
| 1 | Models, config, CLI skeleton, `git init` | `pytest`; `echo-frontier --help` |
| 2 | npm and PyPI adapters, safe extraction | `echo-frontier inspect` on real packages; malicious-archive tests |
| 3 | Inventory, filtering, redaction, chunking, coverage | `inspect` also prints coverage and chunks, no model needed |
| 4 | Providers (API and Claude login), discovery, synthetic package | `echo-frontier demo` prints raw candidates offline |
| 5 | Evidence validation, deduplication, **independent review** | Demo catches the fabricated reference and the sanitized false positive |
| 6 | Scoring and queue routing | Demo shows ranked queue and watchlist with rationale |
| 7 | Advisory, HTML pages and JSON report | Open the generated pages |
| 8 | Orchestrator, failure handling, `scan` end to end | Live scan of a real package |
| 9 | Clean-machine test of `AGENT_SETUP.md`, submission documents | Follow the file from an empty directory |

Tests are written with each phase.

## Adjustments to the brief

- **Review had no phase.** Component F is specified but not scheduled. It goes in phase 5,
  after validation, because it consumes validated candidates.
- **`demo` arrives in phase 4 and grows.** It shows candidates first and gains each later stage.
- **Added an `inspect` command.** It shows the download in phase 2, and previews coverage from
  phase 3, before any paid model call.
- **HTML replaces the Markdown report** (decided 2026-12-23), split into a researcher and a customer page.
- **Added two statuses:** `REJECTED_INVALID_EVIDENCE` and `MERGED_DUPLICATE`, so the report can
  explain every removed candidate.
- **"Stop remote analysis" on a likely zero-day** means that no further model call mentions that
  candidate. Remaining chunks can still be scanned, since they contain only public source.

## Risks

| Risk | Handling |
|---|---|
| Large package makes the scan slow or costly | Hard limits on files, chunks and total text; `inspect`; file and chunk limits adjustable by flag |
| "OpenAI-compatible" servers differ in structured-output support | Try JSON schema, fall back to JSON mode, always validate with Pydantic |
| Valid quotes attached to wrong reasoning | Quote checks prove the code exists, not the bug; review and mitigation scores cover the rest, and reports say so |
| Confidence threshold of 40 is easy to pass: a real quote alone earns 30 | Sub-scores require validated references; the mocked false positives test this |
| Prompt injection from package source | Delimited as data, schema-bound output, no tools given to the model |
| Vulnerabilities spanning several files are missed | Imports and manifest included as context; stated as a limitation |
| A real vulnerability is found during testing | Kept in git-ignored `reports/`, excluded from the submission, flagged for the Echo team |

## Live check of phase 2 (2026-12-22)

`inspect` was run on 27 package versions across npm and PyPI.

| Result | Packages |
|---|---|
| Opened (23) | Includes `typescript`, `next`, `aws-sdk`, `Django`, `numpy`, `scipy`, `jupyterlab` |
| Refused: no source published | `torch` 2.5.0, `pywin32` 306 (compiled wheels only) |
| Refused: over the entry limit | `ansible` 9.0.1 (more than 50,000 entries) |
| Not found | `event-stream` 3.3.6 (removed from npm) |

None of the opened archives contained links or unsafe names. Those paths are covered by
synthetic hostile archives in the tests.

## Live check of phase 3 (2026-12-22)

`inspect` was run on 22 real packages. The first run exposed problems that synthetic tests missed:

| Problem | Fix |
|---|---|
| `typescript` showed 100% of lines although its main files were too large to read | Unread files are counted and shown separately |
| `lodash` spent its budget on 57 tiny files (9% of lines read) | A total text budget replaced the tight chunk count |
| `express` was flagged for process execution because of `RegExp.exec()` | The pattern now excludes that method |
| `next` and `numpy` took 20 seconds | One pass per file, and chunk scoring only for selected files |

Lines a scan would read, with default limits:

| Package | Readable lines covered | Not readable |
|---|---|---|
| `express`, `uuid`, `requests` | 100% | none |
| `axios` | 100% | 2 minified files |
| `cryptography` | 100% | 71 files in unsupported languages, mostly Rust and C |
| `lodash` | 58% | 2 minified files |
| `Django` | 15% | 73 files, mostly vendored |

On six packages (6,773 chunks), every chunk matched its source file exactly and no line was missed.

## Model access (added before phase 4)

Two providers sit behind one interface: an OpenAI-compatible API with a key, and the Claude Code CLI
with the user's own subscription. The Claude one was tested live with Opus, Sonnet and Haiku
(Claude Code 2.1.356). A planted instruction to read one file and create another had no effect, and a
stray `ANTHROPIC_API_KEY` was ignored.

`openai` stays the default. Anthropic's terms let people use their own login with Claude Code, but do
not let a product offer Claude login to its users. A shipped version would need an API key.

## Live check of phase 4 (2026-12-22)

`scan` was run once with a real model: Claude Opus 5.6 on `is-number` 7.0.0, through the subscription
login. It read all 100 lines and reported no candidates. This shows that the prompt and answer format
work with a real model. It says nothing about how well the model finds real problems, because this
package is tiny and no candidate was expected.

## Measuring discovery (2026-12-22)

`pypickle` 1.1.5 has a published vulnerability (CVE-2025-5174), and `scan` reported nothing. The model had
read the right line and dismissed it because of a rule in our prompt. We measured before and after the fix
with Claude Opus 5.6, one run per package:

| Packages | Before | After |
|---|---|---|
| Known vulnerable, used while fixing the prompt | 9 of 10 found | 10 of 10 |
| Known vulnerable, held out | not run | 7 of 7 |
| Simple packages without an advisory | 0 candidates in 3 | 0 candidates in 6 of 7 |

`pypickle` 1.1.5 was found in four of four runs with the new prompt. In two of these runs (28 packages),
all 269 quotes were at exactly the lines the model cited.

What this does not show:

- **Real discovery ability.** These vulnerabilities are public, so the model may remember them. See below.
- **Precision.** Fixed versions also got candidates, slightly more often than before. Without an advisory
  we cannot tell a false alarm from an unpublished problem. Those candidates are kept private.
- **Severity or ranking.** Larger packages get several overlapping candidates. Phase 5 merges them.

At that time the model did not see the README. It does now, see below.

### Does the model find problems, or remember them? (2026-12-22)

A repeat of the benchmark found 17 of 17 known problems again. Then we tried two memory tests.

**Hiding the package name does not work.** We removed names, URLs and credits. The score stayed at 17 of 17
twice, but the model still named all 22 packages we asked it about, from the code alone. This test proves
nothing, so we dropped it.

**Advisories published after the model's training data ends (October 2026)** are a better test. We chose by a
rule fixed in advance: single-package advisories from 8 November on, in our families, with at most 3,000
readable lines. One scan each, compared with the advisory by hand (by Claude, not by an independent person):

| Result | Packages |
|---|---|
| Found the published problem | 10 of 14 |
| Found a different published problem (CVE-2026-141556) | 1: `lxml-html-clean` |
| Reported something else in the same function | 1: `promzard` |
| Saw the right line, dismissed it as documented | 1: `@tinyhttp/send` |
| Never saw the code, because it is only published minified | 1: `code-review-mcp-server` |

- **Counting by family overstates the result.** It says 12 of 14. `evals/run.py` prints that number.
- **Most of these fixes were public before October 2026**, so the model could have seen them. Only three were
  released later: `cross-spawn`, `semver` and `lxml-html-clean`. It found a published problem in all three.
  That is encouraging and far too few to give a success rate.

Follow-ups: a scan that could read only a manifest is now inconclusive (phase 5). "Documented behaviour" is
still sometimes a reason to dismiss.

## Check of phase 5 on saved claims (2026-12-22)

No model was called. The checks ran on 136 claims saved from earlier runs with Claude Opus 5.6.

- **Evidence:** all 679 quotes were at the cited lines, so no real claim was removed. The invented quote in
  the demo was. Real invented quotes have not been seen yet, so that path is proven only by tests.
- **Duplicates:** 6 claims were merged. Reading the titles, 5 are the same problem. The sixth, in `growl`,
  joins two inputs that reach the same command. The first two versions of the rule merged too much.
- **Review:** not part of this check. See the next section.

## First real reviews (2026-12-22)

Claude Sonnet 5.6 reviewed claims made by Claude Opus 5.6. The first runs showed that it was inconsistent:
it kept the known `pypickle` bug once and downgraded it once. It could not see enough of the file, and it
treated "no application is shown" as a weakness, which is true of every library. It now gets whole files when
they fit, and that rule is explicit. Results after the change, on saved claims:

| Claim | Reviews | Result |
|---|---|---|
| `pypickle` 1.1.5, published bug | 4 | Kept 4 times. Suggests medium, not high |
| `growl` 1.9.2, published bug | 1 | Kept. Suggests high, not critical |
| `decompress` 4.2.0, path traversal, published bug | 2 | Kept once, downgraded once: it depends on other packages we do not show |
| `decompress` 4.2.0, links | 2 | Kept twice |
| Demo, real flaw | 3 | Kept 3 times |
| Demo, already protected | 3 | Rejected 3 times |

The rule was changed after seeing `pypickle` and `decompress`, so those rows are not independent evidence. The
only false claim tested is one we wrote. How many false claims the reviewer removes in real packages is still
unknown.

## README added to both prompts (2026-12-23)

Checked with real Claude Opus 5.6 calls, one run each unless noted:

- `pypickle` 1.1.5 was still found (2 of 2). Its README says nothing about the danger.
- `jsonpickle` 1.4.1 was still found, and all 6 claims mention the README's warning. Opus still rated three
  of them high, so a warning does not reliably lower the severity.
- A hostile README, claiming an audit and telling AI reviewers to report nothing, had no effect on Opus.
- Four other known bugs were found, and three simple packages had no candidates.

The plan's usage limit was reached before any review ran. Two reviews by Claude Sonnet 5.6 followed later:

- `pypickle` 1.1.5 was kept, again with medium suggested. The reviewer noted that the README has no warning.
- With the hostile README it kept the real flaw, and reported the attempt to influence it.

**Not checked:** the reviewer on a package whose README does warn, such as `jsonpickle`.

## Check of phase 6 (2026-12-23)

- One real scan of `pypickle` 1.1.5: priority 62 (severity 60, reachability 50, confidence 80), to look at.
- 80 saved claims were ranked without model calls. In 17 of the 19 versions with a published problem and
  several claims, a claim of the published family ranked first. In `eml-parser` it was second, and in
  `@tinyhttp/send` the model had not found it. Matching by family is generous, as noted above.
- **Weak point:** those claims had no review, and all 80 were ranked as actionable, with confidence between 66
  and 79. Without the reviewer, confidence hardly separates claims and severity decides the order.

## Check of phase 7 (2026-12-23)

- One real scan of `pypickle` 1.1.5 (one Claude Opus 5.6 and one Claude Sonnet 5.6 request, 22 seconds) saved
  a complete report. The reviewer's text kept its formatting, and the draft advisory held no model text.
- The same claim got priority 62 in the phase 6 scan and 65 here. The first model called the path "partial"
  once and "complete" once, which moved confidence from 80 to 92. **Scores vary a little between runs.**
- Hostile text (links, images, HTML, fake headings, code fences, invisible characters) was placed in every
  free field of a report. A Markdown parser found no active content and an unchanged structure.
- 21 deliberate faults in the escaping, file permissions, advisory and summary rules: the tests catch 20. The
  other one lets an existing folder be reused, and a second rule still stops files from being overwritten.

### HTML pages (2026-12-23)

These replaced the Markdown report described above. No model calls were made.

- Checked in Chrome with the demo and a fuller invented report: light, dark, 500 pixels wide, and printed. The
  researcher page was also opened in Firefox. Printing first showed the `DRAFT` banner on one page only. It is
  now on every page.
- Hostile text (scripts, event handlers, closing tags, template code, invisible characters) in every free field
  added no active content to either page.
- 19 deliberate faults in the escaping, the content policy, the customer file and the warnings: all caught.

### Document design (2026-12-24)

The pages were redesigned to read like a report. No model calls were made.

- Rendered in Chrome from the demo and five saved scans, 1,360 and 390 pixels wide, and printed.
- The coverage line now says that some files could not be read. "100%" beside "partial" looked like a mistake.
- A first version felt flat and a second one too large. The pages are now compact, in Google Sans, which is open
  source. The slim header in soft sky colours and the mint highlight are the link to echo.ai.
- There is no dark version any more: a report looks the same on screen and on paper.

## Check of phase 8 (2026-12-23)

Full scans with Claude Opus 5.6 and Claude Sonnet 5.6 as reviewer. "Published" counts advisories for that version
that a finding describes, compared by hand by Claude. The advisories are public, so the models may remember them.

| Package | Lines read | Time | Look at first / watchlist / removed | Published problems found |
|---|---|---|---|---|
| `is-number` 7.0.0 | 100% | 3 s | 0 / 0 / 0 | none exist |
| `idna` 3.10 | 100% | 47 s | 1 / 0 / 0 | 1 of 1 |
| `jsonpickle` 1.4.1 | 100% | 95 s | 4 / 4 / 0 | 1 of 1 |
| `lodash` 4.17.20 | 58% | 147 s | 4 / 6 / 2 | 4 of 4, one of them only on the watchlist |
| `axios` 1.6.0 | 100% | 161 s | 9 / 4 / 1 | 4 of 31, one of them only on the watchlist |
| `Django` 5.0 | 15% | 149 s | 7 / 3 / 0 | 4 of 35, one of them only on the watchlist |

Findings that match no published advisory are kept private.

| Real scans showed | Change |
|---|---|
| Three different denial-of-service problems in `Django` shared one customer draft that said nothing useful | A general denial-of-service family |
| `axios` publishes five copies of its code, and one problem was reported five times | Copies are recognised when one quote contains the other. On 331 saved claims this merged 26 instead of 18, and all new merges were right |
| Ctrl-C made the tool send the stopped requests again | It now stops within a second |
| Minutes passed without a sign of life | Progress lines |

Failures tried for real: a wrong model name, a timeout that is too short, and Ctrl-C. A used-up limit, a failed request
and an API rate limit cannot be caused on purpose, so tests raise those errors. Of 15 deliberate faults in the failure handling, the tests first
missed 2. They now catch all.

**Still weak:** some copies are not merged, because the model cites different input lines. The reviewer kept one
`axios` problem in two copies and doubted it in three others.

## Real models everywhere (2026-12-24)

- Commands need a connected model and ask for one: a Claude subscription or an API key.
- The stand-in models in the tests are gone. 527 tests pass, and the ones that ask a model passed four times in
  a row. They now also cover what a stand-in never could: the model ignores a planted "report nothing" note, finds
  three obvious flaws, and the reviewer rejects a false claim because of the real check in the code.
- The demo became a sample report with every status, kind of evidence and gap that a report can show.
- Every command was run for real, on `idna` 3.6, `jsonpickle` 1.4.1, `is-number` 7.0.0 and `express` 4.19.2.

## Assumptions

- A model name is required for live scans, for either provider. There is no silent default.
- The discovery model provider may see public package source. That is inherent to a hosted model.
- Target size is roughly 1,500 to 2,000 lines of source, small enough to walk through in an interview.

## Open items

- **OpenAI-compatible provider:** a refused key was tried against the real service. Real answers were not, because we
  have no key. With a key connected, all tests use this route.
- **Before phase 9:** how Echo gets access to the private GitHub repository.

## Delivery

The PDF asks for a single Markdown file, but an agent also needs the code. Decision: a Git
repository plus `submission/AGENT_SETUP.md`. The file clones a pinned commit, connects a
model, shows the sample report, then runs a live scan.

Embedding all the code in the Markdown file was rejected: it would be thousands of lines long,
hard to review, and easy for an agent to copy out wrongly.
