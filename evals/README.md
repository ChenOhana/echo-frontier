# Evals

These measure how well the first model finds published vulnerabilities in real packages. They are a tool for
improving the prompt, not part of the automatic tests, and there is no pass mark.

## Run

```bash
uv run python evals/run.py my-label                         # everything
uv run python evals/run.py my-label --group held_out        # one group
uv run python evals/run.py my-label --only minimist@1.2.0   # one package
```

Each package takes one or more model requests, so a full run uses a lot of your limit. Results go to
`reports/evals/my-label.json`. Keep them private: a candidate can describe an unpublished vulnerability.

## Cases

`cases.json` lists 42 package versions. For 31 it names the advisory and the vulnerability family to expect. The
other 11 are fixed versions and simple packages.

| Group | Versions | Used for |
|---|---|---|
| `tuning` | 17 | Improving the prompt |
| `held_out` | 11 | Checking that the prompt also works on packages it was not tuned on |
| `after_cutoff` | 14 | Advisories newer than the model's training data, which it is less likely to remember |

## Results

Claude Opus 5.6, 22 December 2026:

| Group | Published problems found |
|---|---|
| `tuning` | 10 of 10, and 9 of 10 before the prompt was fixed |
| `held_out` | 7 of 7 |
| `after_cutoff` | 10 of 14, compared with the advisories by hand |

The reviewer, measured once on 24 December 2026 with Claude Sonnet 5.6. It got one claim for each of 28 known
problems, and the same claim for the fixed version if the dangerous line was still there (16 versions):

| Claims left in the main queue | v1.0.1, cited files only | v1.1.0, more of the package |
|---|---|---|
| Real problems | 22 of 28 | 27 of 28 |
| Already fixed problems | 2 of 16 | 3 of 16 |

Published advisories: for all 31 vulnerable versions, OSV has one of the expected type. For the other 11 it has none.

## Limits

- `run.py` prints FOUND when the family matches. That is generous: for `after_cutoff` it says 12 of 14.
- Most of these vulnerabilities are public, so the model may remember them.
- Candidates in the other 11 versions are not counted as false alarms, because nobody has checked them.
- `run.py` does not measure the reviewer or the ranking. The reviewer was measured with a separate script.
