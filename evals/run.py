"""Measure discovery on packages with a known answer.

    uv run python evals/run.py LABEL [NAME@VERSION ...]

Some versions have a public advisory. The others have none: fixed versions of the same
packages, and simple packages. "tuning" cases were used to adjust the prompt, and
"held_out" cases were not. This calls the configured model for every case.

FOUND means that a candidate has the expected family. Read the candidate to know
whether it is the published problem. Results go to reports/, which Git ignores,
because a candidate in a version without an advisory could be a real unpublished one.
"""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from echo_frontier.config import Limits, LLMSettings
from echo_frontier.errors import EchoFrontierError
from echo_frontier.llm import create_provider
from echo_frontier.models.package import PackageRef
from echo_frontier.orchestrator import scan_package

HERE = Path(__file__).parent


def run_case(case: dict, settings: LLMSettings) -> dict:
    ref = PackageRef(**{key: case[key] for key in ("ecosystem", "name", "version")})
    llm = create_provider(settings, settings.model)
    try:
        result = scan_package(ref, Limits(), llm, concurrency=4)
    except EchoFrontierError as error:
        return case | {"error": str(error)}
    discovery = result.discovery
    return case | {
        "error": "; ".join(discovery.errors),
        "models": discovery.models,
        "lines": f"{result.coverage.lines_analyzed}/{result.coverage.lines_total}",
        "found": any(c.family in case["expect"] for c in discovery.candidates),
        "discovery": discovery.model_dump(mode="json"),
    }


def main() -> None:
    label, names = sys.argv[1], sys.argv[2:]
    settings = LLMSettings()
    settings.require_live()
    cases = json.loads((HERE / "cases.json").read_text())
    cases = [case for case in cases if not names or f"{case['name']}@{case['version']}" in names]
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(lambda case: run_case(case, settings), cases))

    folder = HERE.parent / "reports" / "evals"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{label}.json").write_text(json.dumps(rows, indent=2))

    known = [row for row in rows if row["expect"]]
    others = [row for row in rows if not row["expect"]]
    for row in rows:
        families = [c["family"] for c in row.get("discovery", {}).get("candidates", [])]
        verdict = ("FOUND " if row.get("found") else "MISSED") if row["expect"] else "      "
        name = f"{row['name']}@{row['version']}"
        print(f"{verdict} {name:<24} {len(families)} candidates {', '.join(families)} {row['error']}")
    print(f"\nKnown problems found: {sum(bool(r.get('found')) for r in known)} of {len(known)}")
    extra = sum(len(r.get("discovery", {}).get("candidates", [])) for r in others)
    print(f"Candidates in {len(others)} versions without an advisory: {extra}")


if __name__ == "__main__":
    main()
