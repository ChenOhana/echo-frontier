"""Measure discovery on packages with a known answer.

    uv run python evals/run.py LABEL [--group GROUP] [--only NAME@VERSION]

Groups in cases.json:
- tuning: used while adjusting the prompt
- held_out: published long ago, but not used for the prompt
- after_cutoff: advisory published after the training data of the model we tested ends

Some versions have no advisory: fixed versions of the same packages, and simple
packages. This calls the configured model for every case.

FOUND means that a candidate has the expected family. Read the candidate to know
whether it is the published problem. Results go to reports/, which Git ignores,
because a candidate can describe an unpublished one.
"""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from echo_frontier.config import Limits, LLMSettings
from echo_frontier.connect import connected_settings
from echo_frontier.discovery import discover
from echo_frontier.errors import EchoFrontierError
from echo_frontier.llm import create_provider
from echo_frontier.models.package import PackageRef
from echo_frontier.orchestrator import load_source

HERE = Path(__file__).parent


def run_case(case: dict, settings: LLMSettings) -> dict:
    ref = PackageRef(**{key: case[key] for key in ("ecosystem", "name", "version")})
    limits = Limits()
    try:
        artifact, _, source = load_source(ref, limits)
        llm = create_provider(settings, settings.model)
        discovery = discover(
            artifact, source, llm, max_request_chars=limits.max_request_chars, concurrency=4
        )
    except EchoFrontierError as error:
        return case | {"error": str(error)}
    return case | {
        "error": "; ".join(discovery.errors),
        "found": any(c.family in case["expect"] for c in discovery.candidates),
        "discovery": discovery.model_dump(mode="json"),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("label")
    parser.add_argument("--group", action="append")
    parser.add_argument("--only", action="append", metavar="NAME@VERSION")
    parser.add_argument("--skip", action="append", default=[], metavar="NAME@VERSION")
    args = parser.parse_args()

    settings = connected_settings()
    cases = [
        case
        for case in json.loads((HERE / "cases.json").read_text())
        if (not args.group or case["group"] in args.group)
        and (not args.only or f"{case['name']}@{case['version']}" in args.only)
        and f"{case['name']}@{case['version']}" not in args.skip
    ]
    with ThreadPoolExecutor(max_workers=5) as pool:
        rows = list(pool.map(lambda case: run_case(case, settings), cases))

    folder = HERE.parent / "reports" / "evals"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{args.label}.json").write_text(json.dumps(rows, indent=2))

    known = [row for row in rows if row["expect"]]
    others = [row for row in rows if not row["expect"]]
    for row in rows:
        families = [c["family"] for c in row.get("discovery", {}).get("candidates", [])]
        verdict = ("FOUND " if row.get("found") else "MISSED") if row["expect"] else "      "
        name = f"{row['name']}@{row['version']}"
        print(f"{verdict} {name:<30} {len(families)} candidates {', '.join(families)} {row['error']}")
    print(f"\nKnown problems found: {sum(bool(r.get('found')) for r in known)} of {len(known)}")
    extra = sum(len(r.get("discovery", {}).get("candidates", [])) for r in others)
    print(f"Candidates in {len(others)} versions without an advisory: {extra}")


if __name__ == "__main__":
    main()
