import json
import re
import stat

import pytest
from factories import cite, make_candidate, make_inventory
from markdown_it import MarkdownIt
from test_models_report import make_report

from echo_frontier.advisory import draft_advisory
from echo_frontier.config import Limits
from echo_frontier.models.finding import DismissedOperation, FindingStatus, ReviewerAssessment
from echo_frontier.models.source import SkippedFile
from echo_frontier.orchestrator import scan_demo
from echo_frontier.prioritization import prioritize
from echo_frontier.reporting import render, save
from echo_frontier.reporting.escape import block, inline
from echo_frontier.validation import validate

PRIVATE = FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
HOSTILE = [
    "![x](https://evil.example/a.png)",
    "[click](https://evil.example)",
    r"\[click\](https://evil.example) \<b> \\[x\\](y) !\[x](y)",
    "<img src=https://evil.example>",
    "<!-- hidden",
    "https://evil.example www.evil.example <https://evil.example>",
    "\n\n# Fake heading\n\nFake\n====\n\n---\n",
    "\n```\n# escaped the block\n~~~\n",
    "| a | b |\n|---|---|\n| c | d |",
    "`` ` ``` <b>x</b> `![x](y)` \\`<img src=x>`",
    "**![x](https://evil.example)** ** a ** ***b***",
    "\n    indented code\n> quote\n1. one\n+ two\n[ref]: https://evil.example\n[ref]",
    "\x1b[2J\u202egnp.exe\u2028\u0085&lt;b&gt; &#60;b&#62;",
]


def report_with(text, *, synthetic=True):
    """A report in which the package and the model put `text` in every free field."""
    names = ("title", "severity_rationale", "attacker_input", "impact", "reasoning")
    lists = ("preconditions", "mitigations_considered", "false_positive_considerations")
    quote = f"exec(cmd) {text}"
    evidence = cite("sink", "a.js", 1, quote, end=len(quote.split("\n")) + 1)
    evidence = evidence.model_copy(update={"explanation": text})
    claim = make_candidate(
        **dict.fromkeys(names, text), **dict.fromkeys(lists, (text,)), evidence=(evidence,),
        synthetic=synthetic,
    )  # fmt: skip
    review = ReviewerAssessment(
        reviewer_model=f"r {text}", verdict="retain", rationale=text, data_flow_exists="yes",
        input_attacker_controlled="uncertain", effective_controls_exist="no",
        impact_plausible="yes", missing_evidence=(text,),
    )  # fmt: skip
    (finding,) = validate([claim], make_inventory({"a.js": quote + "\n\n"}))
    (finding,) = prioritize([finding.model_copy(update={"review": review})])
    finding = finding.model_copy(update={"advisory": draft_advisory(finding)})
    report = make_report(finding)
    metadata = report.artifact.metadata.model_copy(update={"withdrawn_reason": text})
    skipped = (SkippedFile(path=text, reason="binary", detail=text),)
    return report.model_copy(
        update={
            "artifact": report.artifact.model_copy(update={"metadata": metadata}),
            "coverage": report.coverage.model_copy(update={"skipped": skipped}),
            "metadata": report.metadata.model_copy(update={"errors": (text,)}),
            "dismissed": (DismissedOperation(operation=text, reason=text),),
        }
    )


def tokens(markdown):
    parsed = MarkdownIt("commonmark").enable(["table", "strikethrough"]).parse(markdown)
    return [t for token in parsed for t in (token, *(token.children or ()))]


@pytest.mark.parametrize("text", [*HOSTILE, "\n".join(HOSTILE)])
def test_package_and_model_text_cannot_change_the_report(text):
    markdown = render(report_with(text))
    found, normal = tokens(markdown), tokens(render(report_with("plain")))
    kinds = [token.type for token in found]
    for active in ("link_open", "image", "html_inline", "html_block", "code_block"):
        assert active not in kinds
    for structure in ("heading_open", "table_open", "fence", "blockquote_open", "hr", "ordered_list_open"):
        assert kinds.count(structure) == [t.type for t in normal].count(structure), structure
    prose = re.sub(r"^(`{3,})text\n.*?^\1$", "", markdown, flags=re.MULTILINE | re.DOTALL)
    assert not re.search(r"(?<!\\)://|www\.", re.sub(r"`[^`\n]+`", "", prose))
    assert all(c.isprintable() or c == "\n" for c in markdown)


def test_text_cannot_add_a_table_cell():
    assert inline("a | b \\| c") == r"a \| b \\\| c"


def test_simple_formatting_from_the_reviewer_survives():
    text = "I could not.\n- **Flow:** `a|b` reaches exec\n- next\n1. first"
    assert block(text) == "I could not.\n\n- **Flow:** `a|b` reaches exec\n- next\n\n1\\. first"
    assert inline("**a** `b`") == "\\*\\*a\\*\\* \\`b\\`"


def test_the_report_answers_what_a_reader_needs():
    report = scan_demo(Limits())
    text = render(report)
    order = [
        "CONFIDENTIAL", "SYNTHETIC DEMO", "## Executive summary",
        "1 to look at, 1 on the watchlist, 3 removed", "## Look at first", "2 of 2 quotes match",
        "lib/backup.js:7", "The reviewer (scripted-mock-reviewer)", "#### Why this priority",
        "#### Why it may be wrong", "## Watchlist", "suggests LOW instead", "below 40",
        "## How the ranking works", "## Draft customer advisories",
        "DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION", "gather more evidence before using",
        "## Removed claims", "says it is wrong", "quote not found", "Duplicate: same as",
        "## Seen by the model, but not reported", "## Package and scan", "SHA-256",
        "## Coverage and limitations", "cannot tell you",
    ]  # fmt: skip
    positions = [text.find(item) for item in order]
    assert -1 not in positions
    assert positions == sorted(positions)
    assert text.count("DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION") == 2


def test_an_empty_result_is_not_called_safe():
    text = render(make_report())
    assert "No candidates were reported. That does not mean the package is safe." in text
    assert "Draft customer advisories" not in text


def test_a_likely_unknown_vulnerability_is_flagged_first():
    (finding,) = report_with("plain", synthetic=False).findings
    flagged = finding.model_copy(update={"status": PRIVATE})
    assert "Private review required" not in render(make_report(finding))
    summary = render(make_report(flagged)).split("## Look at first")[0]
    assert "**Private review required for 1.**" in summary
    assert "Do not open a public issue" in summary


def test_missing_review_and_partial_coverage_are_stated():
    report = report_with("plain")
    assert "**Coverage is partial.**" in render(report)
    assert "**No independent review.**" in render(report)
    assert "**No independent review.**" not in render(scan_demo(Limits()))


def test_a_long_list_of_gaps_says_what_it_leaves_out():
    skipped = tuple(SkippedFile(path=f"f{n}.bin", reason="binary") for n in range(130))
    report = make_report()
    report = report.model_copy(
        update={"coverage": report.coverage.model_copy(update={"skipped": skipped})}
    )
    text = render(report)
    assert "f99.bin" in text
    assert "f100.bin" not in text
    assert "30 more are not shown here" in text


def test_files_are_private_complete_and_never_overwritten(tmp_path):
    report = report_with("\n".join(HOSTILE))
    saved = save(report, tmp_path / "new" / "reports")
    assert stat.S_IMODE(saved.markdown.parent.stat().st_mode) == 0o700
    for path in saved:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = saved.json.read_text(encoding="utf-8")
    assert all(c.isprintable() or c == "\n" for c in raw)
    data = json.loads(raw)
    assert data["findings"][0]["candidate"]["reasoning"] == "\n".join(HOSTILE)
    assert data["candidate_count"] == 1
    assert "path" not in data["artifact"]
    with pytest.raises(FileExistsError):
        save(report, tmp_path / "new" / "reports")


def test_a_scoped_name_stays_inside_the_folder(tmp_path):
    report = make_report()
    ref = report.artifact.ref.model_copy(update={"name": "@scope/../../pkg"})
    report = report.model_copy(update={"artifact": report.artifact.model_copy(update={"ref": ref})})
    assert save(report, tmp_path).markdown.parent.parent == tmp_path
