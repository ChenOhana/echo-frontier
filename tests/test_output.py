import pytest
from factories import cite, make_candidate, make_inventory

from echo_frontier.config import Limits
from echo_frontier.models.finding import ReviewerAssessment
from echo_frontier.orchestrator import scan_demo
from echo_frontier.output import _print_finding, print_scan, row
from echo_frontier.validation import validate

LONG = " ".join(f"word{n}" for n in range(400)) + " END"


def flat(text):
    return " ".join(text.split())


@pytest.fixture(params=["40", "90", "300"])
def width(request, monkeypatch):
    monkeypatch.setenv("COLUMNS", request.param)


def test_no_text_is_lost_at_any_width(width, capsys):
    texts = {
        name: f"{name} {LONG}"
        for name in ("title", "impact", "attacker_input", "reasoning")
    }
    lists = {
        name: (f"{name} {LONG}",)
        for name in ("preconditions", "mitigations_considered", "false_positive_considerations")
    }
    quote = "exec(" + "x" * 2000 + ")"
    candidate = make_candidate(**texts, **lists, evidence=[cite("sink", "a.js", 1, quote)])
    (finding,) = validate([candidate], make_inventory({"a.js": quote + "\n"}))
    review = ReviewerAssessment(
        reviewer_model="r", verdict="retain", rationale=f"First.\n\nrationale {LONG}",
        data_flow_exists="yes", input_attacker_controlled="uncertain",
        effective_controls_exist="no", impact_plausible="yes", suggested_severity="low",
        missing_evidence=(f"missing {LONG}",),
    )  # fmt: skip
    _print_finding(1, finding.model_copy(update={"review": review}))
    output = capsys.readouterr().out
    for text in (*texts.values(), *(t for (t,) in lists.values()), f"rationale {LONG}", f"missing {LONG}"):
        assert text in flat(output)
    assert quote in "".join(output.split())
    assert "suggests LOW instead" in flat(output)
    assert "uncertain" in output


def test_untrusted_text_cannot_control_the_terminal(capsys):
    row("Label", "a\x1b[2J\u202eb\rc")
    assert not set("\x1b\u202e\r") & set(capsys.readouterr().out)


def test_result_comes_first_and_every_removal_has_a_reason(capsys):
    print_scan(scan_demo(Limits()))
    output = capsys.readouterr().out
    assert "1 to look at, 1 on the watchlist, 3 removed. None is confirmed." in output.split("──")[0]
    for reason in ("Invalid evidence: The sink", "Rejected by the reviewer: The path", "Duplicate: same as “"):
        assert reason in output
