import pytest
from factories import cite, make_candidate, make_inventory, make_ref

from echo_frontier.advisory import draft_advisory
from echo_frontier.models.finding import ReviewerAssessment, VulnerabilityFamily
from echo_frontier.prioritization import prioritize
from echo_frontier.validation import validate

SHA = "a" * 64
FILES = make_inventory({"lib/secret-file.js": "runCommand(payload)\n"})


def scored(quote="runCommand(payload)", **overrides):
    evidence = (cite("sink", "lib/secret-file.js", 1, quote),)
    return prioritize(validate([make_candidate(evidence=evidence, **overrides)], FILES))[0]


@pytest.mark.parametrize("family", VulnerabilityFamily)
def test_every_family_has_careful_wording(family):
    draft = draft_advisory(scored(family=family), SHA)
    assert draft.summary.startswith("synthetic-pkg 1.0.0 may ")
    assert draft.title.startswith("[SYNTHETIC] Possible ")
    assert draft.when_affected.startswith("You may be affected if ")
    assert " could " in draft.potential_impact or " depends " in draft.potential_impact
    assert len(draft.proposed_mitigations) >= 3


def test_nothing_the_model_wrote_reaches_the_customer():
    fields = ("title", "severity_rationale", "attacker_input", "sensitive_operation", "impact")
    more = ("security_boundary", "reasoning")
    lists = ("preconditions", "mitigations_considered", "false_positive_considerations")
    finding = scored(
        **{name: "LEAK CVE-2026-1 fixed in 2.0" for name in fields + more},
        **{name: ("LEAK",) for name in lists},
    )
    text = draft_advisory(finding, SHA).model_dump_json()
    for leak in ("LEAK", "CVE", "2.0", "secret-file", "runCommand", "payload"):
        assert leak not in text


def test_the_agreed_severity_is_used():
    finding = scored(severity="critical")
    review = ReviewerAssessment(
        reviewer_model="r", verdict="retain", rationale="r", data_flow_exists="yes",
        input_attacker_controlled="yes", effective_controls_exist="no", impact_plausible="yes",
        suggested_severity="medium",
    )  # fmt: skip
    (finding,) = prioritize([finding.model_copy(update={"review": review})])
    assert draft_advisory(finding, SHA).provisional_severity == "medium"


def test_a_removed_claim_gets_no_advisory():
    with pytest.raises(ValueError, match="still open"):
        draft_advisory(scored(quote="invented(code)"), SHA)


def test_drafts_can_be_told_apart():
    ids = {draft_advisory(scored(candidate_id=name), SHA).advisory_id for name in ("a", "b")}
    assert len(ids) == 2
    assert not any("CVE" in name for name in ids)
    assert make_ref().name in draft_advisory(scored(), SHA).package
