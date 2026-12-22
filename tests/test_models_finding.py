import pytest
from factories import make_candidate, make_evidence
from pydantic import ValidationError

from echo_frontier.models.finding import Finding, FindingStatus


def test_new_finding_is_unverified():
    assert Finding(candidate=make_candidate()).status is FindingStatus.AI_CANDIDATE_UNVERIFIED


def test_no_status_claims_confirmation():
    assert not [s for s in FindingStatus if "CONFIRMED" in s]


def test_bad_citations_are_kept_as_given():
    evidence = make_evidence(chunk_id="invented", cited_start=0, cited_end=-5, quote="")
    assert (evidence.cited_start, evidence.cited_end) == (0, -5)
    assert evidence.path is None and evidence.lines is None


def test_status_change_keeps_history_and_original():
    original = Finding(candidate=make_candidate())
    changed = original.with_status(
        FindingStatus.NEEDS_MORE_EVIDENCE, stage="prioritization", reason="confidence 35"
    )
    assert original.history == ()
    assert changed.candidate == original.candidate
    assert changed.history[0].reason == "confidence 35"


@pytest.mark.parametrize("final", [s for s in FindingStatus if s.is_removed])
def test_removed_findings_cannot_come_back(final):
    removed = Finding(candidate=make_candidate()).with_status(final, stage="test", reason="test")
    with pytest.raises(ValueError, match="is final"):
        removed.with_status(FindingStatus.AI_CANDIDATE_UNVERIFIED, stage="test", reason="test")


def test_candidate_is_immutable():
    with pytest.raises(ValidationError, match="frozen"):
        make_candidate().severity = "critical"


@pytest.mark.parametrize("confidence", [-1, 101])
def test_scores_stay_between_0_and_100(confidence):
    with pytest.raises(ValidationError):
        make_candidate(model_reported_confidence=confidence)
