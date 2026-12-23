import pytest
from factories import cite, make_candidate, make_inventory

from echo_frontier.models.finding import FindingStatus, ReviewerAssessment
from echo_frontier.prioritization import prioritize
from echo_frontier.validation import validate

FILES = make_inventory({"a.js": "function run(name) {\nexec(name);\n}\n"})
SOURCE = cite("source", "a.js", 1, "function run(name) {")
SINK = cite("sink", "a.js", 2, "exec(name);")
STRONG = dict(
    severity="high", reachability="clear_external_path", flow_trace="complete",
    input_trust="external_shown", mitigation_analysis="none_found", evidence=(SOURCE, SINK),
)  # fmt: skip


def reviewed(**overrides):
    values = dict(
        reviewer_model="r", verdict="retain", rationale="r", data_flow_exists="yes",
        input_attacker_controlled="yes", effective_controls_exist="no", impact_plausible="yes",
    )  # fmt: skip
    return ReviewerAssessment(**(values | overrides))


def finding(review=None, **overrides):
    (result,) = validate([make_candidate(**(STRONG | overrides))], FILES)
    return result.model_copy(update={"review": review})


def score(review=None, **overrides):
    (result,) = prioritize([finding(review, **overrides)])
    return result.prioritization


def test_the_formulas():
    result = score(reviewed(), flow_trace="partial", input_trust="external_assumed")
    confidence = result.confidence
    parts = (
        confidence.evidence_integrity,
        confidence.source_to_sink,
        confidence.trust_boundary,
        confidence.mitigation_analysis,
    )
    assert parts == (100, 60, 60, 100)
    assert confidence.score == pytest.approx(0.3 * 100 + 0.3 * 60 + 0.2 * 60 + 0.2 * 100)
    assert result.priority == pytest.approx(0.45 * 80 + 0.30 * 100 + 0.25 * 80)
    assert result.rationale == "0.45 × 80 severity + 0.30 × 100 reachability + 0.25 × 80 confidence"


def test_the_models_own_confidence_changes_nothing():
    assert score(model_reported_confidence=1) == score(model_reported_confidence=100)


def test_an_unproven_path_cannot_beat_a_well_supported_claim():
    weak = score(reviewed(), severity="critical", evidence=(SINK,))
    strong = score(reviewed())
    assert weak.reachability.score == 50
    assert weak.confidence.evidence_integrity == 50
    assert "not both verified" in weak.reachability.rationale
    assert weak.priority < strong.priority


def test_a_source_quote_at_the_wrong_line_does_not_prove_the_path():
    result = score(reviewed(), evidence=(cite("source", "a.js", 3, "function run(name) {"), SINK))
    assert result.reachability.score == 50
    assert "not both verified" in result.reachability.rationale


@pytest.mark.parametrize(
    ("suggested", "level"), [("medium", "medium"), ("critical", "high"), (None, "high")]
)
def test_the_lower_severity_counts(suggested, level):
    severity = score(reviewed(suggested_severity=suggested)).severity
    assert severity.level == level
    assert (suggested or "") in severity.rationale


@pytest.mark.parametrize(
    ("answer", "reachability", "part", "value"),
    [
        ({"input_attacker_controlled": "uncertain"}, 75, "trust_boundary", 60),
        ({"input_attacker_controlled": "no"}, 25, "trust_boundary", 0),
        ({"data_flow_exists": "uncertain"}, 50, "source_to_sink", 50),
        ({"data_flow_exists": "no"}, 0, "source_to_sink", 0),
        ({"effective_controls_exist": "uncertain"}, 75, "mitigation_analysis", 50),
        ({"effective_controls_exist": "yes"}, 0, "mitigation_analysis", 0),
    ],
)
def test_reviewer_doubts_lower_the_score_and_are_named(answer, reachability, part, value):
    result = score(reviewed(**answer))
    assert result.reachability.score == reachability
    assert getattr(result.confidence, part) == value
    assert "the reviewer" in result.reachability.rationale
    assert "the reviewer" in result.confidence.rationale


def test_the_reviewer_cannot_raise_a_score():
    weak = dict(flow_trace="asserted", input_trust="unknown", reachability="unusual_or_privileged")
    result = score(reviewed(), **weak)
    assert (result.reachability.score, result.confidence.source_to_sink) == (25, 20)


def test_an_unreviewed_claim_cannot_count_as_well_supported():
    confidence = score().confidence
    assert confidence.source_to_sink == confidence.trust_boundary == 70
    assert "not reviewed" in confidence.rationale


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        (
            dict(evidence=(SINK,), flow_trace="asserted", input_trust="unknown", mitigation_analysis="not_analysed"),
            "Confidence is 31, below 40",
        ),
        (dict(reachability="unreachable_or_mitigated"), "No way for an attacker"),
        (dict(severity="informational"), "informational"),
    ],
)
def test_weak_claims_go_to_the_watchlist(overrides, reason):
    (result,) = prioritize([finding(**overrides)])
    assert result.prioritization.queue == "watchlist"
    assert result.status == "NEEDS_MORE_EVIDENCE"
    assert reason in result.history[-1].reason


def test_an_earlier_downgrade_is_not_undone_by_a_high_score():
    weak = finding(reviewed()).with_status(
        FindingStatus.NEEDS_MORE_EVIDENCE, stage="review", reason="doubt"
    )
    (result,) = prioritize([weak])
    assert result.prioritization.queue == "watchlist"
    assert [change.reason for change in result.history] == ["doubt"]


def test_only_strong_reviewed_real_claims_need_private_review():
    flag = "POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED"

    def status(review, **overrides):
        return prioritize([finding(review, **overrides)])[0].status

    assert status(reviewed(), synthetic=False) == flag
    assert status(reviewed(), synthetic=True) != flag
    assert status(None, synthetic=False) != flag
    assert status(reviewed(suggested_severity="medium"), synthetic=False) != flag
    assert status(reviewed(data_flow_exists="no"), synthetic=False) == "NEEDS_MORE_EVIDENCE"


@pytest.mark.parametrize(
    ("trust", "confidence", "flagged"), [("unknown", 68, False), ("external_assumed", 74, True)]
)
def test_private_review_needs_strong_confidence(trust, confidence, flagged):
    (result,) = prioritize([
        finding(
            reviewed(), synthetic=False, flow_trace="partial", input_trust=trust,
            mitigation_analysis="insufficient",
        )
    ])  # fmt: skip
    assert result.prioritization.confidence.score == confidence
    assert (result.status == "POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED") is flagged


def test_order_is_queue_then_priority_then_removed():
    watch = finding(reviewed(), candidate_id="watch", severity="critical").with_status(
        FindingStatus.NEEDS_MORE_EVIDENCE, stage="review", reason="doubt"
    )
    removed = finding(candidate_id="gone", evidence=(cite("sink", "a.js", 2, "invented()"),))
    ranked = prioritize([
        removed,
        watch,
        finding(candidate_id="low", severity="low"),
        finding(candidate_id="high"),
    ])  # fmt: skip
    assert [f.candidate.candidate_id for f in ranked] == ["high", "low", "watch", "gone"]
    assert ranked[2].prioritization.priority > ranked[0].prioritization.priority
    assert ranked[-1].prioritization is None
