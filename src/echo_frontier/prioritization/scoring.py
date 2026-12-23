"""Scores decide what a human looks at first. They are not a probability and not CVSS.

Every number comes from a table below. The reviewer can only lower a score, and the
first model's own confidence is never used.
"""

from collections.abc import Sequence

from ..models.assessment import (
    ConfidenceAssessment,
    PrioritizationResult,
    Queue,
    Reachability,
    ReachabilityAssessment,
    Severity,
    SeverityAssessment,
)
from ..models.finding import (
    EvidenceRole,
    EvidenceStatus,
    Finding,
    FindingStatus,
    FlowTrace,
    InputTrust,
    MitigationAnalysis,
    ReviewAnswer,
)

STAGE = "prioritization"

SEVERITY = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 80,
    Severity.MEDIUM: 60,
    Severity.LOW: 40,
    Severity.INFORMATIONAL: 20,
}
REACHABILITY = {
    Reachability.CLEAR_EXTERNAL_PATH: 100,
    Reachability.EXPOSED_PARTIAL_PATH: 75,
    Reachability.PLAUSIBLE_UNKNOWN_CONTEXT: 50,
    Reachability.UNUSUAL_OR_PRIVILEGED: 25,
    Reachability.UNREACHABLE_OR_MITIGATED: 0,
}
FLOW = {FlowTrace.COMPLETE: 100, FlowTrace.PARTIAL: 60, FlowTrace.ASSERTED: 20}
TRUST = {
    InputTrust.EXTERNAL_SHOWN: 100,
    InputTrust.EXTERNAL_ASSUMED: 60,
    InputTrust.UNKNOWN: 30,
    InputTrust.LOCAL_OR_PRIVILEGED: 20,
}
MITIGATION = {
    MitigationAnalysis.NONE_FOUND: 100,
    MitigationAnalysis.INSUFFICIENT: 70,
    MitigationAnalysis.NOT_ANALYSED: 20,
    MitigationAnalysis.EFFECTIVE: 0,
}

# Confidence: evidence, source to sink, trust boundary, mitigations.
CONFIDENCE_WEIGHTS = (0.30, 0.30, 0.20, 0.20)
# Priority: severity, reachability, confidence.
PRIORITY_WEIGHTS = (0.45, 0.30, 0.25)

MIN_CONFIDENCE = 40  # below this, a finding goes to the watchlist
STRONG_CONFIDENCE = 70  # needed, with high severity, for the private-review flag

_UNREVIEWED_CAP = 70  # a claim that nobody challenged cannot count as well supported
_NO_PATH_CAP = 50  # the path is not proven unless both ends of it are


def prioritize(findings: Sequence[Finding]) -> list[Finding]:
    """Score what is left and put the most urgent first. Removed findings stay, unscored, last."""
    left = [_prioritize(f) for f in findings if not f.status.is_removed]
    left.sort(key=_order)
    return left + [f for f in findings if f.status.is_removed]


def _order(finding: Finding) -> tuple[bool, float, float, str]:
    result = finding.prioritization
    return (
        result.queue is Queue.WATCHLIST,
        -result.priority,
        -result.confidence.score,
        finding.candidate.candidate_id,
    )


def _prioritize(finding: Finding) -> Finding:
    severity = _severity(finding)
    reachability = _reachability(finding)
    confidence = _confidence(finding)
    parts = (severity.score, reachability.score, confidence.score)
    priority = round(sum(w * p for w, p in zip(PRIORITY_WEIGHTS, parts, strict=True)), 1)

    problem = _watchlist_reason(finding, severity, reachability, confidence)
    if problem and finding.status is not FindingStatus.NEEDS_MORE_EVIDENCE:
        finding = finding.with_status(
            FindingStatus.NEEDS_MORE_EVIDENCE, stage=STAGE, reason=problem
        )
    elif not problem and _needs_private_review(finding, severity, confidence):
        finding = finding.with_status(
            FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED,
            stage=STAGE,
            reason="Severe, well supported, and kept by the reviewer. It is not confirmed, and "
            "published advisories were not checked. Share it only privately.",
        )
    result = PrioritizationResult(
        severity=severity,
        reachability=reachability,
        confidence=confidence,
        priority=priority,
        queue=Queue.WATCHLIST if problem else Queue.ACTIONABLE,
        rationale=" + ".join(
            f"{w:.2f} × {p:g} {name}"
            for w, p, name in zip(
                PRIORITY_WEIGHTS, parts, ("severity", "reachability", "confidence"), strict=True
            )
        ),
    )
    return finding.model_copy(update={"prioritization": result})


def _severity(finding: Finding) -> SeverityAssessment:
    """Take the lower of the two opinions: a high rank needs both models to agree."""
    claimed = finding.candidate.severity
    suggested = finding.review.suggested_severity if finding.review else None
    level, rationale = claimed, finding.candidate.severity_rationale
    if suggested and SEVERITY[suggested] < SEVERITY[claimed]:
        level = suggested
        rationale = f"The first model said {claimed}, the reviewer {suggested}. The lower one counts."
    elif suggested and suggested is not claimed:
        rationale = f"The reviewer suggests {suggested}, but a reviewer cannot raise a score."
    return SeverityAssessment(level=level, score=SEVERITY[level], rationale=rationale)


def _reachability(finding: Finding) -> ReachabilityAssessment:
    claimed = finding.candidate.reachability
    caps: list[tuple[int, str]] = []
    if not _path_is_verified(finding):
        caps.append((_NO_PATH_CAP, "the input and the dangerous operation are not both verified"))
    if review := finding.review:
        caps += _review_caps(
            (review.data_flow_exists, ReviewAnswer.NO, 50, 0, "that the input gets there"),
            (review.input_attacker_controlled, ReviewAnswer.NO, 75, 25, "that an attacker controls the input"),
            (review.effective_controls_exist, ReviewAnswer.YES, 75, 0, "that nothing stops the attack"),
        )  # fmt: skip
    score, rationale = _apply(REACHABILITY[claimed], caps)
    level = next(name for name, value in REACHABILITY.items() if value == score)
    text = f"Claimed: {claimed.replace('_', ' ')}."
    return ReachabilityAssessment(level=level, score=score, rationale=f"{text} {rationale}".strip())


def _confidence(finding: Finding) -> ConfidenceAssessment:
    claim, review = finding.candidate, finding.review
    checks = finding.evidence_checks
    valid = sum(check.status is EvidenceStatus.VALID for check in checks)
    path_caps = [] if _path_is_verified(finding) else [(_NO_PATH_CAP, "path not verified")]
    unreviewed = [] if review else [(_UNREVIEWED_CAP, "not reviewed")]

    # Real quotes prove that the code exists, not that the bug does. So this is one part of four.
    evidence, why_evidence = _apply(round(100 * valid / len(checks)) if checks else 0, path_caps)
    flow_caps, trust_caps, mitigation_caps = list(unreviewed), list(unreviewed), list(unreviewed)
    if review:
        no, yes = ReviewAnswer.NO, ReviewAnswer.YES
        flow_caps += _review_caps((review.data_flow_exists, no, 50, 0, "the path"))
        trust_caps += _review_caps((review.input_attacker_controlled, no, 60, 0, "attacker control"))
        mitigation_caps += _review_caps((review.effective_controls_exist, yes, 50, 0, "missing protection"))
    flow, why_flow = _apply(FLOW[claim.flow_trace], path_caps + flow_caps)
    trust, why_trust = _apply(TRUST[claim.input_trust], trust_caps)
    mitigation, why_mitigation = _apply(MITIGATION[claim.mitigation_analysis], mitigation_caps)

    parts = (evidence, flow, trust, mitigation)
    lines = (
        f"Evidence {evidence}: {valid} of {len(checks)} quotes match. {why_evidence}",
        f"Path to the operation {flow}: {claim.flow_trace.replace('_', ' ')}. {why_flow}",
        f"Attacker input {trust}: {claim.input_trust.replace('_', ' ')}. {why_trust}",
        f"Protections {mitigation}: {claim.mitigation_analysis.replace('_', ' ')}. {why_mitigation}",
    )
    return ConfidenceAssessment(
        evidence_integrity=evidence,
        source_to_sink=flow,
        trust_boundary=trust,
        mitigation_analysis=mitigation,
        score=round(sum(w * p for w, p in zip(CONFIDENCE_WEIGHTS, parts, strict=True)), 1),
        rationale="\n".join(line.strip() for line in lines),
    )


def _review_caps(*answers: tuple[ReviewAnswer, ReviewAnswer, int, int, str]) -> list[tuple[int, str]]:
    """For each answer: the bad one, the cap if uncertain, the cap if bad, and what it is about."""
    caps = []
    for answer, bad, if_uncertain, if_bad, subject in answers:
        if answer is ReviewAnswer.UNCERTAIN:
            about = "" if subject.startswith("that ") else "about "
            caps.append((if_uncertain, f"the reviewer is not sure {about}{subject}"))
        elif answer is bad:
            caps.append((if_bad, f"the reviewer disputes {subject}"))
    return caps


def _apply(score: int, caps: list[tuple[int, str]]) -> tuple[int, str]:
    """Lower the score to the strictest cap, and name every cap that mattered."""
    binding = [(cap, reason) for cap, reason in caps if cap < score]
    if not binding:
        return score, ""
    return min(cap for cap, _ in binding), f"Lowered: {', '.join(reason for _, reason in binding)}."


def _path_is_verified(finding: Finding) -> bool:
    verified = {
        finding.candidate.evidence[check.evidence_index].role
        for check in finding.evidence_checks
        if check.status is EvidenceStatus.VALID
    }
    return {EvidenceRole.SOURCE, EvidenceRole.SINK} <= verified


def _watchlist_reason(
    finding: Finding,
    severity: SeverityAssessment,
    reachability: ReachabilityAssessment,
    confidence: ConfidenceAssessment,
) -> str | None:
    if finding.status is FindingStatus.NEEDS_MORE_EVIDENCE:
        return finding.history[-1].reason
    if confidence.score < MIN_CONFIDENCE:
        return f"Confidence is {confidence.score:g}, below {MIN_CONFIDENCE}."
    if reachability.score == 0:
        return "No way for an attacker to reach it was shown."
    if severity.level is Severity.INFORMATIONAL:
        return "It is informational only."
    return None


def _needs_private_review(
    finding: Finding, severity: SeverityAssessment, confidence: ConfidenceAssessment
) -> bool:
    return (
        not finding.candidate.synthetic
        and severity.score >= SEVERITY[Severity.HIGH]
        and confidence.score >= STRONG_CONFIDENCE
        and finding.review is not None  # doubted claims are already on the watchlist
    )
