"""Words shared by the terminal and the HTML report, so that both say the same."""

from collections import Counter
from collections.abc import Sequence

from .models.finding import (
    EvidenceCheck,
    EvidenceRole,
    EvidenceStatus,
    Finding,
    FindingEvidence,
    FindingStatus,
    ReviewerAssessment,
    ReviewVerdict,
)
from .models.published import PublishedAdvisory
from .models.report import ScanReport
from .models.source import ScanCoverage

ROLES = {
    EvidenceRole.SOURCE: "Input enters",
    EvidenceRole.PROPAGATION: "Passed on",
    EvidenceRole.SINK: "Dangerous use",
    EvidenceRole.MITIGATION: "Existing check",
    EvidenceRole.CONTEXT: "Context",
}
VERDICTS = {
    ReviewVerdict.RETAIN: "tried to disprove it, and could not",
    ReviewVerdict.DOWNGRADE: "found it doubtful",
    ReviewVerdict.REJECT: "says it is wrong",
}
_REMOVALS = {
    FindingStatus.REJECTED_INVALID_EVIDENCE: "Invalid evidence",
    FindingStatus.REJECTED_BY_REVIEW: "Rejected by the reviewer",
    FindingStatus.MERGED_DUPLICATE: "Duplicate",
}


def spaced(value: str) -> str:
    return value.replace("_", " ")


def outcome(report: ScanReport) -> str:
    return (
        f"{len(report.actionable)} to look at, {len(report.watchlist)} on the watchlist, "
        f"{len(report.removed)} removed. None is confirmed."
    )


def removal(finding: Finding, findings: Sequence[Finding]) -> str:
    """Why a finding was removed. For a duplicate, name the other finding by its title."""
    other = next((f for f in findings if f.candidate.candidate_id == finding.merged_into), None)
    reason = f"same as “{other.candidate.title}”" if other else finding.history[-1].reason
    return f"{_REMOVALS[finding.status]}: {reason}"


def notes(finding: Finding) -> list[str]:
    """What a reader must know before the details: disagreement, doubts and flags."""
    claim, review = finding.candidate, finding.review
    lines = []
    if review and review.suggested_severity and review.suggested_severity is not claim.severity:
        lines.append(
            f"The first model says {claim.severity.upper()}. "
            f"The reviewer suggests {review.suggested_severity.upper()} instead."
        )
    for change in finding.history:
        flagged = change.status is FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
        label = "PRIVATE REVIEW REQUIRED" if flagged else f"On the watchlist after {change.stage}"
        lines.append(f"{label}: {change.reason}")
    return lines


def published_summary(report: ScanReport) -> str:
    if report.published is None:
        return "Published advisories could not be looked up. Any finding may already be public."
    count = len(report.published)
    if not count:
        return "No published advisory covers this version."
    text = f"{count} published {'advisory covers' if count == 1 else 'advisories cover'} this version."
    if maybe := sum(bool(f.maybe_published_as) for f in report.actionable + report.watchlist):
        text += f" {maybe} finding{'' if maybe == 1 else 's'} may already be public."
    return text


def already_public(finding: Finding, published: Sequence[PublishedAdvisory] | None) -> str:
    """The same type of problem is only a hint, so a person has to compare them."""
    if published is None:
        return "Not known. Published advisories could not be looked up."
    if not finding.maybe_published_as:
        return "No published advisory for this version describes this type of problem."
    names = ", ".join(finding.maybe_published_as)
    return (
        f"Maybe. Same type of problem: {names}. Compare them. If this is a different problem, "
        "treat it as unpublished and share it only privately."
    )


def quotes_summary(finding: Finding) -> str:
    valid = sum(check.status is EvidenceStatus.VALID for check in finding.evidence_checks)
    return f"{valid} of {len(finding.evidence_checks)} quotes match the file"


def location(item: FindingEvidence, check: EvidenceCheck) -> tuple[str, str]:
    """Where the model says the quote is, and what is wrong with that, if anything."""
    place = f"{item.path or 'unknown file'}{f':{item.lines.start}' if item.lines else ''}"
    note = "" if check.status is EvidenceStatus.VALID else f"[{spaced(check.status)}]"
    if check.observed_lines:
        note += f" really at line {check.observed_lines.start}"
    return place, note


def answers(review: ReviewerAssessment) -> tuple[tuple[str, str], ...]:
    return (
        ("Input reaches the dangerous code", review.data_flow_exists),
        ("An attacker can control the input", review.input_attacker_controlled),
        ("Something in the code stops it", review.effective_controls_exist),
        ("The impact is plausible", review.impact_plausible),
    )


def coverage_rows(coverage: ScanCoverage) -> list[tuple[str, str]]:
    share = coverage.lines_analyzed / coverage.lines_total if coverage.lines_total else 0
    rows = [
        ("Status", str(coverage.status)),
        (
            "Files",
            f"{coverage.files_analyzed:,} of {coverage.files_total:,} readable source files "
            f"({coverage.files_in_package:,} files in the package)",
        ),
        # Rounded down, so that an incomplete scan never shows as 100%.
        (
            "Lines",
            f"{coverage.lines_analyzed:,} of {coverage.lines_total:,} ({int(share * 100)}%)",
        ),
        ("Chunks", f"{coverage.chunks_analyzed:,} of {coverage.chunks_total:,}"),
    ]
    if coverage.files_unread:
        rows.append(("Unread", f"{coverage.files_unread:,} more files, not counted above (see gaps)"))
    counts = Counter(skip.reason for skip in coverage.skipped)
    for gap, label in ((True, "Gaps"), (False, "Left out")):
        reasons = [f"{n:,} {spaced(r)}" for r, n in counts.most_common() if r.is_gap is gap]
        if reasons:
            rows.append((label, ", ".join(reasons)))
    return rows
