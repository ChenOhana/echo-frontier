"""Prints results to the terminal, complete and wrapped. Nothing is cut off."""

import shutil
import textwrap
from collections import Counter

import typer

from .models.assessment import Queue
from .models.finding import EvidenceRole, EvidenceStatus, Finding, FindingStatus, ReviewVerdict
from .models.source import CoverageStatus, ScanCoverage
from .orchestrator import ScanResult

_MAX_WIDTH = 100
_LABEL = 14

_ROLES = {
    EvidenceRole.SOURCE: "Input enters",
    EvidenceRole.PROPAGATION: "Passed on",
    EvidenceRole.SINK: "Dangerous use",
    EvidenceRole.MITIGATION: "Existing check",
    EvidenceRole.CONTEXT: "Context",
}
_VERDICTS = {
    ReviewVerdict.RETAIN: "tried to disprove it, and could not",
    ReviewVerdict.DOWNGRADE: "found it doubtful",
    ReviewVerdict.REJECT: "says it is wrong",
}
_REMOVALS = {
    FindingStatus.REJECTED_INVALID_EVIDENCE: "Invalid evidence",
    FindingStatus.REJECTED_BY_REVIEW: "Rejected by the reviewer",
    FindingStatus.MERGED_DUPLICATE: "Duplicate",
}
_COLORS = {"critical": "red", "high": "red", "medium": "yellow"}


def row(label: str, value: str) -> None:
    """Print a label and its text, wrapped under itself."""
    _wrap(value, first=f"{label:<{_LABEL}} ", rest=" " * (_LABEL + 1))


def heading(text: str) -> None:
    typer.echo("")
    typer.secho(text, bold=True)


def print_coverage(coverage: ScanCoverage) -> None:
    share = coverage.lines_analyzed / coverage.lines_total if coverage.lines_total else 0
    row("  Status", coverage.status)
    row("  Files", f"{coverage.files_analyzed:,} of {coverage.files_total:,} readable source files "
                   f"({coverage.files_in_package:,} files in the package)")  # fmt: skip
    # Rounded down, so that an incomplete scan never shows as 100%.
    row("  Lines", f"{coverage.lines_analyzed:,} of {coverage.lines_total:,} ({int(share * 100)}%)")
    row("  Chunks", f"{coverage.chunks_analyzed:,} of {coverage.chunks_total:,}")
    if coverage.files_unread:
        row("  Unread", f"{coverage.files_unread:,} more files, not counted above (see gaps)")
    counts = Counter(skip.reason for skip in coverage.skipped)
    for gap, label in ((True, "  Gaps"), (False, "  Left out")):
        reasons = [
            f"{count:,} {reason.replace('_', ' ')}"
            for reason, count in counts.most_common()
            if reason.is_gap is gap
        ]
        if reasons:
            row(label, ", ".join(reasons))
    if coverage.status is CoverageStatus.INCONCLUSIVE:
        row("", "No readable code. This says nothing about the package's safety.")


def print_scan(result: ScanResult) -> None:
    """Show the result first, then every finding in full, then what was removed or left out."""
    discovery, reviewed = result.discovery, result.reviewed
    findings = result.findings
    removed = [f for f in findings if f.status.is_removed]
    queues = {
        queue: [f for f in findings if f.prioritization and f.prioritization.queue is queue]
        for queue in Queue
    }
    actionable, watchlist = queues[Queue.ACTIONABLE], queues[Queue.WATCHLIST]

    row("Package", str(result.artifact.ref))
    row("Discovery", ", ".join(discovery.models) or "no model answered")
    row("Review", ", ".join(reviewed.models) or "none, so no claim was challenged")
    if result.coverage.status is not CoverageStatus.INCONCLUSIVE:
        row("Result", f"{len(actionable)} to look at, {len(watchlist)} on the watchlist, {len(removed)} removed. "
                      "None is confirmed.")  # fmt: skip
        if not findings:
            row("", "No candidates were reported. That does not mean the package is safe.")

    number = 0
    for title, group in (
        ("LOOK AT FIRST, UNVERIFIED", actionable),
        ("WATCHLIST, NEEDS MORE EVIDENCE", watchlist),
    ):
        if group:
            _rule(f"{title} ({len(group)})")
        for finding in group:
            number += 1
            _print_finding(number, finding)

    if removed:
        _rule(f"REMOVED ({len(removed)})")
        for finding in removed:
            heading(finding.candidate.title)
            _text(f"{_REMOVALS[finding.status]}: {_reason(finding, findings)}")

    if discovery.dismissed:
        _rule(f"SEEN BY THE MODEL, BUT NOT REPORTED ({len(discovery.dismissed)})")
        for item in discovery.dismissed:
            typer.echo("")
            _text(f"{item.path}:{item.line}" if item.line else "The cited line does not exist")
            _text(item.operation, 5)
            _text(f"Why not: {item.reason}", 5)

    _rule("COVERAGE")
    print_coverage(result.coverage)
    for error in discovery.errors + reviewed.errors:
        row("  Problem", error)


def _print_finding(number: int, finding: Finding) -> None:
    claim, review = finding.candidate, finding.review
    typer.echo("")
    _wrap(claim.title, first=f"{number}. ", rest="   ", bold=True)
    severity = typer.style(claim.severity.upper(), fg=_COLORS.get(claim.severity), bold=True)
    typer.echo(f"   {severity}  {claim.family.replace('_', ' ')}  ({claim.candidate_id})")
    if review and review.suggested_severity and review.suggested_severity is not claim.severity:
        _text(f"The reviewer suggests {review.suggested_severity.upper()} instead.")
    if score := finding.prioritization:
        _text(f"Priority {score.priority:g} of 100")
    for change in finding.history:
        flagged = change.status is FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
        label = "PRIVATE REVIEW REQUIRED" if flagged else f"On the watchlist after {change.stage}"
        _text(f"{label}: {change.reason}")

    _section("What could happen", claim.impact)
    _section("What an attacker controls", claim.attacker_input)
    _section("How it works", claim.reasoning)
    _bullets("Only if", claim.preconditions)

    valid = sum(check.status is EvidenceStatus.VALID for check in finding.evidence_checks)
    _subheading(f"Evidence: {valid} of {len(finding.evidence_checks)} quotes match the file")
    for check in finding.evidence_checks:
        item = claim.evidence[check.evidence_index]
        note = "" if check.status is EvidenceStatus.VALID else f"  [{check.status.replace('_', ' ')}]"
        if check.observed_lines:
            note += f" really at line {check.observed_lines.start}"
        line = f":{item.lines.start}" if item.lines else ""
        _text(f"{_ROLES[item.role]:<15} {item.path}{line}{note}", 5)
        for code in textwrap.dedent(item.quote).split("\n"):
            _text(code, 21)

    if review:
        _subheading(f"Reviewer ({review.reviewer_model}) {_VERDICTS[review.verdict]}")
        _text(review.rationale, 5)
        _bullets("The reviewer's answers", (
            f"Input reaches the dangerous code: {review.data_flow_exists}",
            f"An attacker can control the input: {review.input_attacker_controlled}",
            f"Something in the code stops it: {review.effective_controls_exist}",
            f"The impact is plausible: {review.impact_plausible}",
        ))  # fmt: skip
        _bullets("Still to check", review.missing_evidence)
    else:
        _section("Reviewer", "Not reviewed.")
    if score := finding.prioritization:
        _subheading(f"Why priority {score.priority:g}")
        _text(f"{score.rationale} = {score.priority:g}", 5)
        _wrap(f"Severity {score.severity.score:g}: {score.severity.rationale}", "     - ", "       ")
        _wrap(f"Reachability {score.reachability.score:g}: {score.reachability.rationale}", "     - ", "       ")
        _wrap(f"Confidence {score.confidence.score:g}:", "     - ", "       ")
        for line in score.confidence.rationale.split("\n"):
            _wrap(line, "         ", "           ")
    _bullets("Checks the first model considered", claim.mitigations_considered)
    _bullets("Why it may be wrong", claim.false_positive_considerations)


def _reason(finding: Finding, findings: tuple[Finding, ...]) -> str:
    """The recorded reason. For a duplicate, name the other finding by its title."""
    other = next((f for f in findings if f.candidate.candidate_id == finding.merged_into), None)
    return f"same as “{other.candidate.title}”" if other else finding.history[-1].reason


def _rule(title: str) -> None:
    typer.echo("")
    typer.secho(f"── {title} ".ljust(_width(), "─"), bold=True)


def _subheading(text: str) -> None:
    typer.echo("")
    _text(text, bold=True)


def _section(title: str, text: str) -> None:
    _subheading(title)
    _text(text, 5)


def _bullets(title: str, items: tuple[str, ...]) -> None:
    if items:
        _subheading(title)
        for item in items:
            _wrap(item, first="     - ", rest="       ")


def _text(text: str, indent: int = 3, bold: bool = False) -> None:
    _wrap(text, first=" " * indent, rest=" " * indent, bold=bold)


def _width() -> int:
    return max(60, min(shutil.get_terminal_size((_MAX_WIDTH, 24)).columns, _MAX_WIDTH))


def _wrap(text: str, first: str, rest: str, bold: bool = False) -> None:
    """Wrap without losing text. Package and model text is untrusted: no control characters."""
    prefix = first
    for paragraph in text.split("\n"):
        clean = "".join(c if c.isprintable() else " " for c in paragraph).rstrip()
        lines = textwrap.wrap(
            clean,
            _width(),
            initial_indent=prefix,
            subsequent_indent=rest,
            break_on_hyphens=False,
            replace_whitespace=False,
        )
        for line in lines or [prefix.rstrip()]:
            typer.secho(line, bold=bold)
        prefix = rest
