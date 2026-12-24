"""Prints results to the terminal, complete and wrapped. Nothing is cut off."""

import shutil
import textwrap

import typer

from .models.finding import Finding
from .models.published import PublishedAdvisory
from .models.report import ScanReport
from .models.source import CoverageStatus, ScanCoverage
from .wording import (
    ROLES,
    VERDICTS,
    already_public,
    answers,
    coverage_rows,
    location,
    notes,
    outcome,
    published_summary,
    quotes_summary,
    removal,
    spaced,
)

_MAX_WIDTH = 100
_LABEL = 14

_COLORS = {"critical": "red", "high": "red", "medium": "yellow"}


def row(label: str, value: str) -> None:
    """Print a label and its text, wrapped under itself."""
    _wrap(value, first=f"{label:<{_LABEL}} ", rest=" " * (_LABEL + 1))


def heading(text: str) -> None:
    typer.echo("")
    typer.secho(text, bold=True)


def print_coverage(coverage: ScanCoverage) -> None:
    for label, value in coverage_rows(coverage):
        row(f"  {label}", value)
    if coverage.status is CoverageStatus.INCONCLUSIVE:
        row("", "No readable code. This says nothing about the package's safety.")


def print_scan(report: ScanReport) -> None:
    """Show the result first, then every finding in full, then what was removed or left out."""
    models = report.metadata
    row("Package", str(report.artifact.ref))
    row("Discovery", ", ".join(models.discovery_models) or "no model answered")
    row("Review", ", ".join(models.review_models) or "none, so no claim was challenged")
    if report.coverage.status is not CoverageStatus.INCONCLUSIVE:
        row("Result", outcome(report))
        if not report.findings:
            row("", "No candidates were reported. That does not mean the package is safe.")

    row("Published", published_summary(report))

    number = 0
    for title, group in (
        ("LOOK AT FIRST, UNVERIFIED", report.actionable),
        ("WATCHLIST, NEEDS MORE EVIDENCE", report.watchlist),
    ):
        if group:
            _rule(f"{title} ({len(group)})")
        for finding in group:
            number += 1
            _print_finding(number, finding, report.published)

    if report.removed:
        _rule(f"REMOVED ({len(report.removed)})")
        for finding in report.removed:
            heading(finding.candidate.title)
            _text(removal(finding, report.findings))

    if report.published:
        _rule(f"PUBLISHED ADVISORIES FOR THIS VERSION ({len(report.published)})")
        for advisory in report.published:
            typer.echo("")
            _text(", ".join(advisory.names))
            _text(advisory.summary, 5)

    if report.dismissed:
        _rule(f"SEEN BY THE MODEL, BUT NOT REPORTED ({len(report.dismissed)})")
        for item in report.dismissed:
            typer.echo("")
            _text(f"{item.path}:{item.line}" if item.line else "The cited line does not exist")
            _text(item.operation, 5)
            _text(f"Why not: {item.reason}", 5)

    _rule("COVERAGE")
    print_coverage(report.coverage)
    for error in models.errors:
        row("  Problem", error)


def _print_finding(
    number: int, finding: Finding, published: tuple[PublishedAdvisory, ...] | None
) -> None:
    claim, review = finding.candidate, finding.review
    typer.echo("")
    _wrap(claim.title, first=f"{number}. ", rest="   ", bold=True)
    severity = typer.style(claim.severity.upper(), fg=_COLORS.get(claim.severity), bold=True)
    typer.echo(f"   {severity}  {spaced(claim.family)}  ({claim.candidate_id})")
    if score := finding.prioritization:
        _text(f"Priority {score.priority:g} of 100")
    for note in notes(finding):
        _text(note)

    _section("What could happen", claim.impact)
    _section("Already public?", already_public(finding, published))
    _section("What an attacker controls", claim.attacker_input)
    _section("How it works", claim.reasoning)
    _bullets("Only if", claim.preconditions)

    _subheading(f"Evidence: {quotes_summary(finding)}")
    for check in finding.evidence_checks:
        item = claim.evidence[check.evidence_index]
        place, note = location(item, check)
        _text(f"{ROLES[item.role]:<15} {place}  {note}", 5)
        for code in textwrap.dedent(item.quote).split("\n"):
            _text(code, 21)

    if review:
        _subheading(f"Reviewer ({review.reviewer_model}) {VERDICTS[review.verdict]}")
        _text(review.rationale, 5)
        _bullets("The reviewer's answers", tuple(f"{q}: {a}" for q, a in answers(review)))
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
