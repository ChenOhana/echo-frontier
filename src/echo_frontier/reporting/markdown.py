from collections import defaultdict
from collections.abc import Iterable, Sequence

from ..models.finding import Finding, FindingStatus
from ..models.report import ScanMode, ScanReport
from ..models.source import CoverageStatus
from ..wording import (
    ROLES,
    VERDICTS,
    answers,
    coverage_rows,
    location,
    notes,
    outcome,
    quotes_summary,
    removal,
    spaced,
)
from .escape import block, code, inline

_MAX_LISTED = 100  # skipped files per report. The JSON file always has them all.
_METHOD = (
    "`Priority = 0.45 × severity + 0.30 × reachability + 0.25 × confidence`, each from 0 to 100.",
    "- **Severity** is the harm if the finding is real. If the models disagree, the lower counts.",
    "- **Reachability** is how plausibly an attacker gets there.",
    "- **Confidence** is how well the evidence supports the finding. It comes from checked quotes and "
    "structured answers, not from how sure a model says it is.",
    "",
    "Priority says what to look at first. It is not a probability and not a CVSS score. A finding goes to "
    "the watchlist if its confidence is below 40, if no way to reach it was shown, if it is informational "
    "only, or if a check or the reviewer raised a doubt.",
)
_LIMITS = (
    "Every finding is a claim by an AI model. A matching quote proves that the code exists, not that the "
    "bug does.",
    "Only this version was examined. Dependencies and the applications that use the package were not.",
    "Problems spread over several files, or that depend on settings, can be missed.",
    "Published advisories were not checked, so a finding may already be known.",
    "No code was run and nothing was reproduced.",
)


def render(report: ScanReport) -> str:
    """The full report for a security researcher. All package and model text is escaped."""
    parts = [
        f"# Scan report: {inline(str(report.artifact.ref))}",
        f"> **{report.confidentiality}**",
    ]
    if report.metadata.mode is ScanMode.OFFLINE_SYNTHETIC:
        parts.append("> **SYNTHETIC DEMO.** The package is invented and the model answers are scripted.")
    parts += ["## Executive summary", *_summary(report)]

    numbered = list(enumerate(report.actionable + report.watchlist, start=1))
    first = len(report.actionable)
    for title, group in (
        ("Look at first, unverified", numbered[:first]),
        ("Watchlist, needs more evidence", numbered[first:]),
    ):
        if group:
            parts.append(f"## {title}")
        for number, finding in group:
            parts += _finding(number, finding)

    if numbered:
        parts += ["## How the ranking works", "\n".join(_METHOD)]
        parts += ["## Draft customer advisories", *_advisories(numbered)]
    if report.removed:
        parts += ["## Removed claims", "`report.json` has the full text of each claim."]
        for finding in report.removed:
            parts.append(f"### {inline(finding.candidate.title)}")
            if finding.status is FindingStatus.REJECTED_BY_REVIEW:
                parts += _review(finding)
            else:
                parts.append(block(removal(finding, report.findings)))
    if report.dismissed:
        parts += [
            "## Seen by the model, but not reported",
            "Listed so that the model's silence can be questioned.",
            _bullets(
                f"{f'{item.path}:{item.line}' if item.line else 'The cited line does not exist'}: "
                f"{item.operation}. Why not: {item.reason}"
                for item in report.dismissed
            ),
        ]
    parts += _package(report)
    parts += _coverage(report)
    return "\n\n".join(part for part in parts if part) + "\n"


def _summary(report: ScanReport) -> list[str]:
    if report.coverage.status is CoverageStatus.INCONCLUSIVE:
        return ["**Inconclusive.** No code was analysed, so this says nothing about the package's safety."]
    count = report.candidate_count
    parts = [f"The model made {count} claim{'' if count == 1 else 's'}: {outcome(report)}"]
    if not count:
        parts = ["No candidates were reported. That does not mean the package is safe."]
    private = FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
    if flagged := sum(finding.status is private for finding in report.findings):
        parts.append(
            f"**Private review required for {flagged}.** This could be an unpublished vulnerability. Share it "
            "only privately with the Echo team. Do not open a public issue."
        )
    if report.coverage.status is CoverageStatus.PARTIAL:
        parts.append("**Coverage is partial.** Some files were not analysed. See the end of this report.")
    if count and not report.metadata.review_models:
        parts.append("**No independent review.** No second model challenged these claims.")

    ranked = report.actionable + report.watchlist
    if ranked:
        rows = ["| # | Finding | Severity | Confidence | Priority | List |", "|---|---|---|---|---|---|"]
        for number, finding in enumerate(ranked, start=1):
            score = finding.prioritization
            rows.append(
                f"| {number} | {inline(finding.candidate.title)} | {score.severity.level} "
                f"| {score.confidence.score:g} | {score.priority:g} "
                f"| {'Look at first' if number <= len(report.actionable) else 'Watchlist'} |"
            )
        parts.append("\n".join(rows))
    return parts


def _finding(number: int, finding: Finding) -> list[str]:
    claim, score = finding.candidate, finding.prioritization
    parts = [
        f"### {number}. {inline(claim.title)}",
        f"**Priority {score.priority:g}** · severity {score.severity.level} · confidence "
        f"{score.confidence.score:g} · {spaced(claim.family)} · `{finding.status}`",
        *(f"> {inline(note)}" for note in notes(finding)),
        "#### What could happen",
        block(claim.impact),
        "#### What an attacker controls",
        block(claim.attacker_input),
        "#### How it works",
        block(claim.reasoning),
        *_list("Only if", claim.preconditions),
        f"#### Evidence: {quotes_summary(finding)}",
    ]
    for check in finding.evidence_checks:
        item = claim.evidence[check.evidence_index]
        place, note = location(item, check)
        parts += [
            f"**{ROLES[item.role]}:** {inline(place)} {inline(note)}".rstrip(),
            code(item.quote),
            block(item.explanation),
        ]
    parts += _review(finding)
    parts += [
        "#### Why this priority",
        f"{score.rationale} = {score.priority:g}",
        f"- Severity {score.severity.score:g}: {inline(score.severity.rationale)}\n"
        f"- Reachability {score.reachability.score:g}: {inline(score.reachability.rationale)}\n"
        f"- Confidence {score.confidence.score:g}:\n"
        + "\n".join(f"  - {inline(line)}" for line in score.confidence.rationale.split("\n")),
        *_list("Checks the first model considered", claim.mitigations_considered),
        *_list("Why it may be wrong", claim.false_positive_considerations),
    ]
    return parts


def _review(finding: Finding) -> list[str]:
    review = finding.review
    if review is None:
        return ["#### Reviewer", "Not reviewed."]
    return [
        f"#### The reviewer ({inline(review.reviewer_model)}) {VERDICTS[review.verdict]}",
        block(review.rationale),
        _bullets(answers(review)),
        *_list("Still to check", review.missing_evidence),
    ]


def _advisories(numbered: Sequence[tuple[int, Finding]]) -> list[str]:
    parts = [
        "Drafts of what a customer could be told. They leave out file names, code and how an attack works. "
        "Before any is sent, a person must confirm the finding, and a fix must be tested.",
    ]
    for number, finding in numbered:
        draft = finding.advisory
        if draft is None:
            continue
        parts += [
            f"### {number}. {inline(draft.title)}",
            f"**{draft.banner}**",
            "*On the watchlist: gather more evidence before using this draft.*"
            if finding.status is FindingStatus.NEEDS_MORE_EVIDENCE
            else "",
            f"- **Package:** {inline(draft.package)}, version {inline(draft.affected_version)}\n"
            f"- **Provisional severity:** {draft.provisional_severity}\n"
            f"- **Draft ID:** {draft.advisory_id}",
            f"**Summary.** {inline(draft.summary)}",
            f"**Possible impact.** {inline(draft.potential_impact)}",
            f"**Are you affected?** {inline(draft.when_affected)}",
            "**What you can do now.** These steps lower the risk. They are not a fix.",
            _bullets(draft.proposed_mitigations),
            f"**Fix.** {draft.remediation_status}",
            f"**What we know.** {draft.verification_status}",
        ]
    return parts


def _package(report: ScanReport) -> list[str]:
    artifact, scan = report.artifact, report.metadata
    meta, digest = artifact.metadata, artifact.registry_digest_algorithm
    rows = [
        ("Requested", str(artifact.ref)),
        ("Resolved", f"{meta.resolved_name} {meta.resolved_version}"),
        ("Archive", f"{artifact.filename} ({spaced(artifact.kind)}, {artifact.size_bytes:,} bytes)"),
        ("SHA-256", artifact.sha256),
        ("Registry hash", f"matches ({digest})" if digest else "not published"),
        ("Discovery model", ", ".join(scan.discovery_models) or "none answered"),
        ("Review model", ", ".join(scan.review_models) or "none"),
        ("Scanned", f"{scan.started_at:%Y-%m-%d %H:%M} UTC, with version {scan.tool_version}"),
    ]
    if meta.withdrawn_reason:
        rows.append(("Deprecated or yanked", meta.withdrawn_reason))
    return ["## Package and scan", _rows(rows)]


def _coverage(report: ScanReport) -> list[str]:
    parts = ["## Coverage and limitations", _rows(coverage_rows(report.coverage))]
    if report.metadata.errors:
        parts += ["### Problems during the scan", _bullets(report.metadata.errors)]
    gaps = defaultdict(list)
    for skip in report.coverage.skipped:
        if skip.reason.is_gap:
            gaps[skip.reason].append(skip)
    skips = [skip for group in gaps.values() for skip in group]
    if skips:
        parts += [
            "### Not analysed, although it may matter",
            _bullets(
                f"{skip.path}: {spaced(skip.reason)}{f' ({skip.detail})' if skip.detail else ''}"
                for skip in skips[:_MAX_LISTED]
            ),
        ]
    more = len(skips) - _MAX_LISTED
    parts.append(
        (f"{more:,} more are not shown here. " if more > 0 else "")
        + "`report.json` lists every skipped file, including tests, documentation and other files left out "
        "on purpose."
    )
    return [*parts, "### What this scan cannot tell you", _bullets(_LIMITS)]


def _list(title: str, items: Sequence[str]) -> list[str]:
    return [f"#### {title}", _bullets(items)] if items else []


def _bullets(items: Iterable[str]) -> str:
    return "\n".join(f"- {inline(item)}" for item in items)


def _rows(rows: Iterable[tuple[str, str]]) -> str:
    return "\n".join(f"- **{label}:** {inline(value)}" for label, value in rows)
