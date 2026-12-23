"""Builds the two HTML pages: one for a security researcher, one for customers."""

import base64
import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from functools import cache
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

from .. import wording
from ..models.advisory import CustomerAdvisory
from ..models.assessment import Severity
from ..models.finding import Finding, FindingStatus
from ..models.report import ScanMode, ScanReport
from ..models.source import CoverageStatus, ScanCoverage, SkippedFile
from .text import clean, code, line, rich

_TEMPLATES = Path(__file__).parent / "templates"
_SEVERITIES = list(Severity)  # most severe first
_REGISTRIES = {"npm": "npm", "pypi": "PyPI"}

_jinja = Environment(
    loader=FileSystemLoader(_TEMPLATES),
    autoescape=True,
    finalize=clean,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_jinja.filters |= {"rich": rich, "line": line, "code": code, "spaced": wording.spaced, "num": "{:g}".format}
_jinja.globals["wording"] = wording


def researcher_report(report: ScanReport) -> str:
    ranked = report.actionable + report.watchlist
    private = FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
    skipped: dict[bool, dict[str, list[SkippedFile]]] = {True: defaultdict(list), False: defaultdict(list)}
    for skip in report.coverage.skipped:
        skipped[skip.reason.is_gap][skip.reason].append(skip)
    coverage = report.coverage
    return _page(
        "researcher.html",
        report=report,
        registry=_REGISTRIES[report.artifact.ref.ecosystem],
        ranked=ranked,
        story=_story(report),
        waiting=_waiting,
        private=private,
        private_count=sum(finding.status is private for finding in ranked),
        synthetic=report.metadata.mode is ScanMode.OFFLINE_SYNTHETIC,
        inconclusive=coverage.status is CoverageStatus.INCONCLUSIVE,
        partial=coverage.status is CoverageStatus.PARTIAL,
        covered=_covered(coverage),
        gaps=skipped[True],
        left_out=skipped[False],
    )


def customer_advisory(drafts: Sequence[CustomerAdvisory]) -> str:
    """Takes only the drafts, so that nothing internal can reach this page."""
    return _page("customer.html", drafts=_distinct(drafts))


def _distinct(drafts: Sequence[CustomerAdvisory]) -> list[tuple[CustomerAdvisory, list[str]]]:
    """Two findings of one family give the same text. Show it once, with the higher severity."""
    groups: dict[tuple[str, str], list[CustomerAdvisory]] = defaultdict(list)
    for draft in drafts:
        groups[draft.title, draft.affected_version].append(draft)
    return [
        (
            min(same, key=lambda draft: _SEVERITIES.index(draft.provisional_severity)),
            [draft.advisory_id for draft in same],
        )
        for same in groups.values()
    ]


def _story(report: ScanReport) -> str:
    """What became of every claim, in words, so that removals are as visible as findings."""
    if not report.findings:
        return "No candidates were reported. That does not mean the package is safe."
    removed = Counter(finding.status for finding in report.removed)
    parts = [
        f"{removed[status]} {reason}"
        for status, reason in (
            (FindingStatus.REJECTED_INVALID_EVIDENCE, "had invalid evidence"),
            (FindingStatus.MERGED_DUPLICATE, "repeated another"),
            (FindingStatus.REJECTED_BY_REVIEW, "did not survive the review"),
        )
        if removed[status]
    ]
    total, left = len(report.findings), len(report.findings) - len(report.removed)
    source = "This sample has" if report.metadata.mode is ScanMode.OFFLINE_SYNTHETIC else "An AI model made"
    text = f"{source} {total} claim{'' if total == 1 else 's'} about this package"
    text += f": {_series(parts)}. " if parts else ". "
    if not left:
        return f"{text}None is left to look at. That does not mean the package is safe."
    first, watch = len(report.actionable), len(report.watchlist)
    queues = [f"{first} {'is' if first == 1 else 'are'} worth looking at first"] if first else []
    if watch:
        queues.append(f"{watch} {'needs' if watch == 1 else 'need'} more evidence")
    lead = f"Of the {left} left, " if parts else ""
    return f"{text}{lead}{_series(queues)}. None is confirmed."


def _series(parts: list[str]) -> str:
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def _covered(coverage: ScanCoverage) -> str:
    """Files we could not read are in no line count, so a bare percentage would mislead."""
    done, total = coverage.lines_analyzed, coverage.lines_total
    if total and done == total:
        text = f"All {total:,} readable lines were analysed."
    else:
        # Rounded down, so that an incomplete scan never shows as 100%.
        share = 100 * done // total if total else 0
        text = f"{share}% of the {total:,} readable lines were analysed."
    if unread := coverage.files_unread:
        text += f" {unread:,} more file{'' if unread == 1 else 's'} could not be read."
    return text


def _waiting(finding: Finding) -> list[str]:
    """Why a finding is on the watchlist. The reviewer's reasoning is long and has its own place."""
    review = finding.review
    reasons = []
    for change in finding.history:
        if review and change.reason.endswith(review.rationale):
            reasons.append(f"The reviewer {wording.VERDICTS[review.verdict]}.")
            reasons.append(change.reason.removesuffix(review.rationale).strip())
        else:
            reasons.append(change.reason)
    return [reason for reason in reasons if reason]


@cache
def _style() -> tuple[Markup, Markup]:
    """The style sheet with its fonts inside, and a policy that allows nothing else.

    The policy is a second barrier after escaping: no scripts, and nothing from the network.
    """

    def embed(match: re.Match[str]) -> str:
        data = base64.b64encode((_TEMPLATES / match[1]).read_bytes()).decode()
        return f"url(data:font/woff2;base64,{data})"

    css = (_TEMPLATES / "style.css").read_text(encoding="utf-8")
    css = re.sub(r"url\((fonts/[\w-]+\.woff2)\)", embed, css)
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    policy = (
        f"default-src 'none'; style-src 'sha256-{digest}'; font-src data:; "
        "base-uri 'none'; form-action 'none'"
    )
    return Markup(css), Markup(policy)  # both are ours, not package text


def _page(template: str, **values: object) -> str:
    style, policy = _style()
    return _jinja.get_template(template).render(style=style, policy=policy, **values)
