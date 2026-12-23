"""Builds the two HTML pages: one for a security researcher, one for customers."""

import base64
import hashlib
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

from .. import wording
from ..models.advisory import CustomerAdvisory
from ..models.assessment import Severity
from ..models.finding import FindingStatus
from ..models.report import ScanMode, ScanReport
from ..models.source import CoverageStatus, SkippedFile
from .text import clean, code, line, rich

_TEMPLATES = Path(__file__).parent / "templates"
_SEVERITIES = list(Severity)  # most severe first
_REGISTRIES = {"npm": "npm", "pypi": "PyPI"}
_OUTCOMES = {
    FindingStatus.REJECTED_BY_REVIEW: ("rejected", "Rejected by the reviewer"),
    FindingStatus.REJECTED_INVALID_EVIDENCE: ("invalid", "Invalid evidence"),
    FindingStatus.MERGED_DUPLICATE: ("duplicate", "Duplicate"),
}

_jinja = Environment(
    loader=FileSystemLoader(_TEMPLATES),
    autoescape=True,
    finalize=clean,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_jinja.filters |= {"rich": rich, "line": line, "code": code, "spaced": wording.spaced, "num": "{:g}".format}
_jinja.globals |= {
    "wording": wording,
    "levels": {level: len(_SEVERITIES) - 1 - i for i, level in enumerate(_SEVERITIES)},
}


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
        outcomes=_outcomes(report),
        private_count=sum(finding.status is private for finding in ranked),
        synthetic=report.metadata.mode is ScanMode.OFFLINE_SYNTHETIC,
        inconclusive=coverage.status is CoverageStatus.INCONCLUSIVE,
        partial=coverage.status is CoverageStatus.PARTIAL,
        # Rounded down, so that an incomplete scan never shows as 100%.
        covered=100 * coverage.lines_analyzed // coverage.lines_total if coverage.lines_total else 0,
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


def _outcomes(report: ScanReport) -> list[tuple[str, str, int]]:
    """What happened to every claim, so that the removed ones are as visible as the kept ones."""
    removed = Counter(finding.status for finding in report.removed)
    rows = [
        ("first", "Look at first", len(report.actionable)),
        ("watch", "Watchlist", len(report.watchlist)),
        *((kind, label, removed[status]) for status, (kind, label) in _OUTCOMES.items()),
    ]
    return [row for row in rows if row[2]]


def _page(template: str, **values: object) -> str:
    style = (_TEMPLATES / "style.css").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    # A second barrier after escaping: no scripts, nothing from the network, only this style sheet.
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return _jinja.get_template(template).render(
        style=Markup(style), policy=Markup(policy), **values
    )  # both are ours, not package text
