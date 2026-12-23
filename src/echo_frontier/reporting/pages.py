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
from ..models.finding import FindingStatus
from ..models.report import ScanMode, ScanReport
from ..models.source import CoverageStatus, SkippedFile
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
        headline=_headline(report),
        journey=_journey(report),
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


def _headline(report: ScanReport) -> str:
    if report.coverage.status is CoverageStatus.INCONCLUSIVE:
        return "could not be analysed"
    count = len(report.actionable)
    if count:
        return f"{_count(count, 'finding')} to look at"
    return "nothing to look at first" if report.findings else "no findings reported"


def _journey(report: ScanReport) -> list[dict[str, object]]:
    """How many claims each stage received and removed, so that removals are as visible as findings."""
    removed = Counter(finding.status for finding in report.removed)
    invented = removed[FindingStatus.REJECTED_INVALID_EVIDENCE]
    repeated = removed[FindingStatus.MERGED_DUPLICATE]
    rejected = removed[FindingStatus.REJECTED_BY_REVIEW]
    left = len(report.findings)
    reviewed = bool(report.metadata.review_models)
    return [
        _stage("discover", "Discover", "AI model", kind="ai"),
        _stage("validate", "Validate", "quotes", _count(left, "claim"), {
            "invalid evidence": invented, "duplicate": repeated,
        }),
        _stage(
            "review", "Review", "other AI" if reviewed else "not run", f"{left - invented - repeated} valid",
            {"rejected": rejected}, kind="ai" if reviewed else "off",
        ),
        _stage("score", "Score", "fixed rules", f"{left - invented - repeated - rejected} left"),
    ]  # fmt: skip


def _stage(
    icon: str, name: str, note: str, arriving: str = "", removed: dict[str, int] | None = None, kind: str = ""
) -> dict[str, object]:
    labels = [f"{count} {label}" for label, count in (removed or {}).items() if count]
    return dict(icon=icon, name=name, note=note, arriving=arriving, removed=labels, kind=kind)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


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
