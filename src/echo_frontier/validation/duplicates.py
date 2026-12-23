from collections.abc import Sequence
from typing import NamedTuple

from ..models.assessment import Severity
from ..models.finding import (
    EvidenceRole,
    EvidenceStatus,
    Finding,
    FindingStatus,
    VulnerabilityFamily,
)
from .evidence import normalise

_SEVERITIES = list(Severity)  # most severe first
# Two names for the same problem: data that turns into code, and input that is too costly.
_SAME_FAMILY = {
    VulnerabilityFamily.UNSAFE_DESERIALIZATION: VulnerabilityFamily.CODE_INJECTION,
    VulnerabilityFamily.REGEX_DENIAL_OF_SERVICE: VulnerabilityFamily.DENIAL_OF_SERVICE,
}
_MIN_COPY_QUOTE = 20  # shorter lines, such as "return value;", repeat by chance


class _Place(NamedTuple):
    path: str
    start: int
    end: int
    code: str


def merge_duplicates(findings: Sequence[Finding]) -> list[Finding]:
    """Keep the best-supported finding for each problem. Order is preserved.

    Two findings are the same if they are of one kind and share both the input and the
    every dangerous operation: the same lines, or the same code in a bundled copy. Sharing
    one operation is not enough, since different bugs can end at one line. When in doubt
    both stay, because a repeated finding costs less than a hidden one.
    """
    kept: list[Finding] = []
    merged: dict[str, Finding] = {}
    for finding in sorted(findings, key=_strength):
        if finding.status.is_removed:
            continue
        survivor = next((k for k in kept if _is_same(finding, k)), None)
        if survivor is None:
            kept.append(finding)
            continue
        identifier = survivor.candidate.candidate_id
        merged[finding.candidate.candidate_id] = finding.with_status(
            FindingStatus.MERGED_DUPLICATE,
            stage="validation",
            reason=f"Same input and dangerous operation as {identifier}.",
        ).model_copy(update={"merged_into": identifier})
    return [merged.get(finding.candidate.candidate_id, finding) for finding in findings]


def _strength(finding: Finding) -> tuple[bool, int, int, str]:
    """Sort key: sound evidence first, then severity, then the number of citations."""
    candidate = finding.candidate
    return (
        finding.status is FindingStatus.NEEDS_MORE_EVIDENCE,
        _SEVERITIES.index(candidate.severity),
        -sum(check.status is EvidenceStatus.VALID for check in finding.evidence_checks),
        candidate.candidate_id,
    )


def _is_same(finding: Finding, survivor: Finding) -> bool:
    families = {
        _SAME_FAMILY.get(f.candidate.family, f.candidate.family) for f in (finding, survivor)
    }
    if len(families) > 1:
        return False

    def is_covered(place: _Place, role: EvidenceRole) -> bool:
        return any(_overlaps(place, p) or _is_copy(place, p) for p in _places(survivor, role))

    sources = _places(finding, EvidenceRole.SOURCE)
    sinks = _places(finding, EvidenceRole.SINK)
    return (
        any(is_covered(place, EvidenceRole.SOURCE) for place in sources)
        and bool(sinks)
        and all(is_covered(place, EvidenceRole.SINK) for place in sinks)
    )


def _overlaps(x: _Place, y: _Place) -> bool:
    return x.path == y.path and x.start <= y.end and y.start <= x.end


def _is_copy(x: _Place, y: _Place) -> bool:
    """The same code in another file. The model may quote a line more or less of each copy."""
    shorter, longer = sorted((x.code, y.code), key=len)
    return x.path != y.path and len(shorter) >= _MIN_COPY_QUOTE and shorter in longer


def _places(finding: Finding, role: EvidenceRole) -> list[_Place]:
    places = []
    for check in finding.evidence_checks:
        item = finding.candidate.evidence[check.evidence_index]
        lines = check.observed_lines or item.lines
        if item.role is role and item.path and lines:
            places.append(_Place(item.path, lines.start, lines.end, normalise(item.quote)))
    return places
