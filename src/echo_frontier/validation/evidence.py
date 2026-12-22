import re
from collections.abc import Sequence

from ..models.finding import (
    EvidenceCheck,
    EvidenceRole,
    EvidenceStatus,
    Finding,
    FindingEvidence,
    FindingStatus,
    VulnerabilityCandidate,
)
from ..models.source import LineRange, SourceInventory

STAGE = "validation"
_MIN_QUOTE = 4  # letters, digits and underscores: "}" or "x" would match almost anywhere


def validate(
    candidates: Sequence[VulnerabilityCandidate], inventory: SourceInventory
) -> list[Finding]:
    return [_judge(candidate, inventory) for candidate in candidates]


def _judge(candidate: VulnerabilityCandidate, inventory: SourceInventory) -> Finding:
    if candidate.package != inventory.ref:
        checks = tuple(
            EvidenceCheck(evidence_index=i, status=EvidenceStatus.WRONG_PACKAGE)
            for i in range(len(candidate.evidence))
        )
    else:
        checks = tuple(_check(i, item, inventory) for i, item in enumerate(candidate.evidence))
    finding = Finding(candidate=candidate, evidence_checks=checks)

    if not checks:
        return _reject(finding, "The model cited no evidence.")
    # One invented citation is enough. If the model made that up, the rest is not trusted either.
    for check in checks:
        if check.status not in (EvidenceStatus.VALID, EvidenceStatus.LINE_MISMATCH):
            role = candidate.evidence[check.evidence_index].role
            return _reject(finding, f"The {role} citation is not real: {_label(check.status)}.")

    problems = []
    if any(check.status is EvidenceStatus.LINE_MISMATCH for check in checks):
        problems.append("a quote is real, but not at the cited lines")
    if not any(item.role is EvidenceRole.SINK for item in candidate.evidence):
        problems.append("the dangerous operation is not cited")
    if problems:
        reason = " and ".join(problems)
        return finding.with_status(
            FindingStatus.NEEDS_MORE_EVIDENCE,
            stage=STAGE,
            reason=f"{reason[0].upper()}{reason[1:]}.",
        )
    return finding


def _reject(finding: Finding, reason: str) -> Finding:
    return finding.with_status(FindingStatus.REJECTED_INVALID_EVIDENCE, stage=STAGE, reason=reason)


def _label(status: EvidenceStatus) -> str:
    return status.replace("_", " ")


def _check(index: int, evidence: FindingEvidence, inventory: SourceInventory) -> EvidenceCheck:
    """Compare with the inventory, not the prompt, so that a chunking bug cannot confirm itself."""

    def result(status: EvidenceStatus, observed: LineRange | None = None) -> EvidenceCheck:
        return EvidenceCheck(evidence_index=index, status=status, observed_lines=observed)

    if evidence.path is None:
        return result(EvidenceStatus.UNKNOWN_CHUNK)
    file = inventory.get(evidence.path)
    if file is None:
        return result(EvidenceStatus.FILE_NOT_FOUND)
    if evidence.lines is None or evidence.lines.end > len(file.lines):
        return result(EvidenceStatus.INVALID_LINES)
    if len(re.findall(r"\w", evidence.quote)) < _MIN_QUOTE:
        return result(EvidenceStatus.EMPTY_QUOTE)
    cited = file.lines[evidence.lines.start - 1 : evidence.lines.end]
    if normalise(evidence.quote) in normalise("\n".join(cited)):
        return result(EvidenceStatus.VALID)
    observed = _find(evidence.quote, file.lines)
    return result(
        EvidenceStatus.LINE_MISMATCH if observed else EvidenceStatus.QUOTE_NOT_FOUND, observed
    )


def normalise(text: str) -> str:
    """Ignore indentation and line breaks. Every other character must match."""
    return " ".join(text.split())


def _find(quote: str, lines: list[str]) -> LineRange | None:
    wanted = normalise(quote)
    words: list[str] = []
    line_of_word: list[int] = []
    for number, line in enumerate(lines, start=1):
        for word in line.split():
            words.append(word)
            line_of_word.append(number)
    text = " ".join(words)
    position = text.find(wanted)
    if position < 0:
        return None
    first = text.count(" ", 0, position)
    last = first + wanted.count(" ")
    return LineRange(start=line_of_word[first], end=line_of_word[last])
