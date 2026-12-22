from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Event

from ..errors import ModelAccessError, ModelError
from ..llm import Completion, LLMProvider
from ..models.assessment import Severity
from ..models.finding import (
    Finding,
    FindingStatus,
    ReviewAnswer,
    ReviewerAssessment,
    ReviewVerdict,
)
from ..models.source import SourceInventory
from .prompt import SYSTEM_PROMPT, ReviewAnswers, build_prompt

STAGE = "review"
_SEVERITIES = list(Severity)  # most severe first
_MIN_CONTROL = 4


@dataclass(frozen=True)
class ReviewResult:
    findings: tuple[Finding, ...]
    models: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def review(
    findings: Sequence[Finding],
    inventory: SourceInventory,
    llm: LLMProvider,
    *,
    max_reviews: int,
    concurrency: int = 1,
) -> ReviewResult:
    """Review what survived validation, most severe first. A failed review changes nothing."""
    waiting = [f for f in findings if not f.status.is_removed]
    waiting.sort(key=lambda f: _SEVERITIES.index(f.candidate.severity))
    chosen, left_out = waiting[:max_reviews], len(waiting) - max_reviews
    stop = Event()

    def ask(finding: Finding) -> Completion[ReviewAnswers] | str:
        if stop.is_set():
            return "not sent, because an earlier request showed that no request can work"
        try:
            return llm.complete(SYSTEM_PROMPT, build_prompt(finding, inventory), ReviewAnswers)
        except ModelAccessError as error:
            stop.set()
            return str(error)
        except ModelError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        replies = list(pool.map(ask, chosen))

    reviewed: dict[str, Finding] = {}
    models: list[str] = []
    errors: list[str] = []
    for finding, reply in zip(chosen, replies, strict=True):
        identifier = finding.candidate.candidate_id
        if isinstance(reply, str):
            errors.append(f"{identifier} not reviewed: {reply}")
        elif reply.model == finding.candidate.discovery_model:
            # Two names can lead to one model. Agreeing with itself is not a review.
            errors.append(f"{identifier} not reviewed: {reply.model} also made the claim")
        else:
            models.append(reply.model)
            assessment = ReviewerAssessment(reviewer_model=reply.model, **reply.value.model_dump())
            reviewed[identifier] = _apply(finding, assessment, inventory)
    if left_out > 0:
        errors.append(f"{left_out} findings not reviewed: the limit is {max_reviews}")
    return ReviewResult(
        findings=tuple(reviewed.get(f.candidate.candidate_id, f) for f in findings),
        models=tuple(dict.fromkeys(models)),
        errors=tuple(errors),
    )


def _apply(
    finding: Finding, assessment: ReviewerAssessment, inventory: SourceInventory
) -> Finding:
    finding = finding.model_copy(update={"review": assessment})
    if assessment.verdict is ReviewVerdict.RETAIN:
        return finding
    objection = None
    if assessment.verdict is ReviewVerdict.REJECT:
        objection = _unsupported_rejection(finding, assessment, inventory)
        if objection is None:
            return finding.with_status(
                FindingStatus.REJECTED_BY_REVIEW, stage=STAGE, reason=assessment.rationale
            )
    reason = f"{objection} {assessment.rationale}" if objection else assessment.rationale
    return finding.with_status(FindingStatus.NEEDS_MORE_EVIDENCE, stage=STAGE, reason=reason)


def _unsupported_rejection(
    finding: Finding, assessment: ReviewerAssessment, inventory: SourceInventory
) -> str | None:
    """Hold the reviewer to the same standard: it cannot remove a finding with an invented check."""
    no = ReviewAnswer.NO
    if no in (
        assessment.data_flow_exists,
        assessment.input_attacker_controlled,
    ):
        return None
    if assessment.effective_controls_exist is ReviewAnswer.YES:
        control = " ".join((assessment.cited_control or "").split())
        paths = {item.path for item in finding.candidate.evidence if item.path}
        files = [file for path in paths if (file := inventory.get(path))]
        if len(control) >= _MIN_CONTROL and any(control in " ".join(f.text.split()) for f in files):
            return None
        return "The reviewer rejected this because of a check that is not in the code."
    if assessment.impact_plausible is no:
        return None
    return "The reviewer rejected this, but none of its answers supports that."
