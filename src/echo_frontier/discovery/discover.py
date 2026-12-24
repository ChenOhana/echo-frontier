from collections.abc import Sequence
from functools import partial

from ..llm import LLMProvider, OnAnswer, ask_all
from ..models.finding import (
    DiscoveryResult,
    DismissedOperation,
    FindingEvidence,
    VulnerabilityCandidate,
)
from ..models.package import DownloadedArtifact
from ..models.source import PreparedSource, SourceChunk
from ..source_analysis import to_file_lines
from .answer import CandidateAnswer, DiscoveryAnswer, DismissedAnswer, EvidenceAnswer
from .prompt import SYSTEM_PROMPT, build_prompt


def discover(
    artifact: DownloadedArtifact,
    source: PreparedSource,
    llm: LLMProvider,
    *,
    max_request_chars: int,
    concurrency: int = 1,
    synthetic: bool = False,
    on_answer: OnAnswer | None = None,
) -> DiscoveryResult:
    """Ask about every chunk. A failed request costs coverage, never the whole scan."""
    batches = _group(source.chunks, max_request_chars)
    requests = [
        partial(llm.complete, SYSTEM_PROMPT, build_prompt(artifact, source, batch), DiscoveryAnswer)
        for batch in batches
    ]
    replies = ask_all(requests, concurrency, on_answer)

    candidates: list[VulnerabilityCandidate] = []
    dismissed: list[DismissedOperation] = []
    analyzed: list[str] = []
    models: list[str] = []
    errors: list[str] = []
    malformed = 0
    for batch, reply in zip(batches, replies, strict=True):
        if isinstance(reply, str):
            errors.append(f"{len(batch)} chunks not analysed: {reply}")
            continue
        malformed += len(reply.dropped)
        if "candidates" in reply.dropped and not reply.value.candidates:
            errors.append(f"{len(batch)} chunks not analysed: every claim about them was malformed")
            continue
        analyzed += [chunk.chunk_id for chunk in batch]
        models.append(reply.model)
        dismissed += [_locate_dismissed(item, batch) for item in reply.value.dismissed]
        for claim in reply.value.candidates:
            candidates.append(
                VulnerabilityCandidate(
                    candidate_id=f"cand-{len(candidates) + 1:03}",
                    package=artifact.ref,
                    discovery_model=reply.model,
                    synthetic=synthetic,
                    evidence=tuple(_locate(e, batch) for e in claim.evidence),
                    **_claim_fields(claim),
                )
            )
    if malformed:
        errors.append(f"Malformed items left out of the model's answers: {malformed}")
    return DiscoveryResult(
        candidates=tuple(candidates),
        dismissed=tuple(dismissed),
        analyzed_chunks=tuple(analyzed),
        models=tuple(dict.fromkeys(models)),
        errors=tuple(dict.fromkeys(errors)),
    )


def _group(chunks: Sequence[SourceChunk], max_chars: int) -> list[list[SourceChunk]]:
    """Fill requests in order of relevance, keeping the chunks of one file together."""
    by_file: dict[str, list[SourceChunk]] = {}
    for chunk in chunks:
        by_file.setdefault(chunk.path, []).append(chunk)

    batches: list[list[SourceChunk]] = []
    size = 0
    for file_chunks in by_file.values():
        for chunk in sorted(file_chunks, key=lambda c: c.start_line):
            if not batches or size + len(chunk.text) > max_chars:
                batches.append([])
                size = 0
            batches[-1].append(chunk)
            size += len(chunk.text)
    return batches


def _claim_fields(claim: CandidateAnswer) -> dict[str, object]:
    return {name: getattr(claim, name) for name in CandidateAnswer.model_fields if name != "evidence"}


def _locate(evidence: EvidenceAnswer, batch: list[SourceChunk]) -> FindingEvidence:
    """Convert to file lines, looking only at what this request showed the model.

    A citation that does not resolve is kept without a location. It is never corrected.
    """
    chunk = _find(evidence.chunk_id, batch)
    lines = to_file_lines(chunk, evidence.cited_start, evidence.cited_end) if chunk else None
    return FindingEvidence(
        **evidence.model_dump(), path=chunk.path if chunk else None, lines=lines
    )


def _locate_dismissed(item: DismissedAnswer, batch: list[SourceChunk]) -> DismissedOperation:
    chunk = _find(item.chunk_id, batch)
    lines = to_file_lines(chunk, item.line, item.line) if chunk else None
    return DismissedOperation(
        operation=item.operation,
        reason=item.reason,
        path=chunk.path if chunk else None,
        line=lines.start if lines else None,
    )


def _find(chunk_id: str, batch: list[SourceChunk]) -> SourceChunk | None:
    return next((chunk for chunk in batch if chunk.chunk_id == chunk_id), None)
