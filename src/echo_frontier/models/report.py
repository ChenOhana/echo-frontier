from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import computed_field, model_validator

from .assessment import Queue
from .base import FrozenModel
from .finding import DismissedOperation, Finding
from .package import DownloadedArtifact
from .published import PublishedAdvisory
from .source import ScanCoverage


class ScanMode(StrEnum):
    LIVE = "live"
    OFFLINE_SYNTHETIC = "offline_synthetic"


class ScanMetadata(FrozenModel):
    scan_id: str
    tool_version: str
    mode: ScanMode
    started_at: datetime
    finished_at: datetime
    discovery_models: tuple[str, ...] = ()  # that really answered
    review_models: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


class ScanReport(FrozenModel):
    confidentiality: Literal[
        "CONFIDENTIAL — May describe unpublished vulnerabilities. Do not publish or forward."
    ] = "CONFIDENTIAL — May describe unpublished vulnerabilities. Do not publish or forward."
    metadata: ScanMetadata
    artifact: DownloadedArtifact
    coverage: ScanCoverage
    findings: tuple[Finding, ...] = ()  # ranked, with the removed ones last
    dismissed: tuple[DismissedOperation, ...] = ()
    published: tuple[PublishedAdvisory, ...] | None = None  # None if we could not find out

    @model_validator(mode="after")
    def _check_reviewers_are_independent(self) -> "ScanReport":
        for finding in self.findings:
            if finding.review and finding.review.reviewer_model == finding.candidate.discovery_model:
                raise ValueError("a review by the discovery model is not independent")
        return self

    @computed_field
    @property
    def candidate_count(self) -> int:
        return len(self.findings)

    @property
    def actionable(self) -> tuple[Finding, ...]:
        return self._queue(Queue.ACTIONABLE)

    @property
    def watchlist(self) -> tuple[Finding, ...]:
        return self._queue(Queue.WATCHLIST)

    @property
    def removed(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.status.is_removed)

    def _queue(self, queue: Queue) -> tuple[Finding, ...]:
        """Removed findings never appear in a queue, whatever they scored."""
        queued = [
            f
            for f in self.findings
            if f.prioritization and f.prioritization.queue is queue and not f.status.is_removed
        ]
        return tuple(sorted(queued, key=lambda f: f.prioritization.priority, reverse=True))
