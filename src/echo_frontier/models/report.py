from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, computed_field, model_validator

from .assessment import Queue
from .base import FrozenModel
from .finding import Finding
from .package import DownloadedArtifact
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
    discovery_model: str
    review_model: str | None = None
    errors: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _check_reviewer_is_independent(self) -> "ScanMetadata":
        if self.review_model == self.discovery_model:
            raise ValueError("a review by the discovery model is not independent")
        return self


class ScanReport(FrozenModel):
    confidentiality: Literal[
        "CONFIDENTIAL — May describe unpublished vulnerabilities. Do not publish or forward."
    ] = "CONFIDENTIAL — May describe unpublished vulnerabilities. Do not publish or forward."
    metadata: ScanMetadata
    artifact: DownloadedArtifact
    coverage: ScanCoverage
    findings: tuple[Finding, ...] = Field(default=())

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
