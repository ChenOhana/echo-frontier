from enum import StrEnum

from .base import FrozenModel, Score


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Reachability(StrEnum):
    CLEAR_EXTERNAL_PATH = "clear_external_path"
    EXPOSED_PARTIAL_PATH = "exposed_partial_path"
    PLAUSIBLE_UNKNOWN_CONTEXT = "plausible_unknown_context"
    UNUSUAL_OR_PRIVILEGED = "unusual_or_privileged"
    UNREACHABLE_OR_MITIGATED = "unreachable_or_mitigated"


class SeverityAssessment(FrozenModel):
    """How bad it would be if the finding is real."""

    level: Severity
    score: Score
    rationale: str


class ReachabilityAssessment(FrozenModel):
    """How plausibly an attacker gets there."""

    level: Reachability
    score: Score
    rationale: str


class ConfidenceAssessment(FrozenModel):
    """How well the evidence supports the finding."""

    evidence_integrity: Score
    source_to_sink: Score
    trust_boundary: Score
    mitigation_analysis: Score
    score: Score
    rationale: str


class Queue(StrEnum):
    ACTIONABLE = "actionable"
    WATCHLIST = "watchlist"


class PrioritizationResult(FrozenModel):
    severity: SeverityAssessment
    reachability: ReachabilityAssessment
    confidence: ConfidenceAssessment
    priority: Score
    queue: Queue
    rationale: str
