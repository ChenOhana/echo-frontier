from enum import StrEnum

from pydantic import Field

from .advisory import CustomerAdvisory
from .assessment import PrioritizationResult, Reachability, Severity
from .base import FrozenModel, Score
from .package import PackageRef
from .source import LineRange, RelativePath


class VulnerabilityFamily(StrEnum):
    COMMAND_INJECTION = "command_injection"
    CODE_INJECTION = "code_injection"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"
    SQL_INJECTION = "sql_injection"
    CROSS_SITE_SCRIPTING = "cross_site_scripting"
    UNSAFE_DESERIALIZATION = "unsafe_deserialization"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    REGEX_DENIAL_OF_SERVICE = "regex_denial_of_service"
    DENIAL_OF_SERVICE = "denial_of_service"  # by any other cause
    AUTHORIZATION_BYPASS = "authorization_bypass"
    CRYPTOGRAPHIC_VERIFICATION = "cryptographic_verification"
    INFORMATION_DISCLOSURE = "information_disclosure"
    OTHER = "other"


class EvidenceRole(StrEnum):
    SOURCE = "source"
    PROPAGATION = "propagation"
    SINK = "sink"
    MITIGATION = "mitigation"
    CONTEXT = "context"


class FindingEvidence(FrozenModel):
    """A citation exactly as the model gave it, even when it is wrong.

    `path` and `lines` are the converted file location. They stay empty when the
    citation cannot be resolved, which the validator then reports.
    """

    role: EvidenceRole
    chunk_id: str
    cited_start: int
    cited_end: int
    quote: str
    explanation: str = ""
    path: RelativePath | None = None
    lines: LineRange | None = None


class FlowTrace(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    ASSERTED = "asserted"


class InputTrust(StrEnum):
    EXTERNAL_SHOWN = "external_shown"
    EXTERNAL_ASSUMED = "external_assumed"
    LOCAL_OR_PRIVILEGED = "local_or_privileged"
    UNKNOWN = "unknown"


class MitigationAnalysis(StrEnum):
    NONE_FOUND = "none_found"
    INSUFFICIENT = "insufficient"
    EFFECTIVE = "effective"
    NOT_ANALYSED = "not_analysed"


class VulnerabilityCandidate(FrozenModel):
    """What the discovery model claims. Nothing here has been checked."""

    candidate_id: str = Field(min_length=1)
    package: PackageRef
    discovery_model: str
    synthetic: bool = False

    title: str
    family: VulnerabilityFamily
    severity: Severity
    severity_rationale: str
    reachability: Reachability

    attacker_input: str
    sensitive_operation: str
    security_boundary: str
    impact: str
    reasoning: str
    preconditions: tuple[str, ...] = ()
    mitigations_considered: tuple[str, ...] = ()
    false_positive_considerations: tuple[str, ...] = ()

    flow_trace: FlowTrace
    input_trust: InputTrust
    mitigation_analysis: MitigationAnalysis
    # Kept to compare against our own score. Never used to calculate it.
    model_reported_confidence: Score | None = None

    evidence: tuple[FindingEvidence, ...] = ()


class DismissedOperation(FrozenModel):
    """Something the model saw and chose not to report, so that silence can be questioned."""

    operation: str
    reason: str
    path: RelativePath | None = None
    line: int | None = None


class DiscoveryResult(FrozenModel):
    candidates: tuple[VulnerabilityCandidate, ...] = ()
    dismissed: tuple[DismissedOperation, ...] = ()
    analyzed_chunks: tuple[str, ...] = ()  # only those a model really answered about
    models: tuple[str, ...] = ()  # that really answered, which an alias can hide
    errors: tuple[str, ...] = ()


class EvidenceStatus(StrEnum):
    VALID = "valid"
    LINE_MISMATCH = "line_mismatch"
    QUOTE_NOT_FOUND = "quote_not_found"
    EMPTY_QUOTE = "empty_quote"
    FILE_NOT_FOUND = "file_not_found"
    INVALID_LINES = "invalid_lines"
    UNKNOWN_CHUNK = "unknown_chunk"
    WRONG_PACKAGE = "wrong_package"


class EvidenceCheck(FrozenModel):
    evidence_index: int = Field(ge=0)
    status: EvidenceStatus
    observed_lines: LineRange | None = None  # where the quote really is, if elsewhere
    detail: str = ""


class ReviewVerdict(StrEnum):
    RETAIN = "retain"
    DOWNGRADE = "downgrade"
    REJECT = "reject"


class ReviewAnswer(StrEnum):
    YES = "yes"
    NO = "no"
    UNCERTAIN = "uncertain"


class ReviewerAssessment(FrozenModel):
    reviewer_model: str
    verdict: ReviewVerdict
    rationale: str
    data_flow_exists: ReviewAnswer
    input_attacker_controlled: ReviewAnswer
    effective_controls_exist: ReviewAnswer
    impact_plausible: ReviewAnswer
    suggested_severity: Severity | None = None
    missing_evidence: tuple[str, ...] = ()
    cited_control: str | None = None  # the code that stops the attack, if there is any


class FindingStatus(StrEnum):
    """There is no CONFIRMED: only a human researcher can confirm a finding."""

    AI_CANDIDATE_UNVERIFIED = "AI_CANDIDATE_UNVERIFIED"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    REJECTED_INVALID_EVIDENCE = "REJECTED_INVALID_EVIDENCE"
    REJECTED_BY_REVIEW = "REJECTED_BY_REVIEW"
    MERGED_DUPLICATE = "MERGED_DUPLICATE"
    POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED = "POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED"

    @property
    def is_removed(self) -> bool:
        return self in _REMOVED


_REMOVED = {
    FindingStatus.REJECTED_INVALID_EVIDENCE,
    FindingStatus.REJECTED_BY_REVIEW,
    FindingStatus.MERGED_DUPLICATE,
}


class StatusChange(FrozenModel):
    status: FindingStatus
    stage: str
    reason: str


class Finding(FrozenModel):
    """A candidate plus everything later stages concluded about it."""

    candidate: VulnerabilityCandidate
    status: FindingStatus = FindingStatus.AI_CANDIDATE_UNVERIFIED
    history: tuple[StatusChange, ...] = ()
    evidence_checks: tuple[EvidenceCheck, ...] = ()
    review: ReviewerAssessment | None = None
    maybe_published_as: tuple[str, ...] = ()  # advisories for the same type of problem
    prioritization: PrioritizationResult | None = None
    advisory: CustomerAdvisory | None = None
    merged_into: str | None = None

    def with_status(self, status: FindingStatus, *, stage: str, reason: str) -> "Finding":
        """Return a copy with the new status, keeping the reason in its history."""
        if self.status.is_removed:
            raise ValueError(f"{self.status} is final and cannot become {status}")
        change = StatusChange(status=status, stage=stage, reason=reason)
        return self.model_copy(update={"status": status, "history": (*self.history, change)})
