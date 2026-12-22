"""The exact shape the model must answer in. It is sent to the model as a JSON schema."""

from pydantic import BaseModel, Field

from ..models.assessment import Reachability, Severity
from ..models.base import Score
from ..models.finding import (
    EvidenceRole,
    FlowTrace,
    InputTrust,
    MitigationAnalysis,
    VulnerabilityFamily,
)


class EvidenceAnswer(BaseModel):
    role: EvidenceRole
    chunk_id: str = Field(description="ID from the header of the chunk that holds the code")
    cited_start: int = Field(description="First line number, as shown in that chunk")
    cited_end: int = Field(description="Last line number, as shown in that chunk")
    quote: str = Field(description="The cited code, copied exactly, without the line numbers")
    explanation: str = Field(description="What this line contributes, in one sentence")


class CandidateAnswer(BaseModel):
    title: str = Field(description="Short and specific, naming the function involved")
    family: VulnerabilityFamily
    severity: Severity = Field(description="Impact if the claim is true")
    severity_rationale: str
    reachability: Reachability
    attacker_input: str = Field(description="What the attacker controls, and how it gets in")
    sensitive_operation: str = Field(description="The dangerous operation it reaches")
    security_boundary: str = Field(description="The boundary this crosses")
    impact: str
    reasoning: str = Field(description="How the input reaches the operation, step by step")
    preconditions: list[str]
    mitigations_considered: list[str] = Field(
        description="Every check or sanitizer on the path, and why it does or does not help"
    )
    false_positive_considerations: list[str] = Field(
        description="The strongest reasons this claim could be wrong"
    )
    flow_trace: FlowTrace = Field(
        description="complete: every step is shown in the chunks. partial: some steps are missing. "
        "asserted: the path is assumed"
    )
    input_trust: InputTrust = Field(
        description="external_shown only if the chunks show untrusted input arriving"
    )
    mitigation_analysis: MitigationAnalysis
    model_reported_confidence: Score = Field(description="0 to 100")
    evidence: list[EvidenceAnswer]


class DismissedAnswer(BaseModel):
    chunk_id: str
    line: int = Field(description="Line number, as shown in that chunk")
    operation: str = Field(description="The dangerous operation, in a few words")
    reason: str = Field(description="Why it is not a candidate, in one sentence")


class DiscoveryAnswer(BaseModel):
    candidates: list[CandidateAnswer] = Field(description="Empty if nothing qualifies")
    dismissed: list[DismissedAnswer] = Field(
        description="Dangerous operations considered but not reported"
    )
