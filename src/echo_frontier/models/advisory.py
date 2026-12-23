from typing import Literal

from pydantic import Field

from .assessment import Severity
from .base import FrozenModel


class CustomerAdvisory(FrozenModel):
    """A customer-facing draft.

    It has no field for file paths, code, CVE identifiers or fixed versions, so a
    generator cannot leak or invent them without changing this contract.
    """

    # Literals: these three statements cannot be reworded or dropped.
    banner: Literal["DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"] = (
        "DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"
    )
    remediation_status: Literal["No verified fix is available."] = "No verified fix is available."

    verification_status: Literal[
        "Reported by an AI model. Not confirmed by a person. Other versions were not checked."
    ] = "Reported by an AI model. Not confirmed by a person. Other versions were not checked."

    advisory_id: str
    package: str
    affected_version: str
    archive_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    title: str
    provisional_severity: Severity
    summary: str
    potential_impact: str
    when_affected: str
    proposed_mitigations: tuple[str, ...]
