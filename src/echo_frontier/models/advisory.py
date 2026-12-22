from typing import Literal

from .assessment import Severity
from .base import FrozenModel


class CustomerAdvisory(FrozenModel):
    """A customer-facing draft.

    It has no field for file paths, code, CVE identifiers or fixed versions, so a
    generator cannot leak or invent them without changing this contract.
    """

    # Literals: the warning and the remediation status cannot be reworded or dropped.
    banner: Literal["DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"] = (
        "DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"
    )
    remediation_status: Literal["No verified fix is available."] = "No verified fix is available."

    advisory_id: str
    package: str
    affected_version: str
    title: str
    provisional_severity: Severity
    summary: str
    potential_impact: str
    proposed_mitigations: tuple[str, ...]
