import hashlib

from ..models.advisory import CustomerAdvisory
from ..models.finding import Finding
from .families import WORDING


def draft_advisory(finding: Finding) -> CustomerAdvisory:
    """Build a draft from the family, the severity and the package version. Nothing else is read,
    so no code, file name or model text can reach a customer."""
    if finding.status.is_removed or finding.prioritization is None:
        raise ValueError("only a finding that is still open and scored gets an advisory")
    claim = finding.candidate
    package, wording = claim.package, WORDING[claim.family]
    label = "[SYNTHETIC] " if claim.synthetic else ""
    # Derived, so it is the same in both report files. It is not a public identifier.
    digest = hashlib.sha256(f"{package}|{claim.candidate_id}|{claim.title}".encode()).hexdigest()
    return CustomerAdvisory(
        advisory_id=f"DRAFT-{digest[:8]}",
        package=f"{package.name} ({package.ecosystem})",
        affected_version=package.version,
        title=f"{label}Possible {wording.name} in {package.name}",
        provisional_severity=finding.prioritization.severity.level,
        summary=f"{package.name} {package.version} may {wording.problem}.",
        potential_impact=wording.impact,
        when_affected=f"You may be affected if {wording.affected}.",
        proposed_mitigations=wording.actions,
    )
