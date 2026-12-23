import pytest
from pydantic import ValidationError

from echo_frontier.models.advisory import CustomerAdvisory

FIELDS = dict(
    advisory_id="EF-1",
    package="synthetic-pkg",
    affected_version="1.0.0",
    archive_sha256="a" * 64,
    title="Synthetic",
    provisional_severity="high",
    summary="Synthetic",
    potential_impact="Synthetic",
    when_affected="Synthetic",
    proposed_mitigations=("Restrict untrusted input",),
)


def test_banner_is_always_present():
    assert CustomerAdvisory(**FIELDS).banner == "DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"


@pytest.mark.parametrize(
    "extra",
    [
        {"banner": "FINAL"},
        {"remediation_status": "Fixed in 1.0.1"},
        {"verification_status": "Confirmed"},
        {"cve_id": "CVE-2026-0001"},
        {"fixed_version": "1.0.1"},
        {"source_path": "lib/a.js"},
    ],
)
def test_cannot_overclaim_or_leak(extra):
    with pytest.raises(ValidationError):
        CustomerAdvisory(**FIELDS, **extra)
