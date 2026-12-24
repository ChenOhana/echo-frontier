import pytest
from factories import make_candidate, make_ref
from registry import OSV, FakeRegistry

from echo_frontier.errors import FetchError
from echo_frontier.models.finding import Finding, VulnerabilityFamily
from echo_frontier.published import _WEAKNESSES, find_published, mark_published


def vulnerability(name, *cwes, **overrides):
    return {"id": name, "database_specific": {"cwe_ids": list(cwes)}} | overrides


def look_up(*pages, ref=None):
    registry = FakeRegistry({OSV: list(pages)})
    with registry.client() as client:
        return find_published(ref or make_ref(), client), registry


def test_only_the_name_and_version_are_sent():
    ref = make_ref(ecosystem="pypi", name="Some-Package", version="1.0")
    _, registry = look_up({}, ref=ref)
    assert registry.bodies == [
        {"package": {"name": "Some-Package", "ecosystem": "PyPI"}, "version": "1.0"}
    ]


def test_one_problem_in_several_databases_is_listed_once():
    first = {"id": "PYSEC-1", "aliases": ["CVE-1"], "details": "Long\n text", "database_specific": None}
    other = vulnerability("GHSA-2", "CWE-22", summary="Other")
    same = vulnerability("GHSA-1", "CWE-502", aliases=["CVE-1"], summary="Unsafe loading")
    (one, two), _ = look_up({"vulns": [first, other, same]})
    assert (one.names, one.summary) == (("GHSA-2",), "Other")
    assert (two.names, two.summary) == (("CVE-1", "GHSA-1", "PYSEC-1"), "Unsafe loading")
    assert VulnerabilityFamily.UNSAFE_DESERIALIZATION in two.families


def test_withdrawn_advisories_are_ignored():
    gone = vulnerability("GHSA-1", "CWE-22", withdrawn="2026-01-01T00:00:00Z")
    assert look_up({"vulns": [gone]})[0] == ()


def test_all_pages_are_read():
    found, registry = look_up(
        {"vulns": [vulnerability("GHSA-1")], "next_page_token": "t"}, {"vulns": [vulnerability("GHSA-2")]}
    )
    assert [item.names for item in found] == [("GHSA-1",), ("GHSA-2",)]
    assert registry.bodies[1]["page_token"] == "t"


@pytest.mark.parametrize(
    "answer", [[], {"vulns": "x"}, {"vulns": [{}]}, b"not json", 404, {"next_page_token": "again"}]
)
def test_an_unusable_answer_is_an_error_and_never_no_advisories(answer):
    with pytest.raises(FetchError):
        look_up(answer)


def test_a_finding_is_matched_by_the_type_of_problem():
    found, _ = look_up({"vulns": [vulnerability("GHSA-1", "CWE-22"), vulnerability("GHSA-2")]})
    findings = [
        Finding(candidate=make_candidate(family=family))
        for family in ("path_traversal", "command_injection", "other")
    ]
    marked = mark_published(findings, found)
    assert [f.maybe_published_as for f in marked] == [("GHSA-1",), (), ()]


def test_every_family_can_be_matched():
    assert set(_WEAKNESSES) == set(VulnerabilityFamily) - {VulnerabilityFamily.OTHER}


def test_a_long_description_is_shortened():
    ((item,), _) = look_up({"vulns": [vulnerability("GHSA-1", summary="word " * 100)]})
    assert len(item.summary) <= 201
    assert item.summary.endswith("…")
