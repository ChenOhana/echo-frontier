"""The demo is a sample report, so it has to show everything that a report can show."""

import socket
import tempfile
from pathlib import Path

import pytest

from echo_frontier import wording
from echo_frontier.models.assessment import Severity
from echo_frontier.models.finding import EvidenceRole, EvidenceStatus, FindingStatus, ReviewVerdict
from echo_frontier.orchestrator import scan_demo
from echo_frontier.reporting import customer_advisory, researcher_report


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the demo must work offline")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def result(no_network):
    return scan_demo()


def test_everything_in_the_demo_is_labelled_synthetic(result):
    assert result.metadata.mode == "offline_synthetic"
    assert "synthetic" in result.artifact.ref.name
    for finding in result.findings:
        assert finding.candidate.synthetic
        assert finding.candidate.title.startswith("[SYNTHETIC]")
        assert finding.advisory is None or finding.advisory.title.startswith("[SYNTHETIC]")
    for text in (*(item.operation for item in result.dismissed), *result.metadata.errors):
        assert "[SYNTHETIC]" in text


def test_it_shows_every_status_severity_verdict_and_kind_of_evidence(result):
    kept = result.actionable + result.watchlist
    assert {f.status for f in result.findings} == set(FindingStatus)
    assert {f.prioritization.severity.level for f in kept} >= set(Severity) - {Severity.CRITICAL}
    assert "critical" in {f.candidate.severity for f in result.findings}
    assert {f.review.verdict for f in result.findings if f.review} == set(ReviewVerdict)
    assert {e.role for f in kept for e in f.candidate.evidence} == set(EvidenceRole)
    checks = {check.status for f in result.findings for check in f.evidence_checks}
    assert checks >= {EvidenceStatus.VALID, EvidenceStatus.LINE_MISMATCH, EvidenceStatus.QUOTE_NOT_FOUND}


def test_it_shows_every_section_of_the_researcher_report(result):
    page = " ".join(researcher_report(result).split())
    for part in (
        "Private review required for 1.", "Coverage is partial.", "Look at first", "Watchlist",
        "Private review required.", "Why it waits", "A quote is real, but not at the cited lines.",
        "The reviewer found it doubtful.", "Confidence is 31, below 40.",
        "The reviewer suggests", "really at line", "Only if", "Still to check",
        "No second model challenged this claim.", "Why it may be wrong",
        "Checks the first model considered", "held back until there is more evidence",
        "Removed claims", "Seen, but not reported", "The cited line does not exist",
        "Problems during the scan", "Not analysed, although it may matter", "Left out on purpose",
        "Deprecated or yanked", "Registry hash", "Same type of problem: SYNTHETIC-1.",
        "2 published advisories cover this version. 1 finding may already be public.",
        "No published advisory for this version describes this type of problem.",
    ):  # fmt: skip
        assert part in page, part
    assert "Rejected by the reviewer" in page
    kept = [label for verdict, label in wording.VERDICTS.items() if verdict != "reject"]
    for label in (*kept, *wording.ROLES.values(), *wording._REMOVALS.values()):
        assert label in page, label
    customer = customer_advisory([finding.advisory for finding in result.actionable])
    assert customer.count("<article") == 2


def test_demo_leaves_nothing_behind(no_network, monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    scan_demo()
    assert list(Path(tmp_path).iterdir()) == []
