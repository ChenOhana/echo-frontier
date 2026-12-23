import socket
import tempfile
from pathlib import Path

import pytest

from echo_frontier.config import Limits
from echo_frontier.orchestrator import scan_demo


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the demo must work offline")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def result(no_network):
    return scan_demo(Limits())


def test_demo_runs_offline_and_covers_the_package(result):
    assert result.coverage.status == "complete"
    assert result.metadata.errors == ()
    assert result.metadata.mode == "offline_synthetic"


def test_everything_in_the_demo_is_labelled_synthetic(result):
    assert "synthetic" in result.artifact.ref.name
    assert len(result.findings) == 5
    for finding in result.findings:
        assert finding.candidate.synthetic
        assert finding.candidate.title.startswith("[SYNTHETIC]")
        assert finding.advisory is None or finding.advisory.title.startswith("[SYNTHETIC]")


def test_each_false_claim_is_removed_for_the_right_reason(result):
    outcome = {f.candidate.candidate_id: str(f.status) for f in result.findings}
    assert outcome == {
        "cand-001": "AI_CANDIDATE_UNVERIFIED",
        "cand-002": "REJECTED_BY_REVIEW",
        "cand-003": "REJECTED_INVALID_EVIDENCE",
        "cand-004": "MERGED_DUPLICATE",
        "cand-005": "NEEDS_MORE_EVIDENCE",
    }


def test_demo_leaves_nothing_behind(no_network, monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    scan_demo(Limits())
    assert list(Path(tmp_path).iterdir()) == []
