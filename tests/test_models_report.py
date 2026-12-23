from datetime import UTC, datetime
from pathlib import Path

import pytest
from factories import make_candidate, make_ref
from pydantic import ValidationError

from echo_frontier.models.finding import Finding, FindingStatus
from echo_frontier.models.report import ScanMetadata, ScanReport


def make_metadata(**overrides):
    now = datetime.now(UTC)
    values = dict(
        scan_id="scan-1",
        tool_version="0.1.0",
        mode="offline_synthetic",
        started_at=now,
        finished_at=now,
        discovery_models=("mock-discovery",),
    )
    return ScanMetadata(**(values | overrides))


def make_report(*findings):
    return ScanReport(
        metadata=make_metadata(),
        artifact=dict(
            ref=make_ref(),
            metadata=dict(resolved_name="synthetic-pkg", resolved_version="1.0.0"),
            kind="npm_tarball",
            filename="a.tgz",
            url="https://registry.npmjs.org/a.tgz",
            size_bytes=1,
            sha256="a" * 64,
            registry_digest_algorithm="sha512",
            downloaded_at=datetime.now(UTC),
            path=Path("/tmp/a.tgz"),
        ),
        coverage=dict(
            files_in_package=1,
            files_total=1,
            files_analyzed=1,
            chunks_total=1,
            chunks_analyzed=1,
            code_files_analyzed=1,
            lines_total=1,
            lines_analyzed=1,
        ),
        findings=findings,
    )


def make_finding(candidate_id, priority, queue):
    part = dict(score=50, rationale="Synthetic")
    return Finding(
        candidate=make_candidate(candidate_id=candidate_id),
        prioritization=dict(
            severity=part | dict(level="high"),
            reachability=part | dict(level="exposed_partial_path"),
            confidence=part
            | dict(evidence_integrity=1, source_to_sink=1, trust_boundary=1, mitigation_analysis=1),
            priority=priority,
            queue=queue,
            rationale="Synthetic",
        ),
    )


def ids(findings):
    return [f.candidate.candidate_id for f in findings]


def test_queues_are_separate_and_ranked():
    report = make_report(
        make_finding("low", 40, "actionable"),
        make_finding("weak", 90, "watchlist"),
        make_finding("top", 80, "actionable"),
    )
    assert ids(report.actionable) == ["top", "low"]
    assert ids(report.watchlist) == ["weak"]


def test_removed_findings_leave_the_queue_but_stay_in_the_report():
    rejected = make_finding("bad", 95, "actionable").with_status(
        FindingStatus.REJECTED_INVALID_EVIDENCE, stage="validation", reason="quote not found"
    )
    report = make_report(rejected)
    assert report.actionable == ()
    assert ids(report.removed) == ["bad"]
    assert report.candidate_count == 1


def test_empty_report_is_valid():
    assert make_report().candidate_count == 0


def test_confidentiality_notice_is_serialised():
    assert make_report().model_dump()["confidentiality"].startswith("CONFIDENTIAL")


def test_same_model_cannot_be_recorded_as_reviewer():
    finding = Finding(
        candidate=make_candidate(discovery_model="same"),
        review=dict(
            reviewer_model="same", verdict="retain", rationale="", data_flow_exists="yes",
            input_attacker_controlled="yes", effective_controls_exist="no", impact_plausible="yes",
        ),
    )  # fmt: skip
    with pytest.raises(ValidationError, match="not independent"):
        make_report(finding)
