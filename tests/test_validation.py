import pytest
from factories import cite, make_candidate, make_evidence, make_inventory

from echo_frontier.validation import validate

CODE = "function run(name) {\n  check(name);\n  exec('ls ' + name);\n}\n"
FILES = make_inventory({"a.js": CODE})
SINK = cite("sink", "a.js", 3, "exec('ls ' + name);")


def judge(*evidence, inventory=FILES):
    (finding,) = validate([make_candidate(evidence=evidence)], inventory)
    return finding


def test_real_quotes_are_valid():
    finding = judge(cite("source", "a.js", 1, "function run(name) {"), SINK)
    assert [c.status for c in finding.evidence_checks] == ["valid", "valid"]
    assert finding.status == "AI_CANDIDATE_UNVERIFIED"


def test_only_whitespace_may_differ():
    several = cite("sink", "a.js", 2, "check(name);\nexec('ls '   + name);", end=3)
    assert judge(several).evidence_checks[0].status == "valid"
    assert judge(cite("sink", "a.js", 3, 'exec("ls " + name);')).status == "REJECTED_INVALID_EVIDENCE"


@pytest.mark.parametrize(
    ("bad", "status"),
    [
        (cite("sink", "a.js", 3, "eval(name)"), "quote_not_found"),
        (cite("sink", "a.js", 3, " } "), "empty_quote"),
        (cite("sink", "gone.js", 1, "exec(name)"), "file_not_found"),
        (cite("sink", "a.js", 4, "exec('ls ' + name);", end=9), "invalid_lines"),
        (make_evidence(path="a.js"), "invalid_lines"),
        (make_evidence(), "unknown_chunk"),
    ],
)
def test_one_unreal_citation_removes_the_claim(bad, status):
    finding = judge(SINK, bad)
    assert finding.evidence_checks[1].status == status
    assert finding.status == "REJECTED_INVALID_EVIDENCE"
    assert status.replace("_", " ") in finding.history[0].reason


def test_wrong_lines_are_reported_and_not_corrected():
    finding = judge(cite("sink", "a.js", 1, "exec('ls ' + name);"))
    (check,) = finding.evidence_checks
    assert (check.status, check.observed_lines.start) == ("line_mismatch", 3)
    assert finding.candidate.evidence[0].lines.start == 1
    assert finding.status == "NEEDS_MORE_EVIDENCE"


def test_a_claim_without_a_sink_is_weak():
    assert judge(cite("source", "a.js", 1, "function run")).status == "NEEDS_MORE_EVIDENCE"


def test_a_claim_without_evidence_is_removed():
    assert judge().status == "REJECTED_INVALID_EVIDENCE"


def test_evidence_from_another_version_is_removed():
    finding = judge(SINK, inventory=make_inventory({"a.js": CODE}, version="2.0.0"))
    assert finding.evidence_checks[0].status == "wrong_package"
    assert finding.status == "REJECTED_INVALID_EVIDENCE"
