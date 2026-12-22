"""Valid synthetic models, so each test only states what it cares about."""

from echo_frontier.models.finding import FindingEvidence, VulnerabilityCandidate
from echo_frontier.models.package import PackageRef
from echo_frontier.models.source import SourceFile, SourceInventory


def make_ref(**overrides):
    return PackageRef(**(dict(ecosystem="npm", name="synthetic-pkg", version="1.0.0") | overrides))


def make_evidence(**overrides):
    values = dict(role="sink", chunk_id="c1", cited_start=1, cited_end=1, quote="exec(cmd)")
    return FindingEvidence(**(values | overrides))


def make_candidate(**overrides):
    values = dict(
        candidate_id="cand-1",
        package=make_ref(),
        discovery_model="mock-discovery",
        synthetic=True,
        title="Synthetic command injection",
        family="command_injection",
        severity="high",
        severity_rationale="Synthetic",
        reachability="exposed_partial_path",
        attacker_input="name argument",
        sensitive_operation="exec",
        security_boundary="library caller",
        impact="Synthetic",
        reasoning="Synthetic",
        flow_trace="partial",
        input_trust="external_assumed",
        mitigation_analysis="none_found",
        evidence=(make_evidence(),),
    )
    return VulnerabilityCandidate(**(values | overrides))


def make_inventory(files, **overrides):
    sources = tuple(
        SourceFile(path=path, language="javascript", text=text, sha256="a" * 64)
        for path, text in files.items()
    )
    return SourceInventory(ref=make_ref(**overrides), files=sources)


def cite(role, path, line, quote, end=None):
    lines = dict(start=line, end=end or line)
    return make_evidence(role=role, path=path, lines=lines, cited_start=line, quote=quote)
