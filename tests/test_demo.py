import socket
import tempfile
from pathlib import Path

import pytest

from echo_frontier.config import Limits
from echo_frontier.demo import create_artifact
from echo_frontier.extraction import build_inventory, extract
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
    assert result.discovery.errors == ()


def test_everything_in_the_demo_is_labelled_synthetic(result):
    assert "synthetic" in result.artifact.ref.name
    for candidate in result.discovery.candidates:
        assert candidate.synthetic
        assert candidate.title.startswith("[SYNTHETIC]")


def test_demo_has_true_quotes_and_exactly_one_invented_quote(result, tmp_path):
    inventory = build_inventory(extract(create_artifact(tmp_path), tmp_path / "x", Limits()), Limits())

    def is_real(evidence):
        lines = inventory.get(evidence.path).lines[evidence.lines.start - 1 : evidence.lines.end]
        return evidence.quote in "\n".join(lines)

    real = {c.family: all(map(is_real, c.evidence)) for c in result.discovery.candidates}
    assert real == {"command_injection": True, "path_traversal": True, "code_injection": False}


def test_demo_leaves_nothing_behind(no_network, monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    scan_demo(Limits())
    assert list(Path(tmp_path).iterdir()) == []
