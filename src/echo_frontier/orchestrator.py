"""Connects the components. Holds no analysis, scoring or validation logic."""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .acquisition import adapter_for
from .acquisition.http import RegistryClient
from .config import Limits
from .demo import ScriptedModel, create_artifact
from .discovery import discover
from .extraction import build_inventory, extract
from .llm import LLMProvider
from .models.finding import DiscoveryResult
from .models.package import DownloadedArtifact, PackageRef
from .models.source import ExtractedPackage, PreparedSource, ScanCoverage
from .source_analysis import measure_coverage, prepare


@dataclass(frozen=True)
class ScanResult:
    artifact: DownloadedArtifact
    coverage: ScanCoverage
    discovery: DiscoveryResult


@contextmanager
def open_package(
    ref: PackageRef, limits: Limits, client: RegistryClient | None = None
) -> Iterator[tuple[DownloadedArtifact, ExtractedPackage]]:
    """Download and unpack one version. Everything on disk is deleted on exit."""
    with (
        tempfile.TemporaryDirectory(prefix="echo-frontier-") as workspace,
        client or RegistryClient() as registry,
    ):
        artifact = adapter_for(ref.ecosystem, registry, limits).fetch(
            ref, Path(workspace) / "artifact"
        )
        yield artifact, extract(artifact, Path(workspace) / "source", limits)


def load_source(
    ref: PackageRef, limits: Limits, client: RegistryClient | None = None
) -> tuple[DownloadedArtifact, PreparedSource]:
    """Download a version and choose what to analyse. Leaves nothing on disk."""
    with open_package(ref, limits, client) as (artifact, extracted):
        return artifact, prepare(build_inventory(extracted, limits), limits)


def scan_package(
    ref: PackageRef,
    limits: Limits,
    llm: LLMProvider,
    concurrency: int = 1,
    client: RegistryClient | None = None,
) -> ScanResult:
    artifact, source = load_source(ref, limits, client)
    return _analyse(artifact, source, llm, limits, concurrency)


def scan_demo(limits: Limits) -> ScanResult:
    """Run the same stages on the synthetic package, with no network and no real model."""
    with tempfile.TemporaryDirectory(prefix="echo-frontier-") as workspace:
        artifact = create_artifact(Path(workspace))
        extracted = extract(artifact, Path(workspace) / "source", limits)
        source = prepare(build_inventory(extracted, limits), limits)
    return _analyse(artifact, source, ScriptedModel(), limits, synthetic=True)


def _analyse(
    artifact: DownloadedArtifact,
    source: PreparedSource,
    llm: LLMProvider,
    limits: Limits,
    concurrency: int = 1,
    synthetic: bool = False,
) -> ScanResult:
    discovery = discover(
        artifact,
        source,
        llm,
        max_request_chars=limits.max_request_chars,
        concurrency=concurrency,
        synthetic=synthetic,
    )
    return ScanResult(artifact, measure_coverage(source, discovery.analyzed_chunks), discovery)
