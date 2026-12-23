"""Connects the components. Holds no analysis, scoring or validation logic."""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .config import Limits
from .demo import ScriptedDiscovery, ScriptedReviewer, create_artifact
from .discovery import discover
from .extraction import build_inventory, extract
from .fetch import adapter_for
from .fetch.http import RegistryClient
from .llm import LLMProvider
from .models.finding import DiscoveryResult, Finding
from .models.package import DownloadedArtifact, PackageRef
from .models.source import ExtractedPackage, PreparedSource, ScanCoverage, SourceInventory
from .prioritization import prioritize
from .review import ReviewResult, review
from .source_analysis import measure_coverage, prepare
from .validation import merge_duplicates, validate


@dataclass(frozen=True)
class ScanResult:
    artifact: DownloadedArtifact
    coverage: ScanCoverage
    discovery: DiscoveryResult
    reviewed: ReviewResult
    findings: tuple[Finding, ...]  # ranked, with the removed ones last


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
) -> tuple[DownloadedArtifact, SourceInventory, PreparedSource]:
    """Download a version and choose what to analyse. Leaves nothing on disk."""
    with open_package(ref, limits, client) as (artifact, extracted):
        inventory = build_inventory(extracted, limits)
    return artifact, inventory, prepare(inventory, limits)


def scan_package(
    ref: PackageRef,
    limits: Limits,
    llm: LLMProvider,
    reviewer: LLMProvider | None = None,
    concurrency: int = 1,
    client: RegistryClient | None = None,
) -> ScanResult:
    return _analyse(*load_source(ref, limits, client), llm, reviewer, limits, concurrency)


def scan_demo(limits: Limits) -> ScanResult:
    """Run the same stages on the synthetic package, with no network and no real model."""
    with tempfile.TemporaryDirectory(prefix="echo-frontier-") as workspace:
        artifact = create_artifact(Path(workspace))
        extracted = extract(artifact, Path(workspace) / "source", limits)
        inventory = build_inventory(extracted, limits)
    source = prepare(inventory, limits)
    models = ScriptedDiscovery(), ScriptedReviewer()
    return _analyse(artifact, inventory, source, *models, limits, synthetic=True)


def _analyse(
    artifact: DownloadedArtifact,
    inventory: SourceInventory,
    source: PreparedSource,
    llm: LLMProvider,
    reviewer: LLMProvider | None,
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
    # Validation is free and comes first, so no review is spent on invented evidence.
    findings = merge_duplicates(validate(discovery.candidates, inventory))
    reviewed = ReviewResult(tuple(findings))
    if reviewer:
        reviewed = review(
            findings, inventory, reviewer, max_reviews=limits.max_reviews, concurrency=concurrency
        )
    coverage = measure_coverage(source, discovery.analyzed_chunks)
    ranked = tuple(prioritize(reviewed.findings))
    return ScanResult(artifact, coverage, discovery, reviewed, ranked)
