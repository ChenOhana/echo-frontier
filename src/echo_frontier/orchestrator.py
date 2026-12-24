"""Connects the components. Holds no analysis, scoring or validation logic."""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import __version__
from .advisory import draft_advisory
from .config import Limits
from .demo import PUBLISHED, SampleFinder, SampleReviewer, create_artifact
from .discovery import discover
from .errors import FetchError
from .extraction import build_inventory, extract
from .fetch import adapter_for
from .fetch.http import RegistryClient
from .llm import LLMProvider, Tell
from .models.finding import Finding
from .models.package import DownloadedArtifact, PackageRef
from .models.published import PublishedAdvisory
from .models.report import ScanMetadata, ScanMode, ScanReport
from .models.source import ExtractedPackage, PreparedSource, SourceInventory
from .prioritization import prioritize
from .published import find_published, mark_published
from .review import ReviewResult, review
from .source_analysis import measure_coverage, prepare
from .validation import merge_duplicates, validate


_NOT_LOOKED_UP = "Published advisories could not be looked up, so a finding may already be public"


@contextmanager
def open_package(
    ref: PackageRef, limits: Limits, client: RegistryClient | None = None
) -> Iterator[tuple[DownloadedArtifact, ExtractedPackage]]:
    """Download and unpack one version. Everything on disk is deleted on exit."""
    with (
        tempfile.TemporaryDirectory(prefix="echo-frontier-") as workspace,
        nullcontext(client) if client else RegistryClient() as registry,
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
    tell: Tell = lambda _: None,
) -> ScanReport:
    """Scan a published version. `tell` receives a short line whenever there is progress."""
    started = datetime.now(UTC)
    with nullcontext(client) if client else RegistryClient() as registry:
        tell("Downloading the package")
        loaded = load_source(ref, limits, registry)
        tell("Looking up published advisories")
        try:
            published = find_published(ref, registry)
        except FetchError:
            published = None  # worth a warning, but not worth losing the scan
    return _analyse(started, *loaded, published, llm, reviewer, limits, concurrency, tell=tell)


def scan_demo() -> ScanReport:
    """Build the sample report from invented claims. Uses no network and asks no model."""
    started = datetime.now(UTC)
    limits = Limits(max_request_chars=1)  # one file in each request, so that one can fail
    with tempfile.TemporaryDirectory(prefix="echo-frontier-") as workspace:
        artifact = create_artifact(Path(workspace))
        extracted = extract(artifact, Path(workspace) / "source", limits)
        inventory = build_inventory(extracted, limits)
    source = prepare(inventory, limits)
    models = SampleFinder(), SampleReviewer()
    return _analyse(
        started, artifact, inventory, source, PUBLISHED, *models, limits, synthetic=True
    )


def _analyse(
    started: datetime,
    artifact: DownloadedArtifact,
    inventory: SourceInventory,
    source: PreparedSource,
    published: tuple[PublishedAdvisory, ...] | None,
    llm: LLMProvider,
    reviewer: LLMProvider | None,
    limits: Limits,
    concurrency: int = 1,
    synthetic: bool = False,
    tell: Tell = lambda _: None,
) -> ScanReport:
    discovery = discover(
        artifact,
        source,
        llm,
        max_request_chars=limits.max_request_chars,
        concurrency=concurrency,
        synthetic=synthetic,
        tell=_during("Reading the code", tell),
    )
    # Validation is free and comes first, so no review is spent on invented evidence.
    findings = merge_duplicates(validate(discovery.candidates, inventory))
    reviewed = ReviewResult(tuple(findings))
    if reviewer:
        reviewed = review(
            findings,
            inventory,
            reviewer,
            max_reviews=limits.max_reviews,
            concurrency=concurrency,
            tell=_during("Challenging the claims", tell),
        )
    ranked = prioritize(mark_published(reviewed.findings, published or ()))
    unchecked = () if published is not None else (_NOT_LOOKED_UP,)
    return ScanReport(
        metadata=ScanMetadata(
            scan_id=f"{started:%Y%m%dT%H%M%SZ}-{uuid4().hex[:6]}",
            tool_version=__version__,
            mode=ScanMode.OFFLINE_SYNTHETIC if synthetic else ScanMode.LIVE,
            started_at=started,
            finished_at=datetime.now(UTC),
            discovery_models=discovery.models,
            review_models=reviewed.models,
            errors=discovery.errors + reviewed.errors + unchecked,
        ),
        artifact=artifact,
        coverage=measure_coverage(source, discovery.analyzed_chunks),
        findings=tuple(_with_advisory(finding, artifact.sha256) for finding in ranked),
        dismissed=discovery.dismissed,
        published=published,
    )


def _during(stage: str, tell: Tell) -> Tell:
    return lambda text: tell(f"{stage}: {text}")


def _with_advisory(finding: Finding, archive_sha256: str) -> Finding:
    if finding.status.is_removed:
        return finding
    return finding.model_copy(update={"advisory": draft_advisory(finding, archive_sha256)})
