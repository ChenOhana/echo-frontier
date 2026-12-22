"""Connects the components. Holds no analysis, scoring or validation logic."""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .acquisition import adapter_for
from .acquisition.http import RegistryClient
from .config import Limits
from .extraction import extract
from .models.package import DownloadedArtifact, PackageRef
from .models.source import ExtractedPackage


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
