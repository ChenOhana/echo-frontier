"""Downloads one exact published version. Never installs, imports or runs it."""

from pathlib import Path
from typing import Protocol

from ..config import Limits
from ..models.package import DownloadedArtifact, Ecosystem, PackageRef
from .http import RegistryClient
from .npm import NpmAdapter
from .pypi import PypiAdapter


class RegistryAdapter(Protocol):
    def fetch(self, ref: PackageRef, dest: Path) -> DownloadedArtifact: ...


def adapter_for(ecosystem: Ecosystem, client: RegistryClient, limits: Limits) -> RegistryAdapter:
    adapters = {Ecosystem.NPM: NpmAdapter, Ecosystem.PYPI: PypiAdapter}
    return adapters[ecosystem](client, limits)
