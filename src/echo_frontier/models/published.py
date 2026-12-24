from .base import FrozenModel
from .finding import VulnerabilityFamily


class PublishedAdvisory(FrozenModel):
    """A public advisory that covers the scanned version. Its text is untrusted."""

    names: tuple[str, ...]  # one problem can have several, such as a CVE and a GHSA
    summary: str
    families: tuple[VulnerabilityFamily, ...] = ()  # that it could describe
