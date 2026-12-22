"""Asks a model for candidate vulnerabilities. Everything it returns is an unchecked claim."""

from .discover import discover

__all__ = ["discover"]
