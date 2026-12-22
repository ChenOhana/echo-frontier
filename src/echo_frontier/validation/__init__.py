"""Checks claims against the real files. Uses no model, and never repairs a citation."""

from .evidence import validate

__all__ = ["validate"]
