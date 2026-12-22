"""Checks claims against the real files. Uses no model, and never repairs a citation."""

from .duplicates import merge_duplicates
from .evidence import validate

__all__ = ["merge_duplicates", "validate"]
