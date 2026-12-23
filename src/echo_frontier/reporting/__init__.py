"""Writes a scan to local files. Nothing here can send anything."""

from .files import DEFAULT_FOLDER, save
from .markdown import render

__all__ = ["DEFAULT_FOLDER", "render", "save"]
