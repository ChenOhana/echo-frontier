"""Writes a scan to local files. Nothing here can send anything."""

from .files import DEFAULT_FOLDER, check_folder, save
from .pages import customer_advisory, researcher_report

__all__ = ["DEFAULT_FOLDER", "check_folder", "customer_advisory", "researcher_report", "save"]
