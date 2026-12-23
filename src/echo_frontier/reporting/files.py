import errno
import json
import os
import re
from pathlib import Path
from typing import NamedTuple

from ..models.report import ScanReport
from .pages import customer_advisory, researcher_report

DEFAULT_FOLDER = Path("reports/scans")  # git-ignored in this repository


class SavedReport(NamedTuple):
    researcher: Path
    customer: Path | None  # none if no finding is strong enough
    json: Path


def check_folder(folder: Path) -> None:
    """Fail before a scan is paid for, not after, if its report could not be saved."""
    folder.mkdir(parents=True, exist_ok=True)
    if not os.access(folder, os.W_OK | os.X_OK):
        raise PermissionError(errno.EACCES, "Permission denied")


def save(report: ScanReport, folder: Path) -> SavedReport:
    """Write the files into a new folder that only the current user can open."""
    ref = report.artifact.ref
    name = re.sub(r"[^\w.-]+", "-", f"{ref.ecosystem}-{ref.name}-{ref.version}", flags=re.ASCII)
    target = folder / f"{name}-{report.metadata.scan_id}"
    folder.mkdir(parents=True, exist_ok=True)
    target.mkdir(mode=0o700)  # fails if it exists, so no earlier report is overwritten
    # Watchlist drafts stay in the researcher report, so that a weak claim is not sent by accident.
    drafts = [finding.advisory for finding in report.actionable if finding.advisory]
    saved = SavedReport(
        researcher=target / "researcher-report.html",
        customer=target / "customer-advisory.html" if drafts else None,
        json=target / "report.json",
    )
    _write(saved.json, _to_json(report))
    _write(saved.researcher, researcher_report(report))
    if saved.customer:
        _write(saved.customer, customer_advisory(drafts))
    return saved


def _to_json(report: ScanReport) -> str:
    text = json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
    # Invisible and control characters stay readable as escapes, and cannot act on a terminal.
    return "".join(c if c.isprintable() or c == "\n" else json.dumps(c)[1:-1] for c in text)


def _write(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(descriptor, "w", encoding="utf-8", newline="\n") as file:
        file.write(text)
