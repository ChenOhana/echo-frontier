import json
import tomllib
from collections import defaultdict
from collections.abc import Collection
from pathlib import PurePosixPath
from typing import Any

from ..config import Limits
from ..models.source import (
    Language,
    PreparedSource,
    ScanCoverage,
    SkippedFile,
    SkipReason,
    SourceChunk,
    SourceFile,
    SourceInventory,
)
from .chunking import chunk_file, split_file
from .signals import find_signals

_MANIFEST_BONUS = 1000  # always read: it holds install scripts and entry points
_ENTRY_POINT_BONUS = 15
_BUILD_DIRS = {"dist", "build", "umd", "esm", "cjs", "es", "esm-browser", "esm-node", "bundles"}


def prepare(inventory: SourceInventory, limits: Limits) -> PreparedSource:
    """Choose what the model reads, most security-relevant first, within the limits."""
    entry_points = _entry_points(inventory)
    has_original_source = any(
        not _is_build_output(f.path) for f in inventory.files if f.language is not Language.MANIFEST
    )

    def file_score(file: SourceFile) -> float:
        score = float(find_signals(file.text, file.language)[0])
        if file.language is Language.MANIFEST:
            score += _MANIFEST_BONUS
        if file.path in entry_points:
            score += _ENTRY_POINT_BONUS
        if has_original_source and _is_build_output(file.path):
            score /= 4  # most likely a compiled copy of source we already have
        return score

    scores = {file.path: file_score(file) for file in inventory.files}
    ranked = sorted(inventory.files, key=lambda f: (-scores[f.path], f.path))
    totals = {file.path: len(split_file(file, limits.max_chunk_chars)) for file in ranked}
    chosen = _choose_chunks(
        [chunk_file(file, limits.max_chunk_chars) for file in ranked[: limits.max_files]],
        always={f.path for f in ranked if f.language is Language.MANIFEST} | entry_points,
        limits=limits,
    )

    kept = defaultdict(int)
    for chunk in chosen:
        kept[chunk.path] += 1
    skipped = list(inventory.skipped)
    for position, file in enumerate(ranked):
        total = totals[file.path]
        if position >= limits.max_files:
            skipped.append(SkippedFile(path=file.path, reason=SkipReason.FILE_LIMIT))
        elif kept[file.path] < total:
            missing = total - kept[file.path]
            skipped.append(
                SkippedFile(
                    path=file.path,
                    reason=SkipReason.CHUNK_LIMIT,
                    detail=f"{missing} of {total} chunks not analysed",
                )
            )

    return PreparedSource(
        ref=inventory.ref,
        chunks=tuple(chosen),
        entry_points=tuple(sorted(entry_points)),
        readme=inventory.readme,
        files_in_package=len(inventory.files) + len(inventory.skipped),
        files_total=len(inventory.files),
        chunks_total=sum(totals.values()),
        lines_total=sum(len(f.lines) for f in inventory.files),
        skipped=tuple(skipped),
    )


def measure_coverage(source: PreparedSource, analyzed: Collection[str]) -> ScanCoverage:
    """Report what was covered, given the IDs of the chunks that were really analysed."""
    lines: dict[str, set[int]] = defaultdict(set)
    failed: dict[str, int] = defaultdict(int)
    for chunk in source.chunks:
        if chunk.chunk_id in analyzed:
            lines[chunk.path].update(range(chunk.start_line, chunk.end_line + 1))
        else:
            failed[chunk.path] += 1
    return ScanCoverage(
        files_in_package=source.files_in_package,
        files_total=source.files_total,
        files_analyzed=len(lines),
        chunks_total=source.chunks_total,
        chunks_analyzed=sum(c.chunk_id in analyzed for c in source.chunks),
        code_files_analyzed=len(
            {
                c.path
                for c in source.chunks
                if c.chunk_id in analyzed and c.language is not Language.MANIFEST
            }
        ),
        lines_total=source.lines_total,
        lines_analyzed=sum(map(len, lines.values())),  # overlaps are counted once
        skipped=source.skipped
        + tuple(
            SkippedFile(
                path=path, reason=SkipReason.MODEL_FAILURE, detail=f"{count} chunks not analysed"
            )
            for path, count in failed.items()
        ),
    )


def _choose_chunks(
    files: list[list[SourceChunk]], always: set[str], limits: Limits
) -> list[SourceChunk]:
    """Take the best chunk of each relevant file first, then the best of what is left.

    One huge file cannot use the whole budget this way, and files without any
    signal do not take places from risky code.
    """
    scores = {
        c.chunk_id: find_signals(c.text, c.language)[0] for chunks in files for c in chunks
    }
    first: list[SourceChunk] = []
    rest: list[SourceChunk] = []
    for chunks in files:
        ordered = sorted(chunks, key=lambda c: -scores[c.chunk_id])
        relevant = bool(ordered) and (scores[ordered[0].chunk_id] > 0 or ordered[0].path in always)
        first += ordered[:1] if relevant else []
        rest += ordered[1:] if relevant else ordered
    rest.sort(key=lambda c: -scores[c.chunk_id])

    chosen: list[SourceChunk] = []
    budget = limits.max_total_chars
    for chunk in first + rest:
        if len(chosen) == limits.max_chunks:
            break
        if len(chunk.text) <= budget:
            chosen.append(chunk)
            budget -= len(chunk.text)
    return chosen


def _is_build_output(path: str) -> bool:
    return bool(_BUILD_DIRS.intersection(PurePosixPath(path).parts[:-1]))


def _entry_points(inventory: SourceInventory) -> set[str]:
    """Files that outside code calls directly, taken from the package manifest."""
    targets: list[str] = []
    if manifest := inventory.get("package.json"):
        targets = ["index.js", *_npm_targets(_parse(json.loads, manifest.text))]
    elif manifest := inventory.get("pyproject.toml"):
        scripts = _parse(tomllib.loads, manifest.text).get("project", {})
        scripts = scripts.get("scripts", {}) if isinstance(scripts, dict) else {}
        for target in scripts.values() if isinstance(scripts, dict) else ():
            module = str(target).split(":")[0].replace(".", "/")
            targets += [f"{module}.py", f"src/{module}.py", f"{module}/__init__.py"]

    paths = {f.path for f in inventory.files}
    found = set()
    for target in targets:
        clean = target.removeprefix("./").rstrip("/")
        candidates = (clean, f"{clean}.js", f"{clean}/index.js")
        found.update(paths.intersection(candidates))
    return found


def _npm_targets(manifest: dict[str, Any]) -> list[str]:
    found = []
    pending = [manifest.get(key) for key in ("main", "module", "browser", "bin", "exports")]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return found


def _parse(loads: Any, text: str) -> dict[str, Any]:
    """Read a manifest. A broken one only costs us the entry-point hints."""
    try:
        value = loads(text)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}
