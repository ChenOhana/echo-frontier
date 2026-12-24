"""A sample report that shows everything a report can contain.

No real scan would show it all at once, so the package, the claims and the reviews are
invented. The stages in between are the real ones. This is never used for a real scan.
"""

import hashlib
import json
import re
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import ModelUnavailableError
from ..llm import Completion
from ..llm.base import T
from ..models.finding import VulnerabilityFamily
from ..models.package import ArtifactKind, DownloadedArtifact, PackageMetadata, PackageRef
from ..models.published import PublishedAdvisory

_HERE = Path(__file__).parent
_CHUNK_HEADER = re.compile(r'^=== CHUNK (\S+) (".*") \w+ ===$', re.MULTILINE)

PUBLISHED = (
    PublishedAdvisory(
        names=("SYNTHETIC-1",),
        summary="[SYNTHETIC] Prototype pollution in synthetic-demo-package",
        families=(VulnerabilityFamily.PROTOTYPE_POLLUTION,),
    ),
    PublishedAdvisory(names=("SYNTHETIC-2",), summary="[SYNTHETIC] Weak random numbers"),
)


def create_artifact(folder: Path) -> DownloadedArtifact:
    """Pack the synthetic package as npm would."""
    archive = folder / "synthetic-demo-package-1.0.0.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        for file in sorted((_HERE / "package").rglob("*")):
            if file.is_file():
                tar.add(file, f"package/{file.relative_to(_HERE / 'package').as_posix()}")
    data = archive.read_bytes()
    return DownloadedArtifact(
        ref=PackageRef(ecosystem="npm", name="synthetic-demo-package", version="1.0.0"),
        metadata=PackageMetadata(
            resolved_name="synthetic-demo-package",
            resolved_version="1.0.0",
            summary="Synthetic package for the sample report. Not a real package.",
            withdrawn_reason="[SYNTHETIC] Invented notice: no longer maintained.",
        ),
        kind=ArtifactKind.NPM_TARBALL,
        filename=archive.name,
        url="synthetic:not-downloaded",
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        registry_digest_algorithm=None,
        downloaded_at=datetime.now(UTC),
        path=archive,
    )


class SampleFinder:
    """Returns the invented claims of the files in a request, or an invented failure."""

    name = "invented-finder"

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        sample = _load("discovery.json")
        answer: dict[str, list[dict[str, Any]]] = {"candidates": [], "dismissed": []}
        for chunk_id, quoted_path in _CHUNK_HEADER.findall(user):
            of_file = _or_fail(sample.get(json.loads(quoted_path), answer))
            for claim in of_file["candidates"]:
                for item in claim["evidence"]:
                    item["chunk_id"] = chunk_id
            answer["candidates"] += of_file["candidates"]
            answer["dismissed"] += [i | {"chunk_id": chunk_id} for i in of_file["dismissed"]]
        return Completion(schema.model_validate(answer), self.name)


class SampleReviewer:
    """Returns the invented review for the title in a request, or an invented failure."""

    name = "invented-reviewer"

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        answer = next(review for title, review in _load("review.json").items() if title in user)
        return Completion(schema.model_validate(_or_fail(answer)), self.name)


def _load(name: str) -> dict[str, Any]:
    return json.loads((_HERE / name).read_text(encoding="utf-8"))


def _or_fail(answer: dict[str, Any]) -> dict[str, Any]:
    if "error" in answer:
        raise ModelUnavailableError(answer["error"])
    return answer
