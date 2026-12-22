"""A synthetic package and a scripted model, to show the pipeline without network or key.

Only the download and the model are replaced. Every other stage is the real one.
"""

import hashlib
import json
import re
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from ..llm import Completion
from ..llm.base import T
from ..models.package import ArtifactKind, DownloadedArtifact, PackageMetadata, PackageRef

_HERE = Path(__file__).parent
_CHUNK_HEADER = re.compile(r'^=== CHUNK (\S+) (".*") \w+ ===$', re.MULTILINE)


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
            summary="Synthetic package for the offline demo. Not a real package.",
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


class ScriptedDiscovery:
    """Plays back answers written by hand, including one with an invented quote."""

    name = "scripted-mock-discovery"

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        answer = json.loads((_HERE / "discovery.json").read_text(encoding="utf-8"))
        # The script names files. A real model would use the chunk IDs in the prompt.
        chunk_ids = {json.loads(path): chunk for chunk, path in _CHUNK_HEADER.findall(user)}
        cited = [e for candidate in answer["candidates"] for e in candidate["evidence"]]
        for item in cited + answer["dismissed"]:
            item["chunk_id"] = chunk_ids[item["chunk_id"]]
        return Completion(schema.model_validate(answer), self.name)


class ScriptedReviewer:
    """Plays back a review, chosen by the title of the claim in the prompt."""

    name = "scripted-mock-reviewer"

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        reviews = json.loads((_HERE / "review.json").read_text(encoding="utf-8"))
        answer = next(review for title, review in reviews.items() if title in user)
        return Completion(schema.model_validate(answer), self.name)
