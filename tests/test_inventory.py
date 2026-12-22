import hashlib

import pytest
from factories import make_ref

from echo_frontier.config import Limits
from echo_frontier.extraction import build_inventory
from echo_frontier.models.source import ExtractedPackage, SkippedFile


@pytest.fixture
def inventory(tmp_path):
    def build(files, skipped=(), **limits):
        for path, data in files.items():
            target = tmp_path / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        package = ExtractedPackage(
            ref=make_ref(), root=tmp_path, files=tuple(files), skipped=tuple(skipped)
        )
        return build_inventory(package, Limits(**limits))

    return build


def reasons(result):
    return {s.path: str(s.reason) for s in result.skipped}


def test_every_file_is_either_kept_or_explained(inventory):
    files = {
        "package.json": b"{}",
        "index.js": b"a()\n",
        "bin/tool": b"#!/usr/bin/env node\nb()\n",
        "LICENSE": b"MIT",
        "test/a.js": b"t()\n",
        "big.js": b"x()\n" * 50,
        "nul.js": b"a\0b",
        "copy.js": b"index()\n",
        "copy2.js": b"index()\n",
    }
    result = inventory(files, max_file_bytes=100)
    assert [f.path for f in result.files] == ["bin/tool", "copy.js", "index.js", "package.json"]
    assert reasons(result) == {
        "LICENSE": "not_source_code",
        "test/a.js": "test_code",
        "big.js": "too_large",
        "nul.js": "binary",
        "copy2.js": "duplicate",
    }


def test_entries_skipped_during_extraction_are_carried_over(inventory):
    link = SkippedFile(path="link", reason="link_or_special")
    assert inventory({"a.js": b"a()\n"}, skipped=[link]).skipped == (link,)


def test_hash_is_of_the_original_bytes_even_when_redacted(inventory):
    data = b"\xef\xbb\xbfapi_key = '9f8e7d6c5b4a39281706'\r\n"
    (file,) = inventory({"a.py": data}).files
    assert file.sha256 == hashlib.sha256(data).hexdigest()
    assert file.text == "api_key = '[REDACTED]'\n"
    assert file.redaction_count == 1


def test_old_encodings_are_readable(inventory):
    (file,) = inventory({"a.py": "# café\n".encode("latin-1")}).files
    assert file.text == "# café\n"
