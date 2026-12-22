import gzip
import stat
import tarfile
import zipfile

import pytest
from archives import HARMLESS, artifact, member, tar_bytes, tbz, tgz, zipped

from echo_frontier.config import Limits
from echo_frontier.errors import ArchiveLimitError, CorruptArchiveError, UnsafeArchiveError
from echo_frontier.extraction import extract

MEMBERS = [member(name, data) for name, data in HARMLESS.items()]
TRAVERSALS = ["../evil", "package/../../evil", "/etc/evil", "..\\evil", "C:\\evil", "C:/evil"]


def run(tmp_path, data, kind="npm_tarball", **limits):
    return extract(artifact(tmp_path / "a.bin", data, kind), tmp_path / "out", Limits(**limits))


def written(tmp_path):
    return {str(p.relative_to(tmp_path / "out")) for p in (tmp_path / "out").rglob("*")}


@pytest.mark.parametrize("data", [tgz(*MEMBERS), tbz(*MEMBERS), zipped(HARMLESS)])
def test_extracts_relative_to_the_package_directory(data, tmp_path):
    package = run(tmp_path, data)
    assert package.files == ("index.js", "lib/a.js")
    assert (package.root / "lib/a.js").read_bytes() == b"a"
    assert package.skipped == ()


def test_wheel_paths_are_kept_whole(tmp_path):
    package = run(tmp_path, zipped({"pkg/a.py": b"a"}), kind="pypi_wheel")
    assert package.files == ("pkg/a.py",)


@pytest.mark.parametrize("name", TRAVERSALS)
@pytest.mark.parametrize("build", [lambda n: tgz(*MEMBERS, member(n, b"x")), lambda n: zipped({n: b"x"})])
def test_path_traversal_fails_the_whole_archive(build, name, tmp_path):
    with pytest.raises(UnsafeArchiveError, match="outside the package"):
        run(tmp_path, build(name))
    assert {p.name for p in tmp_path.iterdir()} == {"a.bin", "out"}


def test_link_with_traversal_name_is_also_refused(tmp_path):
    with pytest.raises(UnsafeArchiveError):
        run(tmp_path, tgz(member("../evil", type=tarfile.SYMTYPE, linkname="/etc")))


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE]
)
def test_links_and_special_files_are_skipped_and_recorded(kind, tmp_path):
    bad = member("package/bad", type=kind, linkname="/etc/passwd")
    package = run(tmp_path, tgz(*MEMBERS, bad))
    assert [(s.path, s.reason) for s in package.skipped] == [("bad", "link_or_special")]
    assert "package/bad" not in written(tmp_path)


def test_zip_symlinks_are_skipped(tmp_path):
    link = zipfile.ZipInfo("package/bad")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    package = run(tmp_path, zipped({**HARMLESS, link: b"/etc/passwd"}))
    assert [s.reason for s in package.skipped] == ["link_or_special"]


def test_nothing_is_written_through_a_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    link = member("package/dir", type=tarfile.SYMTYPE, linkname=str(outside))
    run(tmp_path, tgz(link, member("package/dir/evil", b"x")))
    assert list(outside.iterdir()) == []


def test_files_are_never_executable(tmp_path):
    package = run(tmp_path, tgz(member("package/run.sh", b"x", mode=0o4777)))
    assert (package.root / "run.sh").stat().st_mode & 0o7111 == 0


@pytest.mark.parametrize("name", ["package/\x1b[2Jbad.js", "package/new\nline", "package/" + "a" * 300])
def test_unsafe_names_are_skipped_and_escaped(name, tmp_path):
    package = run(tmp_path, tgz(*MEMBERS, member(name, b"x")))
    (skipped,) = package.skipped
    assert skipped.reason == "unsafe_name"
    assert skipped.path.isprintable()


def test_undecodable_names_are_skipped(tmp_path):
    info, data = member("package/bad\udcff.js", b"x")
    info.pax_headers = {}
    raw = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape") + b"x".ljust(512, b"\0")
    package = run(tmp_path, gzip.compress(raw + tar_bytes(*MEMBERS)))
    assert [s.reason for s in package.skipped] == ["unsafe_name"]


def test_repeated_path_keeps_the_last_copy(tmp_path):
    package = run(tmp_path, tgz(member("package/a.js", b"old"), member("package/a.js", b"new")))
    assert package.files == ("a.js",)
    assert (package.root / "a.js").read_bytes() == b"new"


@pytest.mark.parametrize("build", [lambda: tgz(*MEMBERS), lambda: zipped(HARMLESS)])
def test_entry_limit(build, tmp_path):
    with pytest.raises(ArchiveLimitError, match="more than 1 entries"):
        run(tmp_path, build(), max_archive_entries=1)


@pytest.mark.parametrize(
    "build", [lambda d: tgz(member("package/a", d)), lambda d: zipped({"package/a": d})]
)
def test_decompression_bomb_is_stopped(build, tmp_path):
    with pytest.raises(ArchiveLimitError, match="expands to more"):
        run(tmp_path, build(b"\0" * 5_000_000), max_extracted_bytes=1000, max_archive_entries=10)
    assert sum(p.stat().st_size for p in (tmp_path / "out").rglob("*")) == 0
    assert not (tmp_path / "a.bin.tar").exists()


def test_bomb_hidden_in_headers_is_stopped(tmp_path):
    info, _ = member("package/a")
    info.pax_headers = {"comment": "x" * 5_000_000}
    with pytest.raises(ArchiveLimitError):
        run(tmp_path, tgz((info, b"")), max_extracted_bytes=1000, max_archive_entries=10)


@pytest.mark.parametrize("gap", [b"", b"\0" * 512])
def test_entries_hidden_after_a_false_end_are_detected(gap, tmp_path):
    visible = tar_bytes(member("package/a.js", b"x"))[:1024]
    hidden = tar_bytes(member("package/hidden.js", b"evil"))
    damaged = b"\xff" * 512 if not gap else gap
    with pytest.raises(CorruptArchiveError, match="after its last entry"):
        run(tmp_path, gzip.compress(visible + damaged + hidden))


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"plain text",
        b"PK\x03\x04broken",
        gzip.compress(b"not a tar" * 100),
        tgz(*MEMBERS)[:-20],
        tgz(member("package/a", b"file"), member("package/a/b", b"needs a directory")),
    ],
)
def test_damaged_archives_are_reported(data, tmp_path):
    with pytest.raises(CorruptArchiveError):
        run(tmp_path, data)


def test_refuses_to_reuse_a_directory(tmp_path):
    (tmp_path / "out").mkdir()
    with pytest.raises(FileExistsError):
        run(tmp_path, tgz(*MEMBERS))
