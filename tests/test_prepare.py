import json

import pytest
from factories import make_ref

from echo_frontier.config import Limits
from echo_frontier.models.source import SkippedFile, SourceFile, SourceInventory
from echo_frontier.source_analysis import measure_coverage, prepare
from echo_frontier.source_analysis.signals import find_signals


def inventory(files, skipped=()):
    kinds = {"py": "python", "js": "javascript", "json": "manifest", "toml": "manifest"}
    return SourceInventory(
        ref=make_ref(),
        files=tuple(
            SourceFile(path=p, language=kinds[p.rsplit(".")[-1]], text=t, sha256="a" * 64)
            for p, t in files.items()
        ),
        skipped=skipped,
    )


def order(files, **limits):
    return [c.path for c in prepare(inventory(files), Limits(**limits)).chunks]


def reasons(source):
    return {s.path: str(s.reason) for s in source.skipped}


@pytest.mark.parametrize(
    ("language", "line", "signal"),
    [
        ("python", "subprocess.run(cmd, shell=True)", "process_execution"),
        ("python", "data = pickle.loads(blob)", "deserialization"),
        ("python", "cursor.execute(q)", "sql"),
        ("python", "tar.extractall(path)", "archive_extraction"),
        ("python", "return mark_safe(html)", "html_rendering"),
        ("javascript", "require('child_process')", "process_execution"),
        ("javascript", "target[key] = source[key]", "prototype_mutation"),
        ("javascript", "el.innerHTML = value", "html_rendering"),
        ("typescript", "new Function(body)", "dynamic_code"),
        ("manifest", '"postinstall": "node x.js"', "install_script"),
    ],
)
def test_signals_cover_the_main_vulnerability_families(language, line, signal):
    assert signal in find_signals(line, language)[1]


@pytest.mark.parametrize("line", ["# os.system(x)", "model.eval()", "regexec(1)", "value = 1"])
def test_signals_ignore_comments_and_lookalikes(line):
    assert find_signals(line, "python") == (0, ())


def test_regular_expression_exec_is_not_process_execution():
    assert find_signals("const m = pattern.exec(text)", "javascript") == (0, ())


def test_risky_files_come_first_after_the_manifest():
    files = {"a.js": "x = 1\n", "z.js": "child_process.exec(cmd)\n", "package.json": "{}"}
    assert order(files) == ["package.json", "z.js", "a.js"]


def test_entry_points_rank_above_equal_files():
    manifest = json.dumps({"exports": {".": {"import": "./lib/m.js"}}, "bin": "cli"})
    files = {"a.js": "x\n", "cli.js": "x\n", "lib/m.js": "x\n", "package.json": manifest}
    source = prepare(inventory(files), Limits())
    assert source.entry_points == ("cli.js", "lib/m.js")
    assert source.chunks[-1].path == "a.js"


def test_python_scripts_are_entry_points():
    manifest = '[project.scripts]\ntool = "pkg.cli:main"\n'
    source = prepare(inventory({"pyproject.toml": manifest, "pkg/cli.py": "x\n"}), Limits())
    assert source.entry_points == ("pkg/cli.py",)


@pytest.mark.parametrize("text", ["{broken", "[]", '{"main": 5, "exports": [null]}', "[" * 100_000])
def test_broken_manifests_are_tolerated(text):
    assert prepare(inventory({"package.json": text, "a.js": "x\n"}), Limits()).entry_points == ()


def test_build_output_ranks_below_original_source_but_is_kept():
    risky = "child_process.exec(cmd)\n"
    assert order({"dist/a.js": risky, "src/a.js": risky}) == ["src/a.js", "dist/a.js"]
    assert order({"dist/a.js": risky}) == ["dist/a.js"]


def test_one_huge_file_cannot_use_the_whole_budget():
    files = {"huge.js": "exec(cmd);\n" * 3000, "a.js": "fetch(u)\n", "b.js": "parse(x)\n"}
    chosen = order(files, max_chunks=3, max_files=3, max_chunk_chars=1000)
    assert set(chosen) == {"huge.js", "a.js", "b.js"}


def test_files_without_signals_do_not_displace_risky_code():
    files = {"risky.js": "exec(cmd);\n" * 200, "a.js": "x\n", "b.js": "y\n", "index.js": "z\n"}
    source = prepare(inventory(files | {"package.json": "{}"}), Limits(max_chunks=4, max_chunk_chars=1000))
    chosen = sorted(c.path for c in source.chunks)
    assert chosen == ["index.js", "package.json", "risky.js", "risky.js"]


def test_total_text_is_limited_and_small_chunks_fill_the_gap():
    files = {"big.js": "exec(cmd);\n" * 80, "mid.js": "fetch(u);\n" * 60, "tiny.js": "parse(x)\n"}
    source = prepare(inventory(files), Limits(max_total_chars=1000))
    assert [c.path for c in source.chunks] == ["big.js", "tiny.js"]
    assert reasons(source) == {"mid.js": "chunk_limit"}


def test_limits_are_disclosed():
    files = {"huge.js": "exec(cmd);\n" * 300, "a.js": "exec(x)\n", "b.js": "y\n"}
    source = prepare(inventory(files), Limits(max_files=2, max_chunks=2, max_chunk_chars=1000))
    assert reasons(source) == {"huge.js": "chunk_limit", "b.js": "file_limit"}
    detail = next(s.detail for s in source.skipped if s.path == "huge.js")
    assert detail == "3 of 4 chunks not analysed"
    coverage = measure_coverage(source, [c.chunk_id for c in source.chunks])
    assert coverage.status == "partial"
    assert (coverage.files_analyzed, coverage.files_total) == (2, 3)
    assert coverage.lines_analyzed < coverage.lines_total


def test_full_analysis_is_complete_and_counts_overlap_once():
    source = prepare(inventory({"a.js": "        x = 1\n" * 300}), Limits(max_chunk_chars=1000))
    coverage = measure_coverage(source, [c.chunk_id for c in source.chunks])
    assert coverage.status == "complete"
    assert coverage.lines_analyzed == coverage.lines_total == 300


def test_chunks_the_model_failed_on_are_reported():
    source = prepare(inventory({"a.js": "x\n", "b.js": "y\n"}), Limits())
    coverage = measure_coverage(source, [source.chunks[0].chunk_id])
    assert coverage.status == "partial"
    assert [str(s.reason) for s in coverage.skipped] == ["model_failure"]


def test_reading_only_the_manifest_is_inconclusive():
    skipped = (SkippedFile(path="dist/index.js", reason="minified"),)
    source = prepare(inventory({"package.json": "{}"}, skipped), Limits())
    coverage = measure_coverage(source, [c.chunk_id for c in source.chunks])
    assert coverage.files_analyzed == 1
    assert coverage.status == "inconclusive"


def test_package_without_readable_source_is_inconclusive():
    skipped = (SkippedFile(path="a.min.js", reason="minified"),)
    coverage = measure_coverage(prepare(inventory({}, skipped), Limits()), [])
    assert coverage.status == "inconclusive"
    assert coverage.files_in_package == 1
