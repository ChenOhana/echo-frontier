from pathlib import Path
from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError

from . import __version__
from .config import Limits, LLMSettings
from .connect import ask_for_model, connected_settings, try_models
from .errors import ConfigError, EchoFrontierError
from .llm import create_provider
from .models.package import Ecosystem, PackageRef
from .models.report import ScanReport
from .models.source import CoverageStatus, Language, SourceChunk
from .orchestrator import load_source, scan_demo, scan_package
from .output import heading, print_coverage, print_scan, row
from .reporting import DEFAULT_FOLDER, check_folder, save
from .source_analysis import measure_coverage

EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130
_SHOWN_CHUNKS = 8

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,  # locals can hold keys and unpublished findings
    help="Flag candidate vulnerabilities in npm and PyPI packages for human review. "
    "Every finding is unverified, and reports stay on this machine.",
)

EcosystemOption = Annotated[Ecosystem, typer.Option("--ecosystem", "-e", help="Package registry.")]
PackageOption = Annotated[str, typer.Option("--package", "-p", help="Exact package name.")]
VersionOption = Annotated[
    str, typer.Option("--version", "-v", help="Exact version. Tags and ranges are refused.")
]
MaxFilesOption = Annotated[int, typer.Option(min=1, help="Most source files to analyse.")]
MaxChunksOption = Annotated[int, typer.Option(min=1, help="Most chunks to analyse.")]
OutputOption = Annotated[
    Path, typer.Option("--output-dir", "-o", help="Folder for the reports. Keep it private.")
]


def _fail(message: str, code: int) -> NoReturn:
    typer.secho(f"Error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


def _progress(text: str) -> None:
    typer.echo(f"  {text}", err=True)  # not on stdout, so that redirected results stay clean


def _reasons(error: ValidationError) -> str:
    return "; ".join(e["msg"].removeprefix("Value error, ") for e in error.errors())


def _package_ref(ecosystem: Ecosystem, package: str, version: str) -> PackageRef:
    try:
        return PackageRef(ecosystem=ecosystem, name=package, version=version)
    except ValidationError as error:
        _fail(_reasons(error), EXIT_USAGE)


def _connected() -> LLMSettings:
    """Every command starts here: without a model, Echo Frontier does not run."""
    try:
        return connected_settings()
    except ValidationError as error:
        _fail(_reasons(error), EXIT_USAGE)
    except ConfigError as error:
        _fail(str(error), EXIT_USAGE)
    except EchoFrontierError as error:
        _fail(f"{error} Nothing was saved.", EXIT_FAILURE)


@app.command()
def setup() -> None:
    """Choose how to reach a model: a Claude subscription or an API key."""
    try:
        ask_for_model()
    except ValidationError as error:
        _fail(f"{_reasons(error)}. Nothing was saved.", EXIT_USAGE)
    except EchoFrontierError as error:
        _fail(f"{error} Nothing was saved.", EXIT_FAILURE)


@app.command()
def scan(
    ecosystem: EcosystemOption,
    package: PackageOption,
    version: VersionOption,
    max_files: MaxFilesOption = Limits().max_files,
    max_chunks: MaxChunksOption = Limits().max_chunks,
    output_dir: OutputOption = DEFAULT_FOLDER,
) -> None:
    """Scan one package version with a live model. Needs an API key or a Claude login."""
    ref = _package_ref(ecosystem, package, version)
    settings = _connected()
    limits = Limits(max_files=max_files, max_chunks=max_chunks)
    try:
        check_folder(output_dir)
    except OSError as error:
        _fail(f"cannot write to {output_dir}: {error.strerror or error}", EXIT_USAGE)
    typer.echo(f"Scanning {ref} with {settings.model}. Large packages take several minutes.\n")
    try:
        llm = create_provider(settings, settings.model)
        reviewer = create_provider(settings, settings.review_model) if settings.review_model else None
        report = scan_package(ref, limits, llm, reviewer, settings.llm_concurrency, tell=_progress)
    except EchoFrontierError as error:
        _fail(str(error), EXIT_FAILURE)
    except KeyboardInterrupt:
        _fail("stopped. No further request was sent, and nothing was saved.", EXIT_INTERRUPTED)
    typer.echo("", err=True)
    _finish(report, output_dir)


@app.command()
def inspect(
    ecosystem: EcosystemOption,
    package: PackageOption,
    version: VersionOption,
    max_files: MaxFilesOption = Limits().max_files,
    max_chunks: MaxChunksOption = Limits().max_chunks,
) -> None:
    """Show what a scan would read and skip, without calling a model."""
    ref = _package_ref(ecosystem, package, version)
    _connected()
    try:
        artifact, _, source = load_source(ref, Limits(max_files=max_files, max_chunks=max_chunks))
    except EchoFrontierError as error:
        _fail(str(error), EXIT_FAILURE)

    meta = artifact.metadata
    digest = artifact.registry_digest_algorithm
    row("Requested", str(ref))
    row("Resolved", f"{meta.resolved_name} {meta.resolved_version}")
    if meta.withdrawn_reason:
        row("Warning", f"deprecated or yanked: {meta.withdrawn_reason}")
    row("Artifact", f"{artifact.filename} ({artifact.kind}, {artifact.size_bytes:,} bytes)")
    row("SHA-256", artifact.sha256)
    row("Registry hash", f"matches ({digest})" if digest else "NOT PUBLISHED")

    coverage = measure_coverage(source, [chunk.chunk_id for chunk in source.chunks])
    heading("A scan would cover")
    print_coverage(coverage)

    if source.chunks:
        total = len(source.chunks)
        cut = f" (first {_SHOWN_CHUNKS} of {total})" if total > _SHOWN_CHUNKS else ""
        heading(f"Reading order, by priority{cut}")
        for chunk in source.chunks[:_SHOWN_CHUNKS]:
            row("", f"{chunk.path}:{chunk.start_line}-{chunk.end_line} ({_why_read(chunk)})")
    typer.echo("\nNo package code was run, no model was called, and nothing was kept on disk.")


def _why_read(chunk: SourceChunk) -> str:
    if chunk.signals:
        return ", ".join(chunk.signals[:4]).replace("_", " ")
    # Without this, a manifest at the top of the list looks like a sorting mistake.
    is_manifest = chunk.language is Language.MANIFEST
    return "configuration, always included" if is_manifest else "no signals"


def _finish(report: ScanReport, folder: Path) -> None:
    """Save, then print: printing can be cut off, for example by `| head`, and a scan costs money.

    Exits non-zero if nothing was analysed, so it cannot pass as clean.
    """
    problem = None
    try:
        saved = save(report, folder)
    except OSError as error:
        problem = error.strerror or str(error)
    print_scan(report)
    typer.echo("\nCONFIDENTIAL: do not publish or forward.")
    if problem:
        _fail(f"the report could not be saved: {problem}", EXIT_FAILURE)
    customer = saved.customer or "not created, because no finding is strong enough"
    typer.echo("Open the reports in a browser:")
    typer.echo(f"  Researcher report  {saved.researcher}")
    typer.echo(f"  Customer advisory  {customer}")
    typer.echo(f"  JSON data          {saved.json}")
    if report.coverage.status is CoverageStatus.INCONCLUSIVE:
        _fail("no code was analysed, so this scan says nothing about the package", EXIT_FAILURE)


@app.command()
def demo(output_dir: OutputOption = DEFAULT_FOLDER) -> None:
    """Create a sample report that shows everything a report can contain. Asks no model."""
    _connected()
    typer.echo("SYNTHETIC SAMPLE: the package and its findings are invented. No model was asked.\n")
    _finish(scan_demo(), output_dir)


@app.command("check-model")
def check_model() -> None:
    """Send one tiny question to each configured model, to test your setup."""
    settings = _connected()
    row("Provider", str(settings.llm_provider))
    try:
        for role, text in try_models(settings):
            row(role, text)
    except ConfigError as error:
        _fail(str(error), EXIT_USAGE)
    except EchoFrontierError as error:
        _fail(str(error), EXIT_FAILURE)


@app.command()
def version() -> None:
    """Print the tool version."""
    typer.echo(__version__)
