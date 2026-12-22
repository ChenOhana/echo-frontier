from collections import Counter
from typing import Annotated, NoReturn

import typer
from pydantic import BaseModel, ValidationError

from . import __version__
from .config import Limits, LLMSettings
from .errors import ConfigError, EchoFrontierError
from .llm import create_provider
from .models.package import Ecosystem, PackageRef
from .models.source import CoverageStatus
from .orchestrator import load_source
from .source_analysis import measure_coverage

EXIT_FAILURE = 1
EXIT_USAGE = 2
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


def _fail(message: str, code: int) -> NoReturn:
    typer.secho(f"Error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


def _row(label: str, value: str) -> None:
    """Print one line. Registry text is untrusted, so control characters are dropped."""
    clean = "".join(c if c.isprintable() else " " for c in value)
    typer.echo(f"{label:<14} {clean[:300]}")


def _reasons(error: ValidationError) -> str:
    return "; ".join(e["msg"].removeprefix("Value error, ") for e in error.errors())


def _package_ref(ecosystem: Ecosystem, package: str, version: str) -> PackageRef:
    try:
        return PackageRef(ecosystem=ecosystem, name=package, version=version)
    except ValidationError as error:
        _fail(_reasons(error), EXIT_USAGE)


def _live_settings() -> LLMSettings:
    try:
        settings = LLMSettings()
        settings.require_live()
    except ValidationError as error:
        _fail(_reasons(error), EXIT_USAGE)
    except ConfigError as error:
        _fail(str(error), EXIT_USAGE)
    return settings


@app.command()
def scan(ecosystem: EcosystemOption, package: PackageOption, version: VersionOption) -> None:
    """Scan one package version with a live model. Needs an API key or a Claude login."""
    ref = _package_ref(ecosystem, package, version)
    _live_settings()
    _fail(f"scanning {ref} is not implemented yet", EXIT_FAILURE)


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
    try:
        artifact, source = load_source(ref, Limits(max_files=max_files, max_chunks=max_chunks))
    except EchoFrontierError as error:
        _fail(str(error), EXIT_FAILURE)

    meta = artifact.metadata
    digest = artifact.registry_digest_algorithm
    _row("Requested", str(ref))
    _row("Resolved", f"{meta.resolved_name} {meta.resolved_version}")
    if meta.withdrawn_reason:
        _row("Warning", f"deprecated or yanked: {meta.withdrawn_reason}")
    _row("Artifact", f"{artifact.filename} ({artifact.kind}, {artifact.size_bytes:,} bytes)")
    _row("SHA-256", artifact.sha256)
    _row("Registry hash", f"matches ({digest})" if digest else "NOT PUBLISHED")

    coverage = measure_coverage(source, [chunk.chunk_id for chunk in source.chunks])
    typer.echo("\nA scan would cover")
    _row("  Files", f"{coverage.files_analyzed:,} of {coverage.files_total:,} readable source files "
                    f"({coverage.files_in_package:,} files in the package)")  # fmt: skip
    _row("  Chunks", f"{coverage.chunks_analyzed:,} of {coverage.chunks_total:,}")
    share = coverage.lines_analyzed / coverage.lines_total if coverage.lines_total else 0
    # Rounded down, so that an incomplete scan never shows as 100%.
    _row("  Lines", f"{coverage.lines_analyzed:,} of {coverage.lines_total:,} ({int(share * 100)}%)")
    if coverage.files_unread:
        _row("  Unread", f"{coverage.files_unread:,} more files, not counted above (see gaps)")
    _row("  Status", coverage.status)
    if coverage.status is CoverageStatus.INCONCLUSIVE:
        _row("", "No readable source. This would say nothing about the package's safety.")

    if coverage.skipped:
        typer.echo("\nSkipped files")
        counts = Counter(skip.reason for skip in coverage.skipped)
        for reason, count in counts.most_common():
            _row(f"  {count:,}", f"{reason.replace('_', ' ')}{' (gap)' if reason.is_gap else ''}")

    if source.chunks:
        typer.echo("\nRead first")
        for chunk in source.chunks[:_SHOWN_CHUNKS]:
            signals = ", ".join(chunk.signals[:4]).replace("_", " ") or "no signals"
            _row("", f"{chunk.path}:{chunk.start_line}-{chunk.end_line} ({signals})")
    typer.echo("\nNo package code was run, no model was called, and nothing was kept on disk.")


@app.command()
def demo() -> None:
    """Run the full pipeline offline on a synthetic package. Needs no API key."""
    _fail("the offline demo is not implemented yet", EXIT_FAILURE)


class _Probe(BaseModel):
    answer: int


@app.command("check-model")
def check_model() -> None:
    """Send one tiny question to each configured model, to test your setup."""
    settings = _live_settings()
    _row("Provider", settings.llm_provider)
    answered = {}
    for role, model in (("Discovery", settings.model), ("Review", settings.review_model)):
        if model is None:
            _row(role, "not configured (optional)")
            continue
        try:
            reply = create_provider(settings, model).complete(
                "You answer arithmetic questions.", "What is 6 times 7?", _Probe
            )
        except EchoFrontierError as error:
            _fail(f"{role.lower()} model {model}: {error}", EXIT_FAILURE)
        if reply.value.answer != 42:
            _fail(f"{role.lower()} model {model} gave a wrong answer", EXIT_FAILURE)
        answered[role] = reply.model
        _row(role, f"{model} works (answered as {reply.model})")
    if len(answered) == 2 and len(set(answered.values())) == 1:
        _fail("both names lead to the same model, so review is not independent", EXIT_USAGE)


@app.command()
def version() -> None:
    """Print the tool version."""
    typer.echo(__version__)
