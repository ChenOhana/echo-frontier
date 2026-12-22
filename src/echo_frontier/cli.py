from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError

from . import __version__
from .config import Limits, LLMSettings
from .errors import ConfigError, EchoFrontierError
from .models.package import Ecosystem, PackageRef
from .orchestrator import open_package

EXIT_FAILURE = 1
EXIT_USAGE = 2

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
    """Scan one package version with a live model. Needs an API key."""
    ref = _package_ref(ecosystem, package, version)
    _live_settings()
    _fail(f"scanning {ref} is not implemented yet", EXIT_FAILURE)


@app.command()
def inspect(ecosystem: EcosystemOption, package: PackageOption, version: VersionOption) -> None:
    """Download and unpack a package without running it or calling a model."""
    ref = _package_ref(ecosystem, package, version)
    try:
        with open_package(ref, Limits()) as (artifact, extracted):
            meta = artifact.metadata
            digest = artifact.registry_digest_algorithm
            _row("Requested", str(ref))
            _row("Resolved", f"{meta.resolved_name} {meta.resolved_version}")
            if meta.withdrawn_reason:
                _row("Warning", f"deprecated or yanked: {meta.withdrawn_reason}")
            _row("Artifact", f"{artifact.filename} ({artifact.kind}, {artifact.size_bytes:,} bytes)")
            _row("SHA-256", artifact.sha256)
            _row("Registry hash", f"matches ({digest})" if digest else "NOT PUBLISHED")
            _row("Extracted", f"{len(extracted.files):,} files")
            _row("Skipped", f"{len(extracted.skipped):,} unsafe entries")
            for skipped in extracted.skipped[:10]:
                _row("", f"{skipped.path} ({skipped.reason})")
            if len(extracted.skipped) > 10:
                _row("", f"... and {len(extracted.skipped) - 10:,} more")
    except EchoFrontierError as error:
        _fail(str(error), EXIT_FAILURE)
    typer.echo("\nNo package code was run, and the files have been deleted.")


@app.command()
def demo() -> None:
    """Run the full pipeline offline on a synthetic package. Needs no API key."""
    _fail("the offline demo is not implemented yet", EXIT_FAILURE)


@app.command()
def version() -> None:
    """Print the tool version."""
    typer.echo(__version__)
