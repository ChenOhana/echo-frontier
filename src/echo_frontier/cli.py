from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError

from . import __version__
from .config import LLMSettings
from .errors import ConfigError
from .models.package import Ecosystem, PackageRef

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
    """Show what a scan would cover, without calling a model."""
    ref = _package_ref(ecosystem, package, version)
    _fail(f"inspecting {ref} is not implemented yet", EXIT_FAILURE)


@app.command()
def demo() -> None:
    """Run the full pipeline offline on a synthetic package. Needs no API key."""
    _fail("the offline demo is not implemented yet", EXIT_FAILURE)


@app.command()
def version() -> None:
    """Print the tool version."""
    typer.echo(__version__)
