"""Looks up which problems of a version are already public, in the OSV database.

Only the package name and version are sent. Findings are compared here, on this machine.
"""

from collections.abc import Sequence

from pydantic import BaseModel, ValidationError

from .errors import RegistryResponseError
from .fetch.http import RegistryClient
from .models.finding import Finding, VulnerabilityFamily
from .models.package import Ecosystem, PackageRef
from .models.published import PublishedAdvisory

OSV_URL = "https://api.osv.dev/v1/query"
_ECOSYSTEMS = {Ecosystem.NPM: "npm", Ecosystem.PYPI: "PyPI"}
_MAX_PAGES = 10
_MAX_SUMMARY = 200

# The weakness types (CWE numbers) that an advisory for each family usually names.
_INJECTED_CODE = {74, 94, 95, 96, 502, 913, 1336}  # unpacked objects often end up as code
_SLOWNESS = {400, 407, 1333}
_WEAKNESSES = {
    VulnerabilityFamily.COMMAND_INJECTION: {74, 77, 78, 88},
    VulnerabilityFamily.CODE_INJECTION: _INJECTED_CODE,
    VulnerabilityFamily.UNSAFE_DESERIALIZATION: _INJECTED_CODE,
    VulnerabilityFamily.PATH_TRAVERSAL: {22, 23, 24, 29, 35, 36, 59, 61, 73},
    VulnerabilityFamily.SSRF: {441, 918},
    VulnerabilityFamily.SQL_INJECTION: {89, 564, 943},
    VulnerabilityFamily.CROSS_SITE_SCRIPTING: {79, 80, 83, 87, 116},
    VulnerabilityFamily.PROTOTYPE_POLLUTION: {471, 915, 1321},
    VulnerabilityFamily.REGEX_DENIAL_OF_SERVICE: _SLOWNESS | {185, 730},
    VulnerabilityFamily.DENIAL_OF_SERVICE: _SLOWNESS
    | {248, 404, 409, 674, 770, 776, 789, 834, 835},
    VulnerabilityFamily.AUTHORIZATION_BYPASS: {
        266, 269, 284, 285, 287, 288, 290, 306, 346, 352, 639, 732, 862, 863,
    },
    VulnerabilityFamily.CRYPTOGRAPHIC_VERIFICATION: {
        295, 297, 310, 326, 327, 328, 330, 338, 345, 347, 354, 916,
    },
    VulnerabilityFamily.INFORMATION_DISCLOSURE: {200, 201, 203, 208, 209, 497, 524, 532, 538},
}  # fmt: skip


class _Details(BaseModel):
    cwe_ids: list[str] | None = None


class _Vulnerability(BaseModel):
    id: str
    aliases: list[str] = []
    summary: str = ""
    details: str = ""
    withdrawn: str | None = None
    database_specific: _Details | None = None

    @property
    def names(self) -> set[str]:
        return {self.id, *self.aliases}


class _Page(BaseModel):
    vulns: list[_Vulnerability] = []
    next_page_token: str = ""


def find_published(ref: PackageRef, client: RegistryClient) -> tuple[PublishedAdvisory, ...]:
    """Return every advisory that covers this version. Raises FetchError if that is unknown."""
    package = {"name": ref.name, "ecosystem": _ECOSYSTEMS[ref.ecosystem]}
    found: list[_Vulnerability] = []
    token = ""
    for _ in range(_MAX_PAGES):
        query = {"package": package, "version": ref.version}
        answer = client.post_json(OSV_URL, query | ({"page_token": token} if token else {}))
        try:
            page = _Page.model_validate(answer)
        except ValidationError as error:
            raise RegistryResponseError("OSV answered in an unknown format.") from error
        found += [item for item in page.vulns if not item.withdrawn]
        token = page.next_page_token
        if not token:
            return tuple(_describe(group) for group in _group(found))
    raise RegistryResponseError("OSV lists more advisories than we accept.")


def mark_published(
    findings: Sequence[Finding], advisories: Sequence[PublishedAdvisory]
) -> tuple[Finding, ...]:
    """Note on each finding which advisories describe the same type of problem.

    That does not prove that it is the same problem, so nothing is removed or scored lower.
    """
    return tuple(
        finding.model_copy(
            update={
                "maybe_published_as": tuple(
                    item.names[0] for item in advisories if finding.candidate.family in item.families
                )
            }
        )
        for finding in findings
    )


def _group(found: list[_Vulnerability]) -> list[list[_Vulnerability]]:
    """OSV collects several databases, so it can list one problem more than once."""
    groups: list[list[_Vulnerability]] = []
    for item in found:
        same = [group for group in groups if any(item.names & other.names for other in group)]
        groups = [group for group in groups if group not in same]
        groups.append([other for group in same for other in group] + [item])
    return groups


def _describe(group: list[_Vulnerability]) -> PublishedAdvisory:
    names = {name for item in group for name in item.names}
    text = next((item.summary for item in group if item.summary), group[0].details)
    weaknesses = {
        cwe
        for item in group
        if item.database_specific
        for cwe in item.database_specific.cwe_ids or ()
    }
    return PublishedAdvisory(
        names=tuple(sorted(names, key=lambda name: (not name.startswith("CVE-"), name))),
        summary=_shorten(text),
        families=tuple(
            family
            for family, numbers in _WEAKNESSES.items()
            if weaknesses & {f"CWE-{number}" for number in numbers}
        ),
    )


def _shorten(text: str) -> str:
    words = " ".join(text.split())
    return words if len(words) <= _MAX_SUMMARY else f"{words[:_MAX_SUMMARY].rstrip()}…"
