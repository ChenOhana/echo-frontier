import re

from ..models.source import ExtractedPackage, Readme, split_lines
from .redact import redact

_NAME = re.compile(r"readme(?:\.(?:md|markdown|rst|txt))?", re.IGNORECASE)
_SECURITY = re.compile(
    r"secur|\b(?:un)?safe(?:ly|ty)?\b|trust|malicious|attack|vulnerab|arbitrary|danger|\bwarning"
    r"|\bcaution|saniti[sz]|\bescap(?:e|ing)\b|inject",
    re.IGNORECASE,
)
_MAX_BYTES = 200_000
_MAX_CHARS = 4_000
_MAX_LINE = 400
_INTRO_LINES = 15
_NEARBY_LINES = 3


def read_readme(package: ExtractedPackage) -> Readme | None:
    """Keep what the package tells its users about safety: all of a short README, or the
    introduction and the security-related parts of a long one."""
    path = next((p for p in sorted(package.files) if _NAME.fullmatch(p)), None)
    if path is None:
        return None
    with (package.root / path).open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    text, _ = redact(data[:_MAX_BYTES].decode("utf-8-sig", errors="replace").replace("\r\n", "\n"))
    lines = split_lines(text)

    everything = range(len(lines))
    related = [i for i in everything if _SECURITY.search(lines[i][:_MAX_LINE])]
    nearby = {j for i in related for j in range(i - _NEARBY_LINES, i + _NEARBY_LINES + 1)}
    fits = len(text) <= _MAX_CHARS and len(data) <= _MAX_BYTES
    # Security-related parts first, so that a long introduction cannot push them out.
    order = everything if fits else [*sorted(nearby), *range(_INTRO_LINES)]

    chosen: dict[int, str] = {}
    size = 0
    for i in order:
        if i in chosen or i not in everything or not lines[i].strip():
            continue
        line = lines[i][:_MAX_LINE]
        size += len(line)
        if size > _MAX_CHARS:
            break
        chosen[i] = line
    complete = fits and all(len(line) <= _MAX_LINE for line in lines)
    return Readme(
        path=path, lines=tuple((i + 1, chosen[i]) for i in sorted(chosen)), complete=complete
    )
