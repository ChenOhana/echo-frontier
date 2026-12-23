import json

from ..models.source import Readme


def show_readme(readme: Readme | None) -> list[str]:
    """Prompt lines for the README. Each is prefixed, so its text cannot imitate the prompt."""
    if readme is None:
        return ["=== README: the package has none ==="]
    extent = "complete" if readme.complete else "introduction and security-related parts only"
    return [
        f"=== README {json.dumps(readme.path)} ({extent}) ===",
        *(f"readme {number}| {line}" for number, line in readme.lines),
    ]
