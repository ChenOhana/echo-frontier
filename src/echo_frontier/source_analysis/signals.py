"""Finds security-relevant operations, to decide what the model should read first.

A match only affects ordering. It never makes something a finding, and code
without a match is still analysed while there is room.
"""

import re
from itertools import islice

from ..models.source import Language, split_lines

# (signal, weight, pattern). The weight reflects how often that kind of code
# leads to a serious flaw in a library.
_Rules = list[tuple[str, int, re.Pattern[str]]]


def _rules(*rules: tuple[str, int, str]) -> _Rules:
    return [(name, weight, re.compile(pattern)) for name, weight, pattern in rules]


_PYTHON = _rules(
    ("process_execution", 10, r"\bsubprocess\b|\bos\.(?:system|popen|exec|spawn)|\bshell\s?=\s?True|\bPopen\("),
    ("dynamic_code", 10, r"(?<![\w.])(?:eval|exec|compile|__import__)\(|\bimport_module\("),
    ("deserialization", 9, r"\b(?:c?[pP]ickle|marshal|shelve|dill)\b|\byaml\.(?:unsafe_|full_)?load|\bUnpickler\b"),
    ("archive_extraction", 8, r"\b(?:tarfile|zipfile|ZipFile|TarFile|extractall|unpack_archive)\b"),
    ("sql", 8, r"\.execute(?:many|script)?\(|(?i:\b(?:select .{1,80} from|insert into|delete from)\b)"),
    ("html_rendering", 6, r"\b(?:mark_safe|Markup|autoescape|render_template_string|Template)\b|\|safe\b"),
    ("authentication", 6, r"[Aa]uthoriz|[Aa]uthenticat|[Pp]ermission|\b(?:csrf|CSRF|[Ss]ession\b|[Cc]ookie)"),
    ("cryptography", 6, r"\b(?:hmac|hashlib|compare_digest|ssl|jwt|verify|signature|random)\b"),
    ("filesystem", 5, r"(?<![\w.])open\(|\bos\.(?:path|remove|unlink|rename|chmod|makedirs|symlink)\b|\b(?:shutil|pathlib|tempfile|send_file)\b"),
    ("network", 5, r"\b(?:urlopen|urllib|requests|httpx|socket|http\.client|aiohttp|urlparse|urljoin)\b|\bredirect"),
    ("parsing", 3, r"\b(?:ElementTree|lxml|minidom|expat|struct\.unpack|parse|loads|decode)\b"),
    ("regular_expression", 2, r"\bre\.(?:compile|match|search|sub|findall|split|fullmatch)\("),
)  # fmt: skip
_JAVASCRIPT = _rules(
    ("process_execution", 10, r"\bchild_process\b|(?<![\w.])(?:exec|spawn|fork)\(|\b(?:execFile|(?:exec|execFile|spawn)Sync)\("),
    ("dynamic_code", 10, r"\b(?:eval|Function)\(|\bvm\.\w|\brunIn\w{0,10}Context\b"),
    ("deserialization", 9, r"\b(?:unserialize|deserialize|yaml\.load|node-serialize)\b"),
    ("archive_extraction", 8, r"\b(?:unzip|extract|tar|adm-zip|yauzl|zlib|entryName)\b"),
    ("sql", 8, r"\.(?:query|raw|execute)\(|(?i:\b(?:select .{1,80} from|insert into|delete from)\b)"),
    ("prototype_mutation", 7, r"__proto__|\bprototype\[|\bconstructor\[|\b(?:merge|extend|defaults|deepSet|setPath)\w{0,12}\(|\]\s?=\s?\w+\[\w+\]"),
    ("html_rendering", 6, r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|document\.write|escapeHtml|sanitize)"),
    ("authentication", 6, r"[Aa]uthoriz|[Aa]uthenticat|[Pp]ermission|\b(?:csrf|CSRF|[Ss]ession\b|[Cc]ookie)"),
    ("cryptography", 6, r"\b(?:crypto|createHmac|createHash|timingSafeEqual|jwt|verify|signature|Math\.random|rejectUnauthorized)\b"),
    ("filesystem", 5, r"\bfs\b|\b(?:readFile|writeFile|createReadStream|createWriteStream|unlink|sendFile|symlink)\w{0,5}\(|\bpath\.(?:join|resolve|normalize)\("),
    ("network", 5, r"\b(?:https?\.(?:get|request)|fetch\(|XMLHttpRequest|net\.connect|new URL\(|url\.parse|WebSocket|proxy)|\bredirect"),
    ("parsing", 3, r"\b(?:JSON\.parse|parse|decodeURI(?:Component)?|parser|tokenize)\b"),
    ("regular_expression", 2, r"\bnew RegExp\(|\.(?:match|matchAll|replace|test)\("),
)  # fmt: skip
_MANIFEST = _rules(("install_script", 10, r'"(?:pre|post)?install"\s?:|\bcmdclass\b'))

_BY_LANGUAGE = {
    Language.PYTHON: _PYTHON,
    Language.JAVASCRIPT: _JAVASCRIPT,
    Language.TYPESCRIPT: _JAVASCRIPT,
    Language.MANIFEST: _MANIFEST,
}
_COMMENT = ("#", "//", "*", "/*")
_COUNTED_MATCHES = 3  # beyond this, repetition says little more


def find_signals(text: str, language: Language) -> tuple[int, tuple[str, ...]]:
    """Return a relevance score and the signals behind it, strongest first."""
    # Long lines are cut: they are data, and would make the patterns slow.
    code = "\n".join(
        line[:500] for line in split_lines(text) if not line.lstrip().startswith(_COMMENT)
    )
    found = []
    for name, weight, pattern in _BY_LANGUAGE[language]:
        matches = sum(1 for _ in islice(pattern.finditer(code), _COUNTED_MATCHES))
        if matches:
            found.append((weight * matches, name))
    found.sort(key=lambda item: -item[0])
    return sum(score for score, _ in found), tuple(name for _, name in found)
