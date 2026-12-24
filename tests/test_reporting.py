import base64
import hashlib
import json
import re
import stat
from collections import Counter
from html.parser import HTMLParser

import pytest
from factories import cite, make_candidate, make_inventory
from test_models_report import make_report

from echo_frontier.advisory import draft_advisory
from echo_frontier.models.finding import DismissedOperation, FindingStatus, ReviewerAssessment
from echo_frontier.models.published import PublishedAdvisory
from echo_frontier.models.source import SkippedFile
from echo_frontier.orchestrator import scan_demo
from echo_frontier.prioritization import prioritize
from echo_frontier.reporting import customer_advisory, researcher_report, save
from echo_frontier.reporting.text import line, named, rich
from echo_frontier.validation import validate

PRIVATE = FindingStatus.POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
BANNER = "DRAFT — UNVERIFIED — NOT FOR DISTRIBUTION"
HOSTILE = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><svg onload=alert(1)>",
    "' onmouseover='alert(1)",
    "</pre></section></article><h1>Fake heading</h1>",
    "</style><style>body{display:none}</style>",
    "</title><meta http-equiv=refresh content='0;url=https://evil.example'>",
    "<!-- hidden",
    "<a href=javascript:alert(1)>click</a>",
    "**<b onclick=x>bold</b>** `<i>code</i>` **`<u>`**",
    "- <li onclick=x>\n- `</code><img src=x>`",
    "{{ 7 * 7 }} {% raw %} {{ report }}",
    "&lt;b&gt; &#60;script&#62;",
    "\x1b[2J\u202egnp.exe\u2028\u0085\u200b",
]


def report_with(text, *, synthetic=True):
    """A report in which the package and the model put `text` in every free field."""
    names = ("title", "severity_rationale", "attacker_input", "impact", "reasoning")
    lists = ("preconditions", "mitigations_considered", "false_positive_considerations")
    quote = f"exec(cmd) {text}"
    evidence = cite("sink", "a.js", 1, quote, end=len(quote.split("\n")) + 1)
    evidence = evidence.model_copy(update={"explanation": text})
    claim = make_candidate(
        **dict.fromkeys(names, text), **dict.fromkeys(lists, (text,)), evidence=(evidence,),
        synthetic=synthetic,
    )  # fmt: skip
    review = ReviewerAssessment(
        reviewer_model=f"r {text}", verdict="retain", rationale=text, data_flow_exists="yes",
        input_attacker_controlled="uncertain", effective_controls_exist="no",
        impact_plausible="yes", missing_evidence=(text,),
    )  # fmt: skip
    (finding,) = validate([claim], make_inventory({"a.js": quote + "\n\n"}))
    known = {"review": review, "maybe_published_as": (text,)}
    (finding,) = prioritize([finding.model_copy(update=known)])
    finding = finding.model_copy(update={"advisory": draft_advisory(finding, "a" * 64)})
    report = make_report(finding)
    metadata = report.artifact.metadata.model_copy(update={"withdrawn_reason": text})
    skipped = (SkippedFile(path=text, reason="binary", detail=text),)
    return report.model_copy(
        update={
            "artifact": report.artifact.model_copy(update={"metadata": metadata}),
            "coverage": report.coverage.model_copy(update={"skipped": skipped}),
            "metadata": report.metadata.model_copy(update={"errors": (text,)}),
            "published": (PublishedAdvisory(names=(text,), summary=text),),
            "dismissed": (DismissedOperation(operation=text, reason=text),),
        }
    )


class Page(HTMLParser):
    """Collects what a browser would act on."""

    def __init__(self, html):
        super().__init__()
        self.tags, self.attributes, self.text = Counter(), [], []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags[tag] += 1
        self.attributes += [(tag, name, value) for name, value in attrs]

    def handle_data(self, data):
        if self.lasttag != "style":
            self.text.append(data)

    @property
    def words(self):
        return " ".join(" ".join(self.text).split())


def both_pages(report):
    return researcher_report(report), customer_advisory([report.findings[0].advisory])


FORMATTING = {"p", "ul", "li", "strong", "code"}  # what text may add, without attributes


@pytest.mark.parametrize("text", [*HOSTILE, "\n".join(HOSTILE)])
def test_package_and_model_text_cannot_change_the_page(text):
    for html, normal in zip(both_pages(report_with(text)), both_pages(report_with("x")), strict=True):
        page, expected = Page(html), Page(normal)
        for tag in page.tags.keys() | expected.tags.keys():
            if tag not in FORMATTING:
                assert page.tags[tag] == expected.tags[tag], tag
        assert page.attributes == expected.attributes
        assert all(c.isprintable() or c == "\n" for c in html)
        assert html.count("<!--") == 0


def test_pages_have_no_scripts_and_load_nothing():
    for html in both_pages(report_with("plain")):
        page = Page(html)
        assert not page.tags.keys() & {"script", "img", "link", "iframe", "object", "form", "base"}
        for tag, name, value in page.attributes:
            assert name not in ("src", "style") and not name.startswith("on")
            assert name != "href" or value.startswith("#")
        style = re.search("<style>(.*?)</style>", html, re.DOTALL)[1]
        addresses = re.findall(r"url\((.{0,28})", style)
        assert addresses == ["data:font/woff2;base64,d09GM"] * 2  # the fonts are inside the page
        assert "@import" not in style
        digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        (policy,) = [v for _, name, v in page.attributes if name == "content" and "default-src" in v]
        assert policy == (
            f"default-src 'none'; style-src 'sha256-{digest}'; font-src data:; "
            "base-uri 'none'; form-action 'none'"
        )


def test_every_link_leads_somewhere():
    page = Page(researcher_report(scan_demo()))
    ids = [value for _, name, value in page.attributes if name == "id"]
    assert len(ids) == len(set(ids))
    assert {v[1:] for _, name, v in page.attributes if name == "href"} <= set(ids)


def test_simple_formatting_from_the_reviewer_survives():
    assert rich("I could not.\n- **Flow:** `a<b` runs\n- **`x`**\n\n1. first *one*") == (
        "<p>I could not.</p><ul><li><strong>Flow:</strong> <code>a&lt;b</code> runs</li>"
        "<li><strong><code>x</code></strong></li></ul><p>1. first *one*</p>"
    )


def test_lists_and_titles_show_code_as_code():
    page = Page(researcher_report(make_report(*report_with("`only` this").findings)))
    assert page.tags["code"] > 10
    assert page.words.count("`only` this") == 1  # the quoted source


def test_names_from_the_code_look_like_code():
    names = "createBackup", "_restore_object", "loads()", "a.b_c", "QReduceHandler.restore", "$get.newName()"
    names += "isinstance(cls, type)", "object.__new__(cls)", "cls(*args)"
    for name in names:
        assert line(f"In {name}, <b>") == f"In <code>{name}</code>, &lt;b&gt;"
    for text in ("Node.js and JavaScript on PyPI", "lib/my_file.js", "https://x.example/a_b", "a _ b (c)", "file(s)"):
        assert "<code>" not in line(text), text
    assert line("a.decode()/loads()") == "<code>a.decode()</code>/<code>loads()</code>"


def test_only_the_package_name_is_marked():
    assert named("is 1.0 may <run> what is", "is 1.0") == "<mark>is 1.0</mark> may &lt;run&gt; what is"
    assert named("Possible risk in <is>", "<is>") == "Possible risk in <mark>&lt;is&gt;</mark>"
    assert named("this is it", "is") == "this is it"


def test_the_researcher_report_answers_what_a_reader_needs():
    words = Page(researcher_report(scan_demo())).words
    order = [
        "CONFIDENTIAL", "SYNTHETIC SAMPLE", "Summary",
        "This sample has 9 claims about synthetic-demo-package 1.0.0 : 1 had invalid evidence, 1 repeated another and",
        "1 did not survive the review.",
        "Of the 6 left, 2 are worth looking at first and 4 need more evidence. None is confirmed.",
        "Private review required for 1.",
        "92% of the 105 readable lines were analysed. 1 more file could not be read.",
        "Look at first", "81.5", "Watchlist", "40.8",
        "not a probability", "Look at first", "Unverified", "3 of 3 quotes match", "lib/backup.js:7",
        "The reviewer tried to disprove it", "Why it may be wrong", "Still to check",
        "Why priority 81.5", "The reviewer's full reasoning", "Not reviewed", "Why it waits",
        "really at line 7", "below 40", "suggests low instead",
        "held back until there is more evidence", BANNER,
        "Removed claims", "Same as", "Rejected by the reviewer", "quote not found",
        "Seen, but not reported", "Coverage and limits", "cannot tell you", "SHA-256",
    ]  # fmt: skip
    position = 0
    for item in order:
        position = words.find(item, position)
        assert position >= 0, item


def test_nothing_internal_reaches_the_customer(tmp_path):
    saved = save(scan_demo(), tmp_path)
    page = Page(saved.customer.read_text())
    assert BANNER in page.words
    assert "Possible command injection in synthetic-demo-package" in page.words
    assert "No verified fix is available." in page.words
    assert f"SHA-256 of the examined archive {scan_demo().artifact.sha256}" in page.words
    assert page.tags["mark"] == 4  # the package, in the title and the summary of both drafts
    for internal in (
        "backup", "exec", "81.5", "riority", "onfidence", "eviewer", "invented", "atchlist",
        "slow text matching", "readUpload", "emoved", "CONFIDENTIAL",
    ):  # fmt: skip
        assert internal not in page.words, internal


def test_only_strong_findings_get_a_customer_file(tmp_path):
    report = scan_demo()
    weak = report.model_copy(update={"findings": report.watchlist + report.removed})
    saved = save(weak, tmp_path)
    assert saved.customer is None
    assert sorted(p.name for p in saved.json.parent.iterdir()) == [
        "report.json",
        "researcher-report.html",
    ]


def test_customers_see_the_same_advice_once_with_the_higher_severity():
    draft = scan_demo().actionable[0].advisory
    worse = draft.model_copy(update={"advisory_id": "DRAFT-2", "provisional_severity": "critical"})
    page = Page(customer_advisory([draft, worse]))
    assert page.tags["article"] == 1
    assert "critical" in page.words
    assert f"{draft.advisory_id}, DRAFT-2" in page.words
    other = draft.model_copy(update={"title": "Another problem"})
    assert Page(customer_advisory([draft, other])).tags["article"] == 2


def test_an_empty_result_is_not_called_safe():
    words = Page(researcher_report(make_report())).words
    assert "No candidates were reported. That does not mean the package is safe." in words
    assert "Look at first" not in words


def test_an_inconclusive_scan_shows_no_reassuring_numbers():
    report = make_report()
    coverage = report.coverage.model_copy(update={"code_files_analyzed": 0})
    words = Page(researcher_report(report.model_copy(update={"coverage": coverage}))).words
    assert "Inconclusive. No code was analysed" in words
    assert "Look at first" not in words
    assert "No candidates were reported" not in words


def test_a_likely_unknown_vulnerability_is_flagged_first():
    (finding,) = report_with("plain", synthetic=False).findings
    flagged = finding.model_copy(update={"status": PRIVATE})
    assert "Private review required" not in researcher_report(make_report(finding))
    summary = Page(researcher_report(make_report(flagged))).words.split("Look at first")[0]
    assert "Private review required for 1." in summary
    assert "Do not open a public issue" in summary


def test_an_unknown_answer_about_advisories_is_not_shown_as_none():
    (finding,) = report_with("plain").findings
    report = make_report(finding.model_copy(update={"maybe_published_as": ()}))
    unknown = Page(researcher_report(report)).words
    assert "Any finding may already be public." in unknown
    assert "Already public? Not known." in unknown
    none = Page(researcher_report(report.model_copy(update={"published": ()}))).words
    assert "No published advisory covers this version." in none
    assert "Not known." not in none


def test_missing_review_and_partial_coverage_are_stated():
    words = Page(researcher_report(report_with("plain"))).words
    assert "Coverage is partial." in words
    assert "No independent review." in words
    assert "Coverage is partial." not in Page(researcher_report(make_report())).words
    assert "No independent review." not in Page(researcher_report(scan_demo())).words


def test_files_that_could_not_be_read_are_named_beside_the_lines():
    report = make_report()
    update = {"skipped": (SkippedFile(path="a.min.js", reason="minified"),)}
    coverage = report.coverage.model_copy(update=update)
    words = Page(researcher_report(report.model_copy(update={"coverage": coverage}))).words
    assert "1 more file could not be read. Coverage is partial." in words


def test_a_long_review_is_not_repeated_as_the_reason_for_waiting():
    (finding,) = report_with("plain").findings
    review = finding.review.model_copy(update={"verdict": "downgrade", "rationale": "Long text."})
    waiting = finding.model_copy(update={"review": review, "history": ()}).with_status(
        FindingStatus.NEEDS_MORE_EVIDENCE, stage="review", reason="No control cited. Long text."
    )
    words = Page(researcher_report(make_report(*prioritize([waiting])))).words
    assert "Why it waits The reviewer found it doubtful. No control cited. Evidence" in words
    assert words.count("Long text.") == 1


def test_nothing_left_is_not_called_safe():
    report = scan_demo()
    words = Page(researcher_report(report.model_copy(update={"findings": report.removed}))).words
    assert "None is left to look at. That does not mean the package is safe." in words


def test_every_skipped_file_is_listed():
    gaps = tuple(SkippedFile(path=f"f{n}.bin", reason="binary") for n in range(130))
    skipped = (*gaps, SkippedFile(path="docs/a.md", reason="example_or_docs"))
    report = make_report()
    coverage = report.coverage.model_copy(update={"skipped": skipped})
    words = Page(researcher_report(report.model_copy(update={"coverage": coverage}))).words
    assert "Binary (130)" in words
    assert "f129.bin" in words
    assert "docs/a.md" in words.split("Left out on purpose")[1]


def test_files_are_private_complete_and_never_overwritten(tmp_path):
    report = report_with("\n".join(HOSTILE))
    saved = save(report, tmp_path / "new" / "reports")
    assert stat.S_IMODE(saved.json.parent.stat().st_mode) == 0o700
    assert None not in saved
    for path in saved:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = saved.json.read_text(encoding="utf-8")
    assert all(c.isprintable() or c == "\n" for c in raw)
    data = json.loads(raw)
    assert data["findings"][0]["candidate"]["reasoning"] == "\n".join(HOSTILE)
    assert data["candidate_count"] == 1
    assert "path" not in data["artifact"]
    with pytest.raises(FileExistsError):
        save(report, tmp_path / "new" / "reports")


def test_a_scoped_name_stays_inside_the_folder(tmp_path):
    report = make_report()
    ref = report.artifact.ref.model_copy(update={"name": "@scope/../../pkg"})
    report = report.model_copy(update={"artifact": report.artifact.model_copy(update={"ref": ref})})
    assert save(report, tmp_path).json.parent.parent == tmp_path
