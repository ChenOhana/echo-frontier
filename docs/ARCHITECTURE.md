# Echo Frontier prototype: architecture

> Status: approved design. See `IMPLEMENTATION_PLAN.md` for which phases are built.

## Data flow

```text
 PackageRef (ecosystem, name, exact version)
      |
 [B] fetch ------------ npm / PyPI adapters, host allowlist, hash check
      | DownloadedArtifact
 [C] extraction ------- SECURITY BOUNDARY: safe unpack, filter, redact
      | ExtractedPackage, then SourceInventory (files + skipped files with reasons)
 [D] source_analysis -- rank by heuristics, chunk, apply limits
      | SourceChunk[] + ScanCoverage
 [E] discovery -------- primary model  ........................ remote call
      | VulnerabilityCandidate[]
 [G] validation ------- no LLM: check every quote against the inventory, dedupe
      | validated candidates            \--> rejected, with reasons
 [F] review ----------- optional, different model ............. remote call
      | + ReviewerAssessment
 [H] prioritization --- no LLM: severity, reachability, confidence, routing
      | actionable | watchlist | rejected
 [I] advisory --------- no LLM: template from controlled vocabulary
      |
 [J] reporting -------- researcher page, customer page, JSON (all local)

 [K] orchestrator + CLI wire the stages together and hold no analysis logic
```

Only E and F call a model. Every trust decision (is the evidence real, what does it
score, what does a customer see) is made by deterministic code we can test and explain.

## Components

| | Module | Input -> output | Must not |
|---|---|---|---|
| A | `models/`, `config.py` | shared Pydantic types, limits, settings | contain logic beyond validation |
| B | `fetch/` | `PackageRef` -> `DownloadedArtifact` | install, import, or substitute versions |
| C | `extraction/` | artifact -> `SourceInventory` | write outside its temp directory |
| D | `source_analysis/` | inventory -> chunks + `ScanCoverage` | claim that a vulnerability exists |
| E | `discovery/` | chunks + metadata -> candidates | know about CLI, registries, or reports |
| F | `review/` | candidate + source context -> assessment | run on the discovery model |
| G | `validation/` | candidates + inventory -> validated + rejected | call an LLM or repair a reference |
| H | `prioritization/` | candidate + validation + review -> score, queue | read model self-confidence as truth |
| I | `advisory/` | scored candidate -> `CustomerAdvisory` | include code, paths, or model prose |
| J | `reporting/` | `ScanReport` -> two HTML pages, JSON | send anything over the network |
| K | `orchestrator.py`, `cli.py` | wiring, failures, exit codes | analyse, score, or validate |

Dependency rule: every module imports `models`. `discovery/` and `review/` also use `llm/`, and
`discovery/` uses the line-number helpers of `source_analysis/`. Only the orchestrator knows all components.

## Key interfaces

```python
class RegistryAdapter(Protocol):
    def fetch(self, ref: PackageRef, dest: Path) -> DownloadedArtifact: ...

class LLMProvider(Protocol):                 # OpenAI-compatible API or Claude Code CLI
    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]: ...

def extract(a: DownloadedArtifact, dest: Path, limits: Limits) -> ExtractedPackage: ...
def build_inventory(p: ExtractedPackage, limits: Limits) -> SourceInventory: ...
def prepare(inv: SourceInventory, limits: Limits) -> PreparedSource: ...
def discover(a: DownloadedArtifact, src: PreparedSource, llm: LLMProvider, ...) -> DiscoveryResult: ...
def validate(cs: list[VulnerabilityCandidate], inv: SourceInventory) -> list[Finding]: ...
def merge_duplicates(fs: list[Finding]) -> list[Finding]: ...
def review(fs: list[Finding], inv: SourceInventory, llm: LLMProvider, ...) -> ReviewResult: ...
def prioritize(fs: Sequence[Finding]) -> list[Finding]: ...
def draft_advisory(f: Finding, archive_sha256: str) -> CustomerAdvisory: ...
def researcher_report(r: ScanReport) -> str: ...
def customer_advisory(drafts: Sequence[CustomerAdvisory]) -> str: ...
def save(r: ScanReport, folder: Path) -> SavedReport: ...
```

## Finding lifecycle

```text
AI_CANDIDATE_UNVERIFIED
  |- invalid evidence -----------------> REJECTED_INVALID_EVIDENCE   (listed, never actionable)
  |- same root cause ------------------> MERGED_DUPLICATE            (keeps link to survivor)
  |- reviewer rejects -----------------> REJECTED_BY_REVIEW          (disagreement shown)
  |- confidence < 40 ------------------> NEEDS_MORE_EVIDENCE         (watchlist)
  |- passes, High/Critical, strong ----> POTENTIAL_ZERO_DAY_PRIVATE_REVIEW_REQUIRED
  '- passes ---------------------------> AI_CANDIDATE_UNVERIFIED     (actionable queue)
```

There is deliberately no `CONFIRMED` status. Confirmation needs a human researcher,
and this prototype has none.

## Decisions worth defending

1. **Validate before review.** Checking a quote costs nothing. Paying a second model to
   debate fabricated evidence does not make sense, and it would send more finding data out.
2. **References are never repaired.** If a quote exists but at other lines, the finding is
   downgraded and the observed location is noted. We do not quietly fix the model's citation.
3. **Validation reads the inventory, not the prompt.** Chunking bugs cannot validate themselves.
   Redaction preserves line numbers, and evidence is compared with the redacted text.
4. **Confidence comes from structured facts.** The model fills in enumerated fields (source,
   sink, hops, mitigations considered), each with a reference. Code turns those into sub-scores.
   The model's own confidence is recorded for comparison and carries no weight.
5. **Reachability is capped at 50 unless both the source and sink references validate.**
   A score of 100 is defined as a clear path, so an unproven path cannot earn it.
6. **Advisories use no LLM.** They are built from vulnerability family, severity and package
   coordinates. Source details cannot leak because they are never an input.
7. **"No coverage" is not "no findings".** If nothing could be analysed, the report says the
   scan is inconclusive and the exit code is non-zero.
8. **Package content is hostile everywhere.** It is delimited as data in prompts, and escaped
   in HTML and terminal output.

9. **Escaping entries fail the archive; links are skipped.** No honest package writes outside its
   own directory, but some contain links. Links are recorded and never created.
10. **Hidden archive data is refused.** Python's tar reader stops silently at a damaged header. Data
    after that point could be installed by another tool without us having seen it.

11. **No `ast.parse` on package code.** Python documents that crafted input can crash it. Line patterns
    are enough to find good places to split, and they work for JavaScript and TypeScript too.
12. **The budget is text, not chunks.** Total characters track model cost. Within it, the manifest and
    entry points come first, then the code with the strongest security signals.

13. **The Claude CLI is locked down, and we check that it was.** Claude Code is an agent, and we send it
    hostile code. It runs with no tools, no MCP servers and no user settings, in an empty directory.
    Each run reports what it had available, and an answer from a session with tools or with an API
    key is refused. If a CLI version lacks one of the safety flags, we stop.
14. **Independent review compares the models that answered.** Two names can be aliases of one model.

15. **A model can only cite what its own request showed.** A citation of any other chunk gets no location,
    so the validator will reject it. The candidate stays listed with the claim as the model made it.
16. **A failed request costs coverage, not the scan.** Its chunks are reported as not analysed. A problem
    that affects every request, such as a used-up limit, stops the remaining ones.
17. **Package text cannot imitate the prompt.** Every line from the package is numbered, prefixed or
    JSON-encoded, so it cannot fake a chunk header or an instruction of ours.

18. **Discovery reports what is worth checking; later stages decide.** The first prompt told the model to
    leave out documented behaviour, so it silently dropped a published vulnerability in `pypickle`. The
    prompt now asks what callers believe they are passing: a command, or data that can turn into one.
19. **Dismissals are recorded.** The model lists each dangerous operation it saw and did not report. That
    is how the mistake above was found, and it lets a reader question an empty result.

20. **One invented citation removes a claim.** If the model made up one quote, the rest is not trusted
    either. A real quote at the wrong lines only lowers the claim, and the correct place is noted.
21. **Merging needs the same input and every dangerous line.** On real claims, merging by a shared
    dangerous line hid different bugs. When in doubt both stay: a repeat costs less than a hidden finding.
22. **The reviewer is not trusted blindly either.** It can lower a finding but never confirm one. If it
    rejects because of a check in the code, that check must really be there. Otherwise the finding is only
    downgraded. It does not see the first model's confidence or doubts, and it cannot be the same model.
23. **Reading only a manifest is inconclusive.** A package can publish nothing but minified code.

24. **The terminal output is complete.** Text is wrapped and never cut, and a disagreement about severity is
    shown next to the claim. An earlier version cut the reviewer's reasoning and hid that disagreement.

25. **The README informs, but proves nothing.** Both models see it, because a documented danger is less severe
    than a hidden one. Its author may be hostile, so it can lower a severity but never remove a claim.

26. **An advisory cannot leak what it never sees.** It is built from the package version, the hash of its
    archive, the family and the severity. The cost is that it is general: it does not say which function is affected. A person would add
    that after confirming the finding, if customers need it to protect themselves.
27. **Researcher and customer get separate files.** The customer page is built from the drafts alone, so scores,
    code and removed claims cannot reach it. Watchlist drafts stay in the researcher report, so a weak claim is
    not sent by accident. Findings of one family give the same advice, so customers see it once.
28. **Reports are HTML, not Markdown.** A ranked list with severity, scores and evidence is easier to judge at a
    glance. HTML can also carry an attack, so there are two barriers. Jinja2 escapes every value, and a
    content policy in the page forbids scripts and network access. Only bold, inline code and simple lists
    in model text keep their meaning. The fonts are part of the page, so nothing has to be loaded.
    The pages look like a document, not a website: one column, no menu, and long background folded away on
    screen. Printing opens it all, so a PDF is complete.
29. **The terminal and the report share their wording** (`wording.py`), and both read one `ScanReport`. The
    result is printed before it is saved, so a full disk does not lose a paid scan.

30. **Both models share one request loop** (`llm/batch.py`), so order, failures, stopping and progress follow one
    rule. After Ctrl-C nothing is sent again: it also stops the Claude command, which looks like a failure.
31. **A copy is recognised by its code.** Packages publish the same source several times (`lib/` and builds in
    `dist/`). Two quotes are copies if one contains the other, because the model quotes a line more or less.

32. **Nothing runs without a model** (`connect.py`). Every command first checks for a subscription login or an
    API key, and asks for one if a person is at the terminal. The check sends nothing to a model. A new choice is
    tested with a real question before it is saved, so a typing error does not surface in the middle of a scan.
33. **Tests ask real models.** A stand-in only repeats what we believe a model does. Questions are asked once per
    run and the answers reused. The cost: the tests need a connected model, use some of its limit, and a
    model can answer differently one day.
34. **The demo is a sample, not a scan.** Its claims are invented because no real package shows every status,
    warning and gap at once. A test checks that nothing is missing from it.

## Scoring

```text
Confidence = 0.30 evidence + 0.30 source-to-sink + 0.20 trust boundary + 0.20 mitigation analysis
Priority   = 0.45 severity + 0.30 reachability  + 0.25 confidence
```

An investigation-order heuristic. It is not a probability and not CVSS. No model picks a number: ordinary code
looks each one up in a table (`prioritization/scoring.py`).

| Part | Comes from | Lowered when |
|---|---|---|
| Severity | The lower of the two models' opinions | The reviewer suggests less |
| Reachability | The claimed level: 100, 75, 50, 25 or 0 | Source and sink are not both verified, or the reviewer doubts the path, the attacker's control or the lack of protection |
| Evidence | Share of quotes that match the file | Source and sink are not both verified |
| Source to sink | Complete 100, partial 60, asserted 20 | Same, or the reviewer doubts the path |
| Trust boundary | Shown 100, assumed 60, unknown 30, local 20 | The reviewer doubts the attacker's control |
| Mitigation analysis | None found 100, insufficient 70, not analysed 20, effective 0 | The reviewer finds a protection |

Without a review, the last three are at most 70. Findings go to the watchlist when confidence is below 40,
reachability is 0, severity is informational, or an earlier stage doubted them. High or critical findings
with confidence of at least 70 that the reviewer kept are marked for private review.

The tables and caps are judgement calls. They have not been calibrated against human rankings.

The formula alone does not stop weak criticals from winning:

| Case | S | R | C | Priority |
|---|---|---|---|---|
| Weak critical, uncapped | 100 | 100 | 40 | **85.0** |
| Well-supported high | 80 | 75 | 90 | 81.0 |
| Weak critical, reachability capped (decision 5) | 100 | 50 | 40 | **70.0** |
