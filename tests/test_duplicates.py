import pytest
from factories import cite, make_candidate, make_inventory

from echo_frontier.validation import merge_duplicates, validate

CODE = "function run(name) {\nconst other = read();\nexec('ls ' + name, callback);\nspawnShell(name, other);\n"
FILES = make_inventory({"lib/a.js": CODE, "dist/a.js": "// bundle\n" + CODE})


def claim(identifier, path="lib/a.js", shift=0, sources=(1,), sinks=(3,), **overrides):
    lines = CODE.split("\n")
    evidence = [cite("source", path, n + shift, lines[n - 1]) for n in sources]
    evidence += [cite("sink", path, n + shift, lines[n - 1]) for n in sinks]
    return make_candidate(candidate_id=identifier, evidence=evidence, **overrides)


def merge(*claims):
    findings = merge_duplicates(validate(claims, FILES))
    return {f.candidate.candidate_id: f.merged_into for f in findings}


def test_same_input_and_operation_is_one_finding():
    assert merge(claim("c1"), claim("c2")) == {"c1": None, "c2": "c1"}


def test_the_strongest_claim_survives_and_order_is_kept():
    merged = merge(claim("c1", severity="low"), claim("c2", severity="critical"))
    assert list(merged.items()) == [("c1", "c2"), ("c2", None)]


def test_a_bundled_copy_is_the_same_problem():
    assert merge(claim("c1"), claim("c2", path="dist/a.js", shift=1))["c2"] == "c1"


@pytest.mark.parametrize(
    "names",
    [
        ("code_injection", "unsafe_deserialization"),
        ("denial_of_service", "regex_denial_of_service"),
    ],
)
def test_two_names_for_one_kind_of_problem_can_merge(names):
    merged = merge(claim("c1", family=names[0]), claim("c2", family=names[1]))
    assert merged["c2"] == "c1"


def test_a_copy_is_recognised_when_more_of_it_is_quoted():
    first, _, *sinks = CODE.split("\n")
    evidence = [
        cite("source", "dist/a.js", 2, first),
        cite("sink", "dist/a.js", 4, "\n".join(sinks[:2]), end=5),
    ]
    longer = make_candidate(candidate_id="c2", evidence=evidence)
    assert merge(claim("c1"), longer)["c2"] == "c1"


def test_different_problems_stay_apart():
    other_input = claim("c2", sources=(2,))
    more_operations = claim("c3", sinks=(3, 4))
    other_family = claim("c4", family="path_traversal")
    no_source = claim("c5", sources=())
    base = claim("c1", severity="critical")
    merged = merge(base, other_input, more_operations, other_family, no_source)
    assert set(merged.values()) == {None}


def test_an_invalid_claim_cannot_absorb_a_valid_one():
    invented = claim("c1", severity="critical")
    fake = cite("context", "lib/a.js", 1, "does not exist")
    invented = invented.model_copy(update={"evidence": (*invented.evidence, fake)})
    assert merge(invented, claim("c2")) == {"c1": None, "c2": None}
