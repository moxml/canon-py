"""Tests for TOML canonical form, digest, equivalence, diff and
patch/merge (moxml/canon-py#20).

``canon.toml_canonical_form`` / ``toml_canonical_digest`` /
``toml_equivalent`` / ``toml_diff`` bind canon-rs's TOML 1.1 surface;
the generic ``canonical_form``, ``canonical_digest``, ``equivalent``,
``diff``, ``patch``, ``apply_patch``, ``merge_patch``, ``merge_generate``
and ``merge`` accept ``format="toml"`` as well.

The canonical-form vectors are the shared TOML contract driven through
the conformance corpus ``toml_canonical`` section; the remaining tests
port the canon-rs ``tests/toml.rs`` surface: equivalence across surface
forms, typed refusals, strict key order, patch/merge round-trips and
hazard limits.
"""

import hashlib
import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


# -- conformance corpus --------------------------------------------------


def test_corpus_carries_the_toml_section():
    assert len(CORPUS.get("toml_canonical", {})) >= 12


@pytest.mark.parametrize("name", sorted(CORPUS.get("toml_canonical", {})))
def test_toml_corpus(name):
    case = CORPUS["toml_canonical"][name]
    if case.get("error"):
        with pytest.raises(ValueError, match="TOML parse error"):
            canon.toml_canonical_form(case["input"])
        return
    canonical = canon.toml_canonical_form(case["input"])
    assert canonical == case["canonical"], name
    digest = case["digest"]
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == digest, name
    assert canon.toml_canonical_digest(case["input"]) == digest, name
    # The format-generic wrappers agree with the TOML shortcuts.
    assert canon.canonical_form("toml", case["input"]) == canonical, name
    assert canon.canonical_form("TOML", case["input"]) == canonical, name
    assert canon.canonical_digest("toml", case["input"]) == digest, name
    assert canon.canonical_bytes("toml", case["input"]) == canonical.encode("utf-8")
    assert canon.ruby_canonical_form("toml", case["input"]) == canonical, name
    assert canon.ruby_canonical_digest("toml", case["input"]) == digest, name
    # Idempotence: the canonical form is a fixed point.
    assert canon.toml_canonical_form(canonical) == canonical, name
    assert canon.toml_canonical_digest(canonical) == digest, name
    # Equivalence and diff agree; bytes inputs are accepted.
    assert canon.toml_equivalent(case["input"], canonical) is True, name
    assert canon.toml_equivalent(
        case["input"].encode("utf-8"), canonical.encode("utf-8")
    ) is True, name
    assert canon.toml_diff(case["input"], canonical).equivalent is True, name


# -- equivalence across surface forms ------------------------------------


EQUIVALENT_PAIRS = [
    ("a = {b = 1, c = 2}\n", "[a]\nc = 2\nb = 1\n"),
    ("a.b = 1\n", "[a]\nb = 1\n"),
    ("a = [{x = 1}, {y = 2}]\n", "[[a]]\nx = 1\n[[a]]\ny = 2\n"),
    ("s = 'raw'\n", 's = "raw"\n'),
    ('s = "\\u0041"\n', 's = "A"\n'),
    ('s = """\nline\\nnext"""\n', 's = "line\\nnext"\n'),
    ("i = 0x10\n", "i = 16\n"),
    ("i = 1_000\n", "i = 1000\n"),
    ("f = 3e2\n", "f = 300.0\n"),
    ("f = -0.0\n", "f = 0.0\n"),
    ("f = nan\n", "f = +nan\n"),
    ("t = 1979-05-27T07:32:00Z\n", "t = 1979-05-27T07:32:00+00:00\n"),
    ("t = 1979-05-27t07:32:00z\n", "t = 1979-05-27 07:32:00Z\n"),
    ("t = 1979-05-27T07:32:00.5\n", "t = 1979-05-27T07:32:00.500\n"),
    ("t = 07:32\n", "t = 07:32:00\n"),
    ('a = "\\e"\n', 'a = "\\u001B"\n'),
    ('a = "\\x41"\n', 'a = "A"\n'),
    ("# c\nb = 2\na = 1\n", "a = 1\nb = 2\n"),
]

INEQUIVALENT_PAIRS = [
    ("a = 1\n", "a = 1.0\n"),
    ('a = "1"\n', "a = 1\n"),
    ("a = true\n", 'a = "true"\n'),
    ("t = 1979-05-27T07:32:00+05:30\n", "t = 1979-05-27T02:02:00Z\n"),
    ("t = 1979-05-27\n", "t = 1979-05-27T00:00:00\n"),
    ("t = 07:32:00\n", 't = "07:32:00"\n'),
    ("a = []\n", "a = [{x = 1}]\n"),
    ("a = [1, 2]\n", "a = [1, 2, 3]\n"),
    ("a = 1\nb = 2\n", "a = 1\n"),
]


def test_equivalent_across_surface_forms():
    for first, second in EQUIVALENT_PAIRS:
        assert canon.toml_equivalent(first, second) is True, (first, second)
        assert canon.toml_canonical_form(first) == canon.toml_canonical_form(second)
        assert canon.equivalent("toml", first, second) is True


def test_inequivalent_values():
    for first, second in INEQUIVALENT_PAIRS:
        assert canon.toml_equivalent(first, second) is False, (first, second)
        assert canon.toml_canonical_form(first) != canon.toml_canonical_form(second)
        assert canon.equivalent("toml", first, second) is False


# -- structured diff -----------------------------------------------------


def test_diff_reports_structured_differences():
    result = canon.toml_diff("a = 1\n", "a = 2\n")
    assert result.equivalent is False
    assert result.format == "toml"
    assert [(d.path, d.code) for d in result.differences] == [
        ("a", "unequal_primitives")
    ]
    (difference,) = result.differences
    assert difference.value_a == 1
    assert difference.value_b == 2

    result = canon.toml_diff("a = 1\n", "a = 1.0\n")
    assert [(d.path, d.code) for d in result.differences] == [
        ("a", "unequal_types")
    ]

    result = canon.toml_diff("a = 1\nb = 2\n", "a = 1\nc = 3\n")
    assert [(d.path, d.code) for d in result.differences] == [
        ("b", "missing_hash_key"),
        ("c", "missing_hash_key"),
    ]
    assert result.differences[0].value_a == 2
    assert result.differences[0].value_b is None
    assert result.differences[1].value_a is None
    assert result.differences[1].value_b == 3

    result = canon.toml_diff("a = [1, 2]\n", "a = [1, 2, 3]\n")
    assert [(d.path, d.code) for d in result.differences] == [
        ("a", "unequal_array_lengths")
    ]

    result = canon.toml_diff("a = [1, 2, 3]\n", "a = [1, 9, 3]\n")
    assert [(d.path, d.code) for d in result.differences] == [
        ("a[1]", "unequal_primitives")
    ]

    result = canon.toml_diff("[t]\nx = 1\n", '[t]\nx = "one"\n')
    assert [(d.path, d.code) for d in result.differences] == [
        ("t.x", "unequal_types")
    ]

    result = canon.toml_diff("t = 1979-05-27\n", "t = 1979-05-27T00:00:00\n")
    assert result.differences[0].code == "unequal_types"

    assert canon.toml_diff("f = nan\n", "f = nan\n").equivalent is True


def test_comparison_profiles_and_match_options():
    a = "b = 1\na = 2\n"
    b = "a = 2\nb = 1\n"
    assert canon.toml_equivalent(a, b) is True
    assert canon.toml_equivalent(a, b, profile="default") is True
    assert canon.toml_equivalent(a, b, profile="spec_friendly") is True
    assert canon.toml_equivalent(a, b, profile="content_only") is True
    assert canon.toml_equivalent(a, b, profile="strict") is False
    assert canon.equivalent("toml", a, b, profile="strict") is False
    assert canon.equivalent("toml", a, b, match={"key_order": "strict"}) is False

    result = canon.toml_diff(a, b, profile="strict")
    assert [(d.path, d.code) for d in result.differences] == [
        ("(key order)", "unequal_hash_key_order")
    ]
    result = canon.toml_diff("[t]\nb = 1\na = 2\n", "[t]\na = 2\nb = 1\n", profile="strict")
    assert result.differences[0].path == "t.(key order)"

    definition = canon.ProfileDefinition(
        "toml-strict", format="toml", match={"key_order": "strict"}
    )
    assert definition.options == {"key_order": "strict"}
    assert definition.equivalent("toml", a, b) is False
    assert definition.diff("toml", a, b).equivalent is False
    assert canon.toml_diff(a, b, profile=definition).equivalent is False

    for profile in ("rendered", "html4", "html5"):
        with pytest.raises(ValueError, match="unsupported match profile"):
            canon.toml_equivalent(a, b, profile=profile)


# -- patch and merge -----------------------------------------------------


def test_patch_generate_and_apply_roundtrip():
    source = 'a = 1\nb = 2\n[t]\nx = "one"\narr = [1, 2]\n'
    target = 'a = 1\nb = 3\n[t]\nx = "one"\narr = [1, 2, 3]\n[c]\nd = true\n'
    operations = canon.patch(source, target, format="toml")
    assert json.loads(operations)
    applied = canon.apply_patch(source, operations, format="toml")
    assert applied == canon.toml_canonical_form(target)
    assert applied == canon.toml_canonical_form(applied)
    assert canon.patch(source, source, format="toml") == "[]"


def test_patch_refuses_datetime_operations_and_null_values():
    with pytest.raises(ValueError, match="cannot be carried in a JSON Patch operation"):
        canon.patch("t = 1979-05-27\n", "t = 1980-01-01\n", format="toml")
    with pytest.raises(ValueError, match="cannot be carried in a JSON Patch operation"):
        canon.patch("a = 1\n", "[t]\nwhen = 1979-05-27\n", format="toml")
    # A patch that does not touch the date-time applies and keeps it typed.
    applied = canon.apply_patch(
        "t = 1979-05-27\na = 1\n",
        '[{"op":"replace","path":"/a","value":2}]',
        format="toml",
    )
    assert applied == "a = 2\nt = 1979-05-27\n"
    with pytest.raises(ValueError, match="TOML has no null value"):
        canon.apply_patch(
            "a = 1\n",
            '[{"op":"replace","path":"/a","value":null}]',
            format="toml",
        )
    with pytest.raises(ValueError, match="TOML integers are 64-bit"):
        canon.apply_patch(
            "a = 1\n",
            '[{"op":"replace","path":"/a","value":18446744073709551616}]',
            format="toml",
        )


def test_merge_patch_and_generate():
    merged = canon.merge_patch(
        "[t]\nx = 1\ny = 2\n", "[t]\nx = 9\n", format="toml"
    )
    assert merged == "[t]\nx = 9\ny = 2\n"
    # A TOML merge patch is itself a TOML document (RFC 7396 over the TOML
    # data model); the generated patch rides as compact JSON text.
    generated = canon.merge_generate(
        "[t]\nx = 1\n", "[t]\nx = 2\ny = 3\n", format="toml"
    )
    assert json.loads(generated) == {"t": {"x": 2, "y": 3}}
    # Deletions serialize as JSON null in the generated patch document.
    generated = canon.merge_generate(
        "[t]\nx = 1\ny = 2\n", "[t]\nx = 1\n", format="toml"
    )
    assert json.loads(generated) == {"t": {"x": 1, "y": None}}


def test_merge_three_way():
    base = 'a = 1\n[t]\nx = "base"\n'
    ours = 'a = 2\n[t]\nx = "base"\n'
    theirs = 'a = 1\n[t]\nx = "theirs"\n'
    result = canon.merge(base, ours, theirs, format="toml")
    assert result["clean"] is True
    assert result["conflicts"] == []
    assert result["merged"] == 'a = 2\n\n[t]\nx = "theirs"\n'
    # Conflicting edits keep ours at the conflict.
    conflict = canon.merge("a = 1\n", "a = 2\n", "a = 3\n", format="toml")
    assert conflict["clean"] is False
    assert conflict["conflicts"] == [
        {"path": "/a", "reason": "value", "base": 1, "ours": 2, "theirs": 3}
    ]
    assert conflict["merged"] == "a = 2\n"


# -- errors and hazard limits --------------------------------------------


def test_malformed_inputs_are_typed():
    cases = [
        ("a = ", "expected value"),
        ("a = 1\na = 2\n", "duplicate key"),
        ('a = "unterminated\n', "unterminated string"),
        ("a = 99999999999999999999\n", "integer out of range"),
        ("a = 1979-13-45T99:00:00Z\n", "invalid month"),
        ("[a\n", "expected ']'"),
        ("a = {b = 1}\n[a]\nc = 2\n", "defined more than once"),
    ]
    for input, needle in cases:
        with pytest.raises(ValueError) as caught:
            canon.toml_canonical_form(input)
        message = str(caught.value)
        assert "TOML parse error" in message, (input, message)
        assert needle in message, (input, message)
        assert "(line " in message, (input, message)


def test_hazard_limits_and_argument_types():
    deep = "a = " + "[" * 600 + "0" + "]" * 600 + "\n"
    with pytest.raises(ValueError, match="toml_depth"):
        canon.toml_canonical_form(deep)
    with pytest.raises(TypeError):
        canon.toml_canonical_form(42)
    with pytest.raises(ValueError, match="UTF-8"):
        canon.toml_canonical_form(b"a = \xff\n")
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.canonical_form("bogus", "a = 1\n")
