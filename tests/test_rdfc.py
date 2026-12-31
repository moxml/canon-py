"""Tests for RDF Dataset Canonicalization 1.0 (moxml/canon-py#11, moxml/canon#446).

``canon.rdfc_canonicalize`` / ``rdfc_canonical_digest`` /
``rdfc_equivalent`` / ``rdfc_diff`` bind canon-rs's W3C RDF Dataset
Canonicalization 1.0 (RDFC-1.0, formerly URDNA2015) surface for N-Quads
datasets.

Vector provenance:

* ``test_rdfc_corpus`` drives every row of the canon-rs conformance
  corpus ``rdfc_canonical`` section (canonical N-Quads, digest, and the
  ``test074`` poison-clique refusal).
* ``test_w3c_rdfc10_vector`` transcribes a subset of the W3C RDF
  Dataset Canonicalization test suite (``w3c/rdf-canon``, SHA-256 eval
  tests) plus the informative examples of the Recommendation (Section
  4.4.2 unique and shared hashes, Section 9.2 double circle).
* The remaining tests pin canonical N-Quads serialization (Appendix A
  escaping and sorting), blank node relabeling invariance, N-Quads
  parse refusals, the structured diff shapes and the Python argument
  and error mapping.
"""

import hashlib
import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# -- conformance corpus --------------------------------------------------


def test_corpus_carries_the_rdfc_canonical_section():
    assert len(CORPUS.get("rdfc_canonical", {})) >= 13


@pytest.mark.parametrize("name", sorted(CORPUS.get("rdfc_canonical", {})))
def test_rdfc_corpus(name):
    case = CORPUS["rdfc_canonical"][name]
    if case.get("error"):
        with pytest.raises(
            ValueError, match="Hash N-Degree Quads iterations"
        ) as caught:
            canon.rdfc_canonicalize(case["input"])
        assert "RDFC-1.0 error" in str(caught.value), name
        return
    canonical = canon.rdfc_canonicalize(case["input"])
    assert canonical == case["canonical"], name
    digest = case["digest"]
    assert sha256_hex(canonical) == digest, name
    assert canon.rdfc_canonical_digest(case["input"]) == digest, name
    # bytes input is accepted as UTF-8.
    assert canon.rdfc_canonicalize(case["input"].encode("utf-8")) == canonical, name
    assert canon.rdfc_canonical_digest(case["input"].encode("utf-8")) == digest, name
    # Idempotence: the canonical form is a fixed point.
    assert canon.rdfc_canonicalize(canonical) == canonical, name
    assert canon.rdfc_canonical_digest(canonical) == digest, name
    # Equivalence and diff agree.
    assert canon.rdfc_equivalent(case["input"], canonical) is True, name
    assert canon.rdfc_equivalent(canonical, case["input"]) is True, name
    assert canon.rdfc_diff(case["input"], canonical) == {
        "equivalent": True,
        "differences": [],
    }, name


def test_rdfc_error_mapping():
    # Every RDFC entry point surfaces canon-rs refusals as ValueError.
    malformed = "<urn:s> <urn:p> <urn:o>"
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_canonicalize(malformed)
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_canonical_digest(malformed)
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_equivalent(malformed, "")
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_equivalent("", malformed)
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_diff(malformed, "")
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_diff("", malformed)


# -- W3C RDFC-1.0 vectors ------------------------------------------------


W3C_RDFC10_VECTORS = [
    (
        "test002",
        "<http://example.org/test#example1> <http://example.org/vocab#p> "
        "<http://example.org/test#example2> .\n",
        "<http://example.org/test#example1> <http://example.org/vocab#p> "
        "<http://example.org/test#example2> .\n",
    ),
    (
        "test004",
        "_:e0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n"
        "_:e0 <http://example.org/vocab#embed> <http://example.org/test#example> .\n",
        "_:c14n0 <http://example.org/vocab#embed> <http://example.org/test#example> .\n"
        "_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n",
    ),
    (
        "test005",
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n"
        "<http://example.org/test#example> <http://example.org/vocab#embed> _:e0 .\n"
        "_:e0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Bar> .\n",
        "<http://example.org/test#example> <http://example.org/vocab#embed> _:c14n0 .\n"
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n"
        "_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Bar> .\n",
    ),
    (
        "test006",
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n"
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Bar> .\n",
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Bar> .\n"
        "<http://example.org/test#example> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> "
        "<http://example.org/vocab#Foo> .\n",
    ),
    (
        "test010",
        '<http://example.org/test#example> <http://example.org/vocab#validFrom> '
        '"2011-01-25T00:00:00+00:00"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n',
        '<http://example.org/test#example> <http://example.org/vocab#validFrom> '
        '"2011-01-25T00:00:00+00:00"^^<http://www.w3.org/2001/XMLSchema#dateTime> .\n',
    ),
    (
        "test048",
        "_:e0 <http://example.org/vocab#p> _:e1 .\n"
        "_:e1 <http://example.org/vocab#p> _:e2 .\n"
        '_:e2 <http://example.org/vocab#z> "bar1" .\n'
        '_:e2 <http://example.org/vocab#z> "bar2" .\n'
        "_:e3 <http://example.org/vocab#p> _:e4 .\n"
        "_:e4 <http://example.org/vocab#p> _:e5 .\n"
        '_:e5 <http://example.org/vocab#z> "foo1" .\n'
        '_:e5 <http://example.org/vocab#z> "foo2" .\n',
        '_:c14n0 <http://example.org/vocab#z> "bar1" .\n'
        '_:c14n0 <http://example.org/vocab#z> "bar2" .\n'
        '_:c14n1 <http://example.org/vocab#z> "foo1" .\n'
        '_:c14n1 <http://example.org/vocab#z> "foo2" .\n'
        "_:c14n2 <http://example.org/vocab#p> _:c14n0 .\n"
        "_:c14n3 <http://example.org/vocab#p> _:c14n2 .\n"
        "_:c14n4 <http://example.org/vocab#p> _:c14n1 .\n"
        "_:c14n5 <http://example.org/vocab#p> _:c14n4 .\n",
    ),
]


@pytest.mark.parametrize(("name", "source", "expected"), W3C_RDFC10_VECTORS)
def test_w3c_rdfc10_vector(name, source, expected):
    assert canon.rdfc_canonicalize(source) == expected, name
    assert canon.rdfc_canonicalize(expected) == expected, name
    assert canon.rdfc_canonical_digest(source) == sha256_hex(expected), name
    assert canon.rdfc_equivalent(source, expected) is True, name
    assert canon.rdfc_diff(source, expected) == {
        "equivalent": True,
        "differences": [],
    }, name


SPEC_EXAMPLE_UNIQUE = """\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#r> _:e1 .
_:e0 <http://example.com/#s> <http://example.com/#u> .
_:e1 <http://example.com/#t> <http://example.com/#u> .
"""

SPEC_EXAMPLE_UNIQUE_CANONICAL = """\
<http://example.com/#p> <http://example.com/#q> _:c14n0 .
<http://example.com/#p> <http://example.com/#r> _:c14n1 .
_:c14n0 <http://example.com/#s> <http://example.com/#u> .
_:c14n1 <http://example.com/#t> <http://example.com/#u> .
"""

SPEC_EXAMPLE_SHARED = """\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#q> _:e1 .
_:e0 <http://example.com/#p> _:e2 .
_:e1 <http://example.com/#p> _:e3 .
_:e2 <http://example.com/#r> _:e3 .
"""

SPEC_EXAMPLE_SHARED_CANONICAL = """\
<http://example.com/#p> <http://example.com/#q> _:c14n2 .
<http://example.com/#p> <http://example.com/#q> _:c14n3 .
_:c14n0 <http://example.com/#r> _:c14n1 .
_:c14n2 <http://example.com/#p> _:c14n1 .
_:c14n3 <http://example.com/#p> _:c14n0 .
"""

DOUBLE_CIRCLE = """\
_:e0 <http://example.org/vocab#next> _:e1 .
_:e0 <http://example.org/vocab#prev> _:e1 .
_:e1 <http://example.org/vocab#next> _:e0 .
_:e1 <http://example.org/vocab#prev> _:e0 .
"""

DOUBLE_CIRCLE_CANONICAL = """\
_:c14n0 <http://example.org/vocab#next> _:c14n1 .
_:c14n0 <http://example.org/vocab#prev> _:c14n1 .
_:c14n1 <http://example.org/vocab#next> _:c14n0 .
_:c14n1 <http://example.org/vocab#prev> _:c14n0 .
"""


def test_spec_example_unique_hashes():
    assert canon.rdfc_canonicalize(SPEC_EXAMPLE_UNIQUE) == SPEC_EXAMPLE_UNIQUE_CANONICAL
    assert canon.rdfc_equivalent(SPEC_EXAMPLE_UNIQUE, SPEC_EXAMPLE_UNIQUE_CANONICAL)


def test_spec_example_shared_hashes_n_degree():
    assert canon.rdfc_canonicalize(SPEC_EXAMPLE_SHARED) == SPEC_EXAMPLE_SHARED_CANONICAL
    assert canon.rdfc_equivalent(SPEC_EXAMPLE_SHARED, SPEC_EXAMPLE_SHARED_CANONICAL)


def test_double_circle_canonical_form():
    assert canon.rdfc_canonicalize(DOUBLE_CIRCLE) == DOUBLE_CIRCLE_CANONICAL
    assert canon.rdfc_canonicalize(DOUBLE_CIRCLE_CANONICAL) == DOUBLE_CIRCLE_CANONICAL


# -- canonical N-Quads serialization (Appendix A) ------------------------


def assert_canonical(source, expected):
    canonical = canon.rdfc_canonicalize(source)
    assert canonical == expected
    assert canon.rdfc_canonicalize(expected) == expected
    assert canon.rdfc_equivalent(source, expected) is True
    assert canon.rdfc_equivalent(expected, source) is True
    assert canon.rdfc_canonical_digest(source) == sha256_hex(expected)
    assert canon.rdfc_canonical_digest(expected) == sha256_hex(expected)
    return canonical


def test_canonical_literal_escaping_and_datatypes():
    source = (
        "<urn:s> <urn:p> \"plain\" .\n"
        '<urn:s> <urn:p> "plain2"^^<http://www.w3.org/2001/XMLSchema#string> .\n'
        '<urn:s> <urn:p> "tagged"@en .\n'
        '<urn:s> <urn:p> "\\u0000\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u001F\\u007f" .\n'
    )
    expected = (
        '<urn:s> <urn:p> "\\u0000\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u001F\\u007F" .\n'
        '<urn:s> <urn:p> "plain" .\n'
        '<urn:s> <urn:p> "plain2" .\n'
        '<urn:s> <urn:p> "tagged"@en .\n'
    )
    assert_canonical(source, expected)


def test_canonical_literal_unicode_and_noncharacters():
    source = (
        '<urn:s> <urn:p> "\\U0001F303" .\n'
        '<urn:s> <urn:p> "\\uFFFE\\uFFFF" .\n'
        '<urn:s> <urn:p> "\\u00e9" .\n'
    )
    expected = (
        '<urn:s> <urn:p> "\\uFFFE\\uFFFF" .\n'
        '<urn:s> <urn:p> "\u00e9" .\n'
        '<urn:s> <urn:p> "\U0001F303" .\n'
    )
    assert_canonical(source, expected)


def test_canonical_literal_lexical_forms_are_preserved():
    source = (
        '<urn:s> <urn:p> "1"^^<urn:int> .\n'
        '<urn:s> <urn:p> "01"^^<urn:int> .\n'
    )
    expected = (
        '<urn:s> <urn:p> "01"^^<urn:int> .\n'
        '<urn:s> <urn:p> "1"^^<urn:int> .\n'
    )
    assert_canonical(source, expected)


def test_canonical_literal_langstring_datatype_without_language_is_kept():
    source = (
        '<urn:s> <urn:p> "x"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#langString> .\n'
    )
    assert_canonical(source, source)


def test_canonical_iri_escaping():
    source = (
        "<urn:ex:a\\u0020b> <urn:p> <urn:ex:\\u0065> .\n"
        "<urn:ex:\\u003c> <urn:p> <urn:ex:\u00e9> .\n"
    )
    expected = (
        "<urn:ex:\\u003C> <urn:p> <urn:ex:\u00e9> .\n"
        "<urn:ex:a\\u0020b> <urn:p> <urn:ex:e> .\n"
    )
    assert_canonical(source, expected)


def test_canonical_output_is_sorted_and_normalized():
    source = (
        "<urn:b>\t<urn:p>\t<urn:o> .\n"
        "<urn:a> <urn:p> <urn:o> <urn:g> .\n"
        "<urn:a> <urn:p> <urn:o>.\n"
    )
    expected = (
        "<urn:a> <urn:p> <urn:o> .\n"
        "<urn:a> <urn:p> <urn:o> <urn:g> .\n"
        "<urn:b> <urn:p> <urn:o> .\n"
    )
    assert_canonical(source, expected)


def test_canonical_comments_blank_lines_and_crlf():
    source = "# leading comment\r\n<urn:s> <urn:p> <urn:o> . # trailing\r\n\r\n# end"
    assert_canonical(source, "<urn:s> <urn:p> <urn:o> .\n")


def test_canonical_language_tag_and_datatype_whitespace():
    source = '<urn:s> <urn:p> "x" @en .\n<urn:s> <urn:p> "y" ^^ <urn:dt> .\n'
    expected = '<urn:s> <urn:p> "x"@en .\n<urn:s> <urn:p> "y"^^<urn:dt> .\n'
    assert_canonical(source, expected)


def test_single_blank_node_becomes_c14n0():
    assert_canonical('_:x <urn:p> "v" .\n', '_:c14n0 <urn:p> "v" .\n')


def test_blank_node_graph_label():
    assert_canonical(
        "_:g <urn:p> <urn:o> _:g .\n",
        "_:c14n0 <urn:p> <urn:o> _:c14n0 .\n",
    )


@pytest.mark.parametrize("label", ["a", "a.b", "0", "A-b_1", "\u00e9"])
def test_blank_node_label_grammar(label):
    assert canon.rdfc_canonicalize(f"_:{label} <urn:p> <urn:o> .\n") == (
        "_:c14n0 <urn:p> <urn:o> .\n"
    )


def test_duplicate_quads_are_deduplicated():
    assert_canonical(
        "<urn:s> <urn:p> <urn:o> .\n<urn:s> <urn:p> <urn:o> .\n",
        "<urn:s> <urn:p> <urn:o> .\n",
    )
    assert_canonical(
        "_:o <urn:p> _:o .\n_:o <urn:p> _:o .\n",
        "_:c14n0 <urn:p> _:c14n0 .\n",
    )
    # Escaped and native spellings of the same term are one quad.
    assert_canonical(
        '<urn:s> <urn:p> "\\u0061" .\n<urn:s> <urn:p> "a" .\n',
        '<urn:s> <urn:p> "a" .\n',
    )
    # Plain literal and explicit xsd:string datatype are the same term.
    assert_canonical(
        '<urn:s> <urn:p> "a" .\n'
        '<urn:s> <urn:p> "a"^^<http://www.w3.org/2001/XMLSchema#string> .\n',
        '<urn:s> <urn:p> "a" .\n',
    )


def test_empty_input_has_empty_canonical_form():
    assert canon.rdfc_canonicalize("") == ""
    assert canon.rdfc_canonicalize("\n\n# only a comment\n") == ""
    assert canon.rdfc_canonical_digest("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert canon.rdfc_equivalent("", "# nothing here\n") is True
    assert canon.rdfc_diff("", "") == {"equivalent": True, "differences": []}


# -- equivalence and diff ------------------------------------------------


def test_isomorphic_datasets_are_equivalent():
    original = SPEC_EXAMPLE_UNIQUE
    renamed = (
        "_:zz1 <http://example.com/#s> <http://example.com/#u> .\n"
        "_:zz2 <http://example.com/#t> <http://example.com/#u> .\n"
        "<http://example.com/#p> <http://example.com/#r> _:zz2 .\n"
        "<http://example.com/#p> <http://example.com/#q> _:zz1 .\n"
    )
    assert canon.rdfc_equivalent(original, renamed) is True
    assert canon.rdfc_canonicalize(original) == canon.rdfc_canonicalize(renamed)
    assert canon.rdfc_diff(original, renamed) == {
        "equivalent": True,
        "differences": [],
    }


def test_blank_node_label_change_inside_a_triple_is_equivalent():
    first = "_:a <urn:p> <urn:o> .\n"
    second = "_:zzz <urn:p> <urn:o> .\n"
    assert canon.rdfc_equivalent(first, second) is True
    assert canon.rdfc_canonicalize(first) == "_:c14n0 <urn:p> <urn:o> .\n"
    assert canon.rdfc_canonicalize(second) == "_:c14n0 <urn:p> <urn:o> .\n"
    third = "_:a <urn:p> <urn:o> .\n_:b <urn:p> <urn:o> .\n"
    assert canon.rdfc_equivalent(first, third) is False


def test_differing_literals_are_not_equivalent():
    first = '<urn:s> <urn:p> "a" .\n'
    second = '<urn:s> <urn:p> "b" .\n'
    assert canon.rdfc_equivalent(first, second) is False
    result = canon.rdfc_diff(first, second)
    assert result["equivalent"] is False
    assert len(result["differences"]) == 2
    missing, extra = result["differences"]
    assert set(missing) == {"graph", "kind", "message", "statement"}
    assert missing["kind"] == "missing_quad"
    assert missing["graph"] == ""
    assert missing["statement"] == '<urn:s> <urn:p> "a" .'
    assert "first dataset" in missing["message"]
    assert extra["kind"] == "extra_quad"
    assert extra["graph"] == ""
    assert extra["statement"] == '<urn:s> <urn:p> "b" .'
    assert "second dataset" in extra["message"]


def test_diff_is_grouped_by_graph():
    first = "<urn:s> <urn:p> <urn:o> <urn:g> .\n<urn:s> <urn:p> <urn:o2> .\n"
    second = "<urn:s> <urn:p> <urn:o1> .\n<urn:s> <urn:p> <urn:o3> <urn:g> .\n"
    result = canon.rdfc_diff(first, second)
    assert result["equivalent"] is False
    assert [
        (entry["graph"], entry["kind"], entry["statement"])
        for entry in result["differences"]
    ] == [
        ("", "extra_quad", "<urn:s> <urn:p> <urn:o1> ."),
        ("", "missing_quad", "<urn:s> <urn:p> <urn:o2> ."),
        ("<urn:g>", "extra_quad", "<urn:s> <urn:p> <urn:o3> <urn:g> ."),
        ("<urn:g>", "missing_quad", "<urn:s> <urn:p> <urn:o> <urn:g> ."),
    ]


# -- N-Quads parser refusals ---------------------------------------------


@pytest.mark.parametrize(
    ("source", "needle"),
    [
        ("<urn:s> <urn:p> <urn:o>", "expected '.' terminator"),
        ("<urn:s> <urn:p> <urn:o> . extra", "unexpected content"),
        (
            "<urn:s> <urn:p> <urn:o> .\n_:a <urn:p> <urn:o> . _:b <urn:p> <urn:o> .\n",
            "unexpected content",
        ),
        ('"lit" <urn:p> <urn:o> .', "literal is not allowed as subject"),
        ("<urn:s> _:p <urn:o> .", "IRI predicate"),
        ("<urn:s> <urn:p> <urn:o> \"x\" .", "graph label"),
        ('<urn:s> <urn:p> "unterminated .', "unterminated string literal"),
        ('<urn:s> <urn:p> "bad\\q" .', "invalid escape"),
        ('<urn:s> <urn:p> "\\uD800" .', "not a Unicode scalar value"),
        ('<urn:s> <urn:p> "\\U00110000" .', "not a Unicode scalar value"),
        ('<urn:s> <urn:p> "\\u12" .', "invalid hex digit"),
        ("<urn:s> <urn:p> <relative> .", "invalid IRI"),
        ("<urn:s> <urn:p> <> .", "invalid IRI"),
        ("<urn:s> <urn:p> <http://a b> .", "invalid character"),
        ("<urn:s> <urn:p> <urn:o", "unterminated IRI"),
        ("_: <urn:p> <urn:o> .", "blank node label"),
        ('<urn:s> <urn:p> "x"@ .', "invalid language tag"),
        ('<urn:s> <urn:p> "x"@en- .', "empty subtag"),
        ('<urn:s> <urn:p> "x"@en^^<urn:dt> .', "unexpected character"),
        ('<urn:s> <urn:p> "x"^^ .', "expected an IRI"),
        ('<urn:s> <urn:p> "x"^^<urn:dt', "unterminated IRI"),
        ("<urn:s>", "expected predicate"),
        ("<urn:s> # comment", "expected predicate"),
        ("<urn:s> <urn:p> <urn:o> <urn:g>", "expected '.' terminator"),
        ("_:a.. <urn:p> <urn:o> .", "unexpected character"),
    ],
)
def test_malformed_nquads_is_rejected(source, needle):
    with pytest.raises(ValueError, match="N-Quads parse error") as caught:
        canon.rdfc_canonicalize(source)
    message = str(caught.value)
    assert needle in message, message
    assert "line " in message, message
    with pytest.raises(ValueError, match="N-Quads parse error"):
        canon.rdfc_canonical_digest(source)


def test_parse_error_reports_line_number():
    source = (
        "<urn:s> <urn:p> <urn:o> .\n"
        "<urn:s> <urn:p> <urn:o> .\n"
        "broken line\n"
    )
    with pytest.raises(ValueError, match="line 3, column 1:") as caught:
        canon.rdfc_canonicalize(source)
    assert "N-Quads parse error" in str(caught.value)


def test_raw_nul_handling():
    assert_canonical(
        '<urn:s> <urn:p> "a\x00b" .\n',
        '<urn:s> <urn:p> "a\\u0000b" .\n',
    )
    with pytest.raises(ValueError, match="invalid character"):
        canon.rdfc_canonicalize("<urn:s> <urn:p> <urn:a\x00b> .")


# -- API surface ---------------------------------------------------------


def test_rdfc_functions_are_exported():
    for name in (
        "rdfc_canonicalize",
        "rdfc_canonical_digest",
        "rdfc_equivalent",
        "rdfc_diff",
    ):
        assert name in canon.__all__
        assert callable(getattr(canon, name))


def test_rdfc_argument_types():
    with pytest.raises(TypeError, match="must be str or bytes"):
        canon.rdfc_canonicalize(42)
    with pytest.raises(TypeError, match="must be str or bytes"):
        canon.rdfc_canonical_digest(None)
    with pytest.raises(TypeError, match="must be str or bytes"):
        canon.rdfc_equivalent(42, "")
    with pytest.raises(TypeError, match="must be str or bytes"):
        canon.rdfc_diff("", 42)
    with pytest.raises(ValueError, match="UTF-8"):
        canon.rdfc_canonicalize(b"<urn:s> <urn:p> \xff .\n")
    with pytest.raises(ValueError, match="UTF-8"):
        canon.rdfc_equivalent(b"\xff", "")
    # bytes inputs are accepted as UTF-8 everywhere.
    assert canon.rdfc_canonicalize(b"_:a <urn:p> <urn:o> .\n") == (
        "_:c14n0 <urn:p> <urn:o> .\n"
    )
    assert canon.rdfc_canonical_digest(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert canon.rdfc_equivalent(b"", "") is True
    assert canon.rdfc_diff(b"", "") == {"equivalent": True, "differences": []}
