"""Tests for JSON-LD 1.1 expansion to RDF (moxml/canon-py#21).

``canon.jsonld_canonical_rdf`` / ``jsonld_canonical_digest`` /
``jsonld_equivalent`` bind canon-rs's W3C JSON-LD 1.1 toRdf expansion
followed by RDFC-1.0 canonicalization. Remote contexts are refused:
canon never performs network access.

The examples port the canon-rs ``tests/jsonld.rs`` surface (the shared
conformance corpus's JSON-LD vectors are exercised by the conformance
report adapter); the fixed digests are SHA-256 of the canonical N-Quads
written out literally and checked independently with ``hashlib``.
"""

import hashlib

import pytest

import canon


SIMPLE_DOC = '{"@context":{"name":"http://example.org/name"},"@id":"http://example.org/a","name":"Alice"}'
SIMPLE_NQUADS = '<http://example.org/a> <http://example.org/name> "Alice" .\n'
SIMPLE_DIGEST = "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00"
INTEGER_DOC = (
    '{"@context":{"chem":"http://example/chem#"},"chem:protons":12}'
)
INTEGER_NQUADS = (
    '_:c14n0 <http://example/chem#protons> '
    '"12"^^<http://www.w3.org/2001/XMLSchema#integer> .\n'
)
INTEGER_DIGEST = "9952c019ab9f0b3a4b4f6ee0b5a352d79c00511ca945131a8506b99d59f3ae05"
EMPTY_LIST_DOC = (
    '{"@context":{"ex":"http://example.org/"},"@id":"http://example.org/a",'
    '"ex:list":{"@list":[]}}'
)
EMPTY_LIST_NQUADS = (
    "<http://example.org/a> <http://example.org/list> "
    "<http://www.w3.org/1999/02/22-rdf-syntax-ns#nil> .\n"
)
EMPTY_LIST_DIGEST = (
    "238b9023f43709a693c530cfafb16dc165b7c0ed9a0a86d64dc98e1d18b40db9"
)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_canonical_nquads_and_fixed_digest():
    assert canon.jsonld_canonical_rdf(SIMPLE_DOC) == SIMPLE_NQUADS
    assert canon.jsonld_canonical_digest(SIMPLE_DOC) == SIMPLE_DIGEST
    assert sha256_hex(SIMPLE_NQUADS) == SIMPLE_DIGEST
    # Bytes input is accepted as UTF-8.
    assert canon.jsonld_canonical_rdf(SIMPLE_DOC.encode("utf-8")) == SIMPLE_NQUADS
    assert canon.jsonld_canonical_digest(SIMPLE_DOC.encode("utf-8")) == SIMPLE_DIGEST
    # Deterministic and a fixed point under RDFC-1.0.
    canonical = canon.jsonld_canonical_rdf(SIMPLE_DOC)
    assert canon.jsonld_canonical_rdf(SIMPLE_DOC) == canonical
    assert canon.rdfc_canonicalize(canonical) == canonical
    assert canon.jsonld_canonical_digest(SIMPLE_DOC) == sha256_hex(canonical)


def test_integer_and_empty_list_literals():
    assert canon.jsonld_canonical_rdf(INTEGER_DOC) == INTEGER_NQUADS
    assert canon.jsonld_canonical_digest(INTEGER_DOC) == INTEGER_DIGEST
    assert sha256_hex(INTEGER_NQUADS) == INTEGER_DIGEST
    assert canon.jsonld_canonical_rdf(EMPTY_LIST_DOC) == EMPTY_LIST_NQUADS
    assert canon.jsonld_canonical_digest(EMPTY_LIST_DOC) == EMPTY_LIST_DIGEST
    assert sha256_hex(EMPTY_LIST_NQUADS) == EMPTY_LIST_DIGEST


def test_equivalence_renames_blank_nodes_and_ignores_property_order():
    first = (
        '{"@context":{"ex":"http://example.org/"},"ex:knows":[{"@id":"_:a"},{"@id":"_:b"}],'
        '"ex:owner":{"ex:name":"Alice"}}'
    )
    second = (
        '{"@context":{"ex":"http://example.org/"},"ex:owner":{"ex:name":"Alice"},'
        '"ex:knows":[{"@id":"_:x"},{"@id":"_:y"}]}'
    )
    assert canon.jsonld_equivalent(first, second) is True
    assert canon.jsonld_canonical_digest(first) == canon.jsonld_canonical_digest(second)
    different = (
        '{"@context":{"ex":"http://example.org/"},"@id":"_:x",'
        '"ex:name":{"@value":"Bob","@language":"en"},"ex:knows":{"@id":"_:target"}}'
    )
    assert canon.jsonld_equivalent(first, different) is False
    same_subject_different_name = (
        '{"@context":{"name":"http://example.org/name"},'
        '"@id":"http://example.org/a","name":"Bob"}'
    )
    assert canon.jsonld_equivalent(SIMPLE_DOC, same_subject_different_name) is False


def test_relabels_the_same_blank_node_consistently():
    doc = (
        '{"@context":{"ex":"http://example.org/"},"ex:a":{"@id":"_:b0"},'
        '"ex:b":{"@id":"_:b0"}}'
    )
    canonical = canon.jsonld_canonical_rdf(doc)
    assert canonical.count("_:c14n0") == 2


def test_native_scalars_and_json_literals():
    doc = """{
        "@context": {
            "ex": "http://example.org/",
            "double": {"@id": "http://example.org/double", "@type": "http://www.w3.org/2001/XMLSchema#double"}
        },
        "@id": "http://example.org/n",
        "ex:flag": [true, false],
        "ex:int": [8, 1.0, -0.0],
        "ex:float": [5.3, 2.2, 1e21],
        "double": 1
    }"""
    canonical = canon.jsonld_canonical_rdf(doc)
    assert (
        '<http://example.org/n> <http://example.org/flag> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .'
        in canonical
    )
    assert '"8"^^<http://www.w3.org/2001/XMLSchema#integer>' in canonical
    assert '"1"^^<http://www.w3.org/2001/XMLSchema#integer>' in canonical
    assert "-0" not in canonical
    assert '"5.3E0"^^<http://www.w3.org/2001/XMLSchema#double>' in canonical
    assert '"2.2E0"^^<http://www.w3.org/2001/XMLSchema#double>' in canonical
    assert '"1.0E21"^^<http://www.w3.org/2001/XMLSchema#double>' in canonical
    assert '"1.0E0"^^<http://www.w3.org/2001/XMLSchema#double>' in canonical

    # W3C JSON-LD 1.1 API Recommendation, Section 8.6 Example 22: an
    # @json literal is canonicalized with RFC 8785 JCS.
    json_literal = """{
        "@context": {
            "@version": 1.1,
            "e": {"@id": "http://example.org/vocab#json", "@type": "@json"}
        },
        "e": [56.0, {"d": true, "10": null, "1": []}]
    }"""
    canonical = canon.jsonld_canonical_rdf(json_literal)
    assert (
        '"[56,{\\"1\\":[],\\"10\\":null,\\"d\\":true}]"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON>'
        in canonical
    )


def test_remote_contexts_are_refused_without_network_access():
    doc = (
        '{"@context":"https://example.org/ctx.jsonld",'
        '"@id":"http://example.org/a","name":"Alice"}'
    )
    with pytest.raises(ValueError, match="remote context"):
        canon.jsonld_canonical_rdf(doc)
    with pytest.raises(ValueError, match="remote context"):
        canon.jsonld_canonical_digest(doc)
    with pytest.raises(ValueError, match="remote context"):
        canon.jsonld_equivalent(SIMPLE_DOC, doc)


def test_error_mapping():
    with pytest.raises(ValueError, match="JSON parse error"):
        canon.jsonld_canonical_rdf("{not json")
    with pytest.raises(ValueError, match="duplicate key"):
        canon.jsonld_canonical_rdf('{"a": 1, "a": 2}')
    invalid_docs = [
        '{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@id":"http://example.org/i"}}',
        '{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@language":"en","@type":"http://example.org/t"}}',
        '{"@context":{"ex":"http://example.org/"},"@id":5}',
        '{"@context":{"@version":1.1,"@vocab":"http://example.org/"},"@included":"string"}',
    ]
    for doc in invalid_docs:
        with pytest.raises(ValueError, match="JSON-LD error"):
            canon.jsonld_canonical_rdf(doc)
    with pytest.raises(TypeError):
        canon.jsonld_canonical_rdf(42)
    with pytest.raises(ValueError, match="UTF-8"):
        canon.jsonld_canonical_rdf(b"\xff")
    with pytest.raises(ValueError):
        canon.jsonld_equivalent(SIMPLE_DOC, "{not json")
