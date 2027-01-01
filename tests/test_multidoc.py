"""Tests for YAML multi-document streams and JSON Lines (moxml/canon-py#19).

``canon.yaml_multidoc_*`` canonicalizes every ``---``-separated YAML
document with the single-document canonicalizer and frames the stream;
``canon.jsonl_*`` canonicalizes every RFC 8259 JSON line with RFC 8785
JCS. Digests are lowercase SHA-256 hex; equivalence is document/record
count aware, and JSON Lines has an order-insensitive sorted-set mode
(``sorted=True``).

The semantics port the canon-rs ``tests/multidoc.rs`` suite (the shared
corpus has no ``multidoc`` section yet); the stream digest is computed
over the canonical bytes, so the vectors are cross-checked against
``hashlib``.
"""

import hashlib

import pytest

import canon


EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# -- YAML multi-document streams -----------------------------------------


def test_yaml_multidoc_zero_documents():
    for input in ["", "   \n\n", "# a comment\n# another\n", "  # indented\n"]:
        assert canon.yaml_multidoc_canonical_form(input) == "", repr(input)
        assert canon.yaml_multidoc_canonical_digest(input) == EMPTY_SHA256
        assert canon.yaml_multidoc_digests(input) == []
        assert canon.yaml_multidoc_equivalent(input, "") is True


def test_yaml_multidoc_one_document_matches_single_document_form():
    for input in [
        "a: 1\n",
        "---\na: 1\n",
        "b: 2\na: 1\n",
        "- one\n- two\n",
        "hello\n",
        "--- 'quoted'\n",
    ]:
        single = canon.canonical_form("yaml", input)
        assert canon.yaml_multidoc_canonical_form(input) == single, repr(input)
        assert canon.yaml_multidoc_canonical_digest(input) == canon.canonical_digest(
            "yaml", input
        )
        assert canon.yaml_multidoc_digests(input) == [
            canon.canonical_digest("yaml", input)
        ]


def test_yaml_multidoc_many_documents():
    input = "a: 1\n---\nb: 2\n---\nc: 3\n"
    canonical = canon.yaml_multidoc_canonical_form(input)
    assert canonical == "---\na: 1\n---\nb: 2\n---\nc: 3\n"
    assert (
        canon.yaml_multidoc_canonical_digest(input)
        == "be89d6fb674c436c99709f4506c84f2700b184723021c60038ff1425381ff350"
    )
    assert canon.yaml_multidoc_canonical_digest(input) == sha256_hex(canonical)
    assert canon.yaml_multidoc_digests(input) == [
        canon.canonical_digest("yaml", "a: 1\n"),
        canon.canonical_digest("yaml", "b: 2\n"),
        canon.canonical_digest("yaml", "c: 3\n"),
    ]
    # Idempotence.
    assert canon.yaml_multidoc_canonical_form(canonical) == canonical


def test_yaml_multidoc_stream_digest_is_sha256_of_canonical_stream():
    input = "a: 1\n---\nb: 2\n"
    canonical = canon.yaml_multidoc_canonical_form(input)
    assert canonical == "---\na: 1\n---\nb: 2\n"
    assert canon.yaml_multidoc_canonical_digest(input) == sha256_hex(canonical)
    assert canon.yaml_multidoc_digests(input) == [
        "5a8370e6ce53158c1b87c4faa088fa4c16227221b38002dd0207123bf58748c6",
        canon.canonical_digest("yaml", "b: 2\n"),
    ]


def test_yaml_multidoc_keys_sorted_per_document():
    input = "b: 2\na: 1\n---\nd: 4\nc: 3\n"
    assert (
        canon.yaml_multidoc_canonical_form(input)
        == "---\na: 1\nb: 2\n---\nc: 3\nd: 4\n"
    )


def test_yaml_multidoc_empty_documents():
    assert canon.yaml_multidoc_canonical_form("---\n") == "--- \n"
    assert len(canon.yaml_multidoc_digests("---\n")) == 1
    assert (
        canon.yaml_multidoc_canonical_form("---\n---\n") == "--- \n--- \n"
    )
    assert len(canon.yaml_multidoc_digests("---\n---\n")) == 2
    assert canon.yaml_multidoc_canonical_form("---\na: 1\n") == (
        canon.yaml_multidoc_canonical_form("a: 1\n")
    )


def test_yaml_multidoc_trailing_separator_opens_a_null_document():
    assert (
        canon.yaml_multidoc_canonical_form("a: 1\n---\n")
        == "---\na: 1\n--- \n"
    )
    assert (
        canon.yaml_multidoc_canonical_form("a: 1\n--- \n")
        == "---\na: 1\n--- \n"
    )
    assert (
        canon.yaml_multidoc_canonical_form("a: 1\n---\n---\nb: 2\n")
        == "---\na: 1\n--- \n---\nb: 2\n"
    )


def test_yaml_multidoc_document_end_markers_are_input_syntax_only():
    assert canon.yaml_multidoc_canonical_form("a: 1\n...\n") == "---\na: 1\n"
    assert (
        canon.yaml_multidoc_canonical_form("a: 1\n...\n---\nb: 2\n")
        == "---\na: 1\n---\nb: 2\n"
    )
    assert canon.yaml_multidoc_equivalent("a: 1\n...\n", "a: 1\n") is True


def test_yaml_multidoc_crlf_input():
    crlf = "a: 1\r\n---\r\nb: 2\r\n"
    lf = "a: 1\n---\nb: 2\n"
    assert canon.yaml_multidoc_canonical_form(crlf) == "---\na: 1\n---\nb: 2\n"
    assert canon.yaml_multidoc_equivalent(crlf, lf) is True


def test_yaml_multidoc_equivalence_is_document_count_aware():
    assert (
        canon.yaml_multidoc_equivalent("a: 1\n---\nb: 2\n", "b: 2\n---\na: 1\n")
        is False
    )
    assert canon.yaml_multidoc_equivalent("a: 1\n", "a: 1\n---\n") is False
    assert canon.yaml_multidoc_equivalent("---\n", "---\n---\n") is False
    assert (
        canon.yaml_multidoc_equivalent(
            "b: 2\na: 1\n---\nd: 4\nc: 3\n", "a: 1\nb: 2\n---\nc: 3\nd: 4\n"
        )
        is True
    )
    assert canon.yaml_multidoc_equivalent("", "# comment\n") is True
    assert canon.yaml_multidoc_equivalent("", "---\n") is False


def test_yaml_multidoc_accepts_bytes_and_refuses_malformed_input():
    assert canon.yaml_multidoc_canonical_form(b"a: 1\n---\nb: 2\n") == (
        "---\na: 1\n---\nb: 2\n"
    )
    with pytest.raises(ValueError, match="YAML parse error"):
        canon.yaml_multidoc_canonical_form("a: [1, 2\n")
    with pytest.raises(ValueError, match="YAML parse error"):
        canon.yaml_multidoc_canonical_form("a: 1\n---\nb: [\n")
    with pytest.raises(ValueError):
        canon.yaml_multidoc_canonical_digest("a: 1\n---\nb: [\n")
    with pytest.raises(ValueError):
        canon.yaml_multidoc_digests("a: 1\n---\nb: [\n")
    with pytest.raises(ValueError):
        canon.yaml_multidoc_equivalent("a: 1\n", "a: [\n")
    with pytest.raises(TypeError):
        canon.yaml_multidoc_canonical_form(42)


# -- JSON Lines -----------------------------------------------------------


def test_jsonl_zero_records():
    assert canon.jsonl_canonical_form("") == ""
    assert canon.jsonl_canonical_digest("") == EMPTY_SHA256
    assert canon.jsonl_canonical_digest("", sorted=True) == EMPTY_SHA256
    assert canon.jsonl_digests("") == []
    assert canon.jsonl_equivalent("", "") is True
    assert canon.jsonl_equivalent("", "", sorted=True) is True


def test_jsonl_one_record_matches_single_document_form():
    for line in [
        '{"b":1,"a":2}',
        '[1, 2, {"z": null, "y": true}]',
        '"hello"',
        "123",
        "null",
        '  { "a" : 1 }  ',
    ]:
        expected_digest = canon.canonical_digest("json", line)
        expected_form = canon.canonical_form("json", line)
        for input in [line, line + "\n"]:
            assert canon.jsonl_canonical_digest(input) == expected_digest
            assert canon.jsonl_canonical_form(input) == expected_form + "\n"
        assert canon.jsonl_digests(line) == [expected_digest]
        assert canon.jsonl_canonical_digest(line, sorted=True) == expected_digest
        assert canon.jsonl_equivalent(line, line + "\n") is True


def test_jsonl_many_records():
    input = '{"b":1,"a":2}\n[3, 2]\n"x"\n'
    assert (
        canon.jsonl_canonical_form(input)
        == '{"a":2,"b":1}\n[3,2]\n"x"\n'
    )
    # SHA-256 of the canonical records joined by \n (no trailing newline).
    canonical = canon.jsonl_canonical_form(input)
    assert canon.jsonl_canonical_digest(input) == sha256_hex(
        canonical[:-1]
    )
    assert (
        canon.jsonl_canonical_digest(input)
        == "2100a5fed506dc7ed1a88b51b5c45f67041668e004ba0434f8c384f6227430af"
    )
    assert canon.jsonl_digests(input) == [
        canon.canonical_digest("json", '{"b":1,"a":2}'),
        canon.canonical_digest("json", "[3,2]"),
        canon.canonical_digest("json", '"x"'),
    ]


def test_jsonl_digest_does_not_depend_on_trailing_newline():
    compact = '{"a":1}\n{"a":2}'
    terminated = '{"a":1}\n{"a":2}\n'
    assert canon.jsonl_canonical_digest(compact) == canon.jsonl_canonical_digest(
        terminated
    )
    assert canon.jsonl_canonical_form(compact) == canon.jsonl_canonical_form(
        terminated
    )
    assert (
        canon.jsonl_canonical_digest(compact)
        == "35a4bed300476fba01ebdfc26d809fe0945ce1d3a67f242fa1ec327e727b8279"
    )
    assert (
        canon.jsonl_canonical_digest("1\n2\n3")
        == "ad53e8806d17c82d38902738d1d47d96bddaade27513466322efa0f793149dd0"
    )


def test_jsonl_crlf_input():
    crlf = '{"a":1}\r\n{"a":2}\r\n'
    lf = '{"a":1}\n{"a":2}\n'
    assert canon.jsonl_canonical_form(crlf) == '{"a":1}\n{"a":2}\n'
    assert canon.jsonl_canonical_digest(crlf) == canon.jsonl_canonical_digest(lf)
    assert canon.jsonl_equivalent(crlf, lf) is True
    assert canon.jsonl_canonical_form('{"a":1}\r\n{"a":2}\r') == '{"a":1}\n{"a":2}\n'


def test_jsonl_sorted_set_mode():
    order_a = "3\n1\n2\n"
    order_b = "2\n3\n1\n"
    assert canon.jsonl_equivalent(order_a, order_b) is False
    assert canon.jsonl_canonical_digest(order_a) != canon.jsonl_canonical_digest(
        order_b
    )
    assert canon.jsonl_canonical_form(order_a, sorted=True) == "1\n2\n3\n"
    assert canon.jsonl_canonical_form(order_b, sorted=True) == "1\n2\n3\n"
    assert canon.jsonl_canonical_digest(order_a, sorted=True) == (
        "ad53e8806d17c82d38902738d1d47d96bddaade27513466322efa0f793149dd0"
    )
    assert canon.jsonl_canonical_digest(
        order_a, sorted=True
    ) == canon.jsonl_canonical_digest(order_b, sorted=True)
    assert canon.jsonl_equivalent(order_a, order_b, sorted=True) is True
    # Duplicate records are preserved (a sorted multiset).
    assert canon.jsonl_canonical_form("2\n1\n2\n", sorted=True) == "1\n2\n2\n"
    assert canon.jsonl_equivalent("1\n2\n", "2\n2\n", sorted=True) is False
    # Sorted order is bytewise: `10` sorts before `2`, `"b"` before `1`.
    assert canon.jsonl_canonical_form("2\n10\n", sorted=True) == "10\n2\n"
    assert canon.jsonl_canonical_form('1\n"b"\n', sorted=True) == '"b"\n1\n'
    assert canon.jsonl_digests("2\n1\n", sorted=True) == [
        canon.canonical_digest("json", "1"),
        canon.canonical_digest("json", "2"),
    ]


def test_jsonl_equivalence_and_idempotence():
    assert (
        canon.jsonl_equivalent('{"a":1}\n{"b":2}\n', '{"b":2}\n{"a":1}\n')
        is False
    )
    assert (
        canon.jsonl_equivalent(
            '{"a":1}\n{"b":2}\n', '{"b":2}\n{"a":1}\n', sorted=True
        )
        is True
    )
    assert canon.jsonl_equivalent(
        '{"b":2,"a":1}\n', '{ "a" : 1, "b" : 2 }\n'
    ) is True
    assert canon.jsonl_equivalent("1\n2\n", "1\n2\n3\n") is False
    assert canon.jsonl_equivalent("", "1\n") is False
    for input in [
        "",
        '{"b":1,"a":2}\n',
        "3\n1\n2\n",
        '{"a":1}\r\n{"a":2}\r\n',
    ]:
        for sorted_mode in (False, True):
            once = canon.jsonl_canonical_form(input, sorted=sorted_mode)
            assert canon.jsonl_canonical_form(once, sorted=sorted_mode) == once
            assert canon.jsonl_canonical_digest(
                input, sorted=sorted_mode
            ) == canon.jsonl_canonical_digest(once, sorted=sorted_mode)


def test_jsonl_malformed_records_report_line_numbers():
    with pytest.raises(ValueError, match="JSON Lines parse error on line 2"):
        canon.jsonl_canonical_form('{"a":1}\n\n{"a":2}\n')
    with pytest.raises(ValueError, match="line 1"):
        canon.jsonl_canonical_form("\n1\n")
    with pytest.raises(ValueError, match="line 2"):
        canon.jsonl_canonical_form('{"a":1}\nnope\n')
    with pytest.raises(ValueError, match="duplicate key"):
        canon.jsonl_canonical_form('{"a":1,"a":2}\n')
    with pytest.raises(ValueError, match="line 2"):
        canon.jsonl_canonical_form("1\n9007199254740993\n")
    with pytest.raises(ValueError, match="line 2"):
        canon.jsonl_canonical_form("1\n\n")
    with pytest.raises(ValueError):
        canon.jsonl_equivalent("1\n", "nope\n")


def test_jsonl_accepts_bytes_and_validates_arguments():
    assert canon.jsonl_canonical_form(b"2\n1\n", sorted=True) == "1\n2\n"
    with pytest.raises(TypeError):
        canon.jsonl_canonical_form(42)
    with pytest.raises(TypeError):
        canon.jsonl_canonical_form("1\n", True)  # sorted is keyword-only
    with pytest.raises(ValueError, match="UTF-8"):
        canon.jsonl_canonical_form(b"1\n\xff\n")
