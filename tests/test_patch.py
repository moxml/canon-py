"""Tests for the patch surface (moxml/canon-py#4).

``canon.patch`` / ``canon.apply_patch`` generate and apply RFC 6902 JSON
Patch (JSON and YAML) and RFC 5261 XML Patch documents;
``canon.merge_patch`` / ``canon.merge_generate`` apply and generate RFC
7396 JSON Merge Patch documents.

The shared conformance corpus rows (``patch`` section) are driven in
``test_identity.py``; these tests pin the Python API itself — defaults,
round-trips, argument types and error mapping.
"""

import json

import pytest

import canon


# -- canon.patch ---------------------------------------------------------


def test_patch_defaults_to_json_and_returns_compact_operations():
    operations = canon.patch('{"a":1,"b":2}', '{"b":2,"a":3}')
    assert operations == '[{"op":"replace","path":"/a","value":3}]'
    assert json.loads(operations) == [{"op": "replace", "path": "/a", "value": 3}]


def test_patch_of_canonically_equivalent_documents_is_empty():
    assert json.loads(canon.patch('{"b":2,"a":1}', '{"a":1,"b":2}')) == []
    assert json.loads(canon.patch("a: 1\nb: 2\n", "b: 2\na: 1\n", format="yaml")) == []


def test_patch_and_apply_round_trip_to_the_canonical_form():
    for format_name, a, b in [
        ("json", '{"a":1,"b":[1,2,3]}', '{"b":[3,2,1],"c":true}'),
        ("yaml", "a: 1\nb: [1, 2]\n", "a: 2\nb: [2, 1]\nc: 3\n"),
    ]:
        operations = canon.patch(a, b, format=format_name)
        patched = canon.apply_patch(a, operations, format=format_name)
        assert patched == canon.ruby_canonical_form(format_name, b), format_name


def test_xml_patch_is_a_diff_document_and_round_trips():
    a = "<doc><a>1</a><b/></doc>"
    b = '<doc><a>2</a><c x="1">3</c></doc>'
    diff = canon.patch(a, b, format="xml")
    assert diff.startswith("<diff>")
    assert canon.apply_patch(a, diff, format="xml") == canon.canonical_form("xml", b)


def test_patch_accepts_bytes():
    operations = canon.patch(b'{"a":1}', b'{"a":2}')
    assert canon.apply_patch(b'{"a":1}', operations.encode()) == (
        '{\n  "a": 2\n}'
    )


def test_patch_refuses_formats_without_a_patch_layer():
    with pytest.raises(ValueError, match="Unsupported patch format"):
        canon.patch("<r/>", "<r><a/></r>", format="html")
    with pytest.raises(ValueError, match="Unsupported patch format"):
        canon.patch("a", "b", format="string")


def test_patch_validates_format_and_argument_types():
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.patch("{}", "{}", format="bogus")
    with pytest.raises(TypeError):
        canon.patch(42, "{}")
    with pytest.raises(ValueError, match="UTF-8"):
        canon.patch(b"\xff", "{}")


def test_patch_refuses_an_unrepresentable_yaml_mapping():
    with pytest.raises(ValueError, match="pointer spelling"):
        canon.patch("a: 1\n:a: 2\n", "a: 1\n:a: 3\n", format="yaml")


# -- canon.apply_patch ---------------------------------------------------


def test_apply_patch_runs_the_operation_set():
    operations = json.dumps(
        [
            {"op": "test", "path": "/a", "value": 1},
            {"op": "replace", "path": "/a", "value": 10},
            {"op": "add", "path": "/c", "value": True},
            {"op": "move", "from": "/c", "path": "/d"},
            {"op": "copy", "from": "/a", "path": "/e"},
            {"op": "remove", "path": "/d"},
        ]
    )
    assert canon.apply_patch('{"a":1}', operations) == (
        '{\n  "a": 10,\n  "e": 10\n}'
    )


def test_apply_patch_errors_are_value_errors_carrying_the_message():
    with pytest.raises(ValueError, match="test operation failed"):
        canon.apply_patch('{"a":1}', '[{"op":"test","path":"/a","value":2}]')
    with pytest.raises(ValueError, match="/nope"):
        canon.apply_patch('{"a":1}', '[{"op":"remove","path":"/nope"}]')
    with pytest.raises(ValueError, match="out of range"):
        canon.apply_patch("[1]", '[{"op":"remove","path":"/5"}]')
    with pytest.raises(ValueError, match="unknown op"):
        canon.apply_patch("{}", '[{"op":"frobnicate","path":""}]')
    with pytest.raises(ValueError, match="array of operations"):
        canon.apply_patch("{}", '{"op":"remove","path":"/a"}')
    with pytest.raises(ValueError, match="must start with"):
        canon.apply_patch("{}", '[{"op":"remove","path":"a"}]')


def test_apply_patch_xml_errors():
    with pytest.raises(ValueError, match="must have a <diff> root"):
        canon.apply_patch("<doc/>", "<patch/>", format="xml")
    with pytest.raises(ValueError, match="ambiguous"):
        canon.apply_patch(
            "<doc><a/><a/></doc>",
            '<diff><remove sel="doc/a"/></diff>',
            format="xml",
        )
    with pytest.raises(ValueError, match="unknown XML patch operation"):
        canon.apply_patch(
            "<doc/>", "<diff><frob sel=\"doc\"/></diff>", format="xml"
        )


def test_apply_patch_defaults_to_json():
    assert canon.apply_patch('{"a":1}', '[{"op":"replace","path":"/a","value":2}]') == (
        '{\n  "a": 2\n}'
    )


# -- RFC 7396 merge patch ------------------------------------------------


def test_merge_patch_applies_and_defaults_to_json():
    assert canon.merge_patch('{"a":"b"}', '{"a":"c"}') == '{\n  "a": "c"\n}'
    assert canon.merge_patch('{"a":"b","b":"c"}', '{"b":null}') == '{\n  "a": "b"\n}'


def test_merge_patch_handles_yaml():
    assert canon.merge_patch(
        "a: 1\nb: 2\n", '{"b": null, "c": 3}', format="yaml"
    ) == "---\na: 1\nc: 3\n"


def test_merge_patch_refuses_non_tree_formats():
    with pytest.raises(ValueError, match="Unsupported patch format"):
        canon.merge_patch("<r/>", "{}", format="xml")


def test_merge_generate_produces_the_merge_patch():
    patch = canon.merge_generate('{"a":1,"b":2}', '{"a":1,"c":3}')
    assert json.loads(patch) == {"a": 1, "b": None, "c": 3}
    assert canon.merge_patch('{"a":1,"b":2}', patch) == (
        '{\n  "a": 1,\n  "c": 3\n}'
    )


def test_merge_generate_defaults_to_json_and_handles_yaml():
    assert json.loads(canon.merge_generate('{"a":1}', '{"a":2}')) == {"a": 2}
    assert json.loads(
        canon.merge_generate("a: 1\nb: [1, 2]\n", "a: 2\nb: [2, 1]\nc: new\n", format="yaml")
    ) == {"a": 2, "b": [2, 1], "c": "new"}


def test_merge_generate_refuses_a_null_target_member():
    with pytest.raises(ValueError, match="RFC 7396 cannot represent a null value"):
        canon.merge_generate('{"a":1}', '{"a":null}')
    with pytest.raises(ValueError, match="RFC 7396 cannot represent a null value"):
        canon.merge_generate("a: 1\n", "a: null\n", format="yaml")


# -- documentation and typing --------------------------------------------


def test_new_functions_carry_docstrings():
    for name in ("patch", "apply_patch", "merge_patch", "merge_generate", "merge"):
        docstring = getattr(canon, name).__doc__
        assert docstring and docstring.strip()
