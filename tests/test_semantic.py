"""Tests for the semantic tree diff (moxml/canon-py#4).

``canon.semantic_diff`` / ``canon.semantic_diff_json`` drive canon-rs's
semantic lane — signature and subtree-hash matching producing INSERT /
DELETE / UPDATE / MOVE operations and Ruby Canon's semantic DiffNodes.
The shared conformance corpus rows (``semantic_diff`` section, canon-rs
0.1.9) are driven here; these tests also pin the Python API itself —
defaults, profiles, custom match options, keyed matching, move/rename
detection, thresholds, node limits, equivalence, argument types and
error mapping.
"""

import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


def sorted_matches(matches):
    return sorted(
        (
            {
                "a": entry["a"],
                "b": entry["b"],
                "a_label": entry["a_label"],
                "b_label": entry["b_label"],
            }
            for entry in matches
        ),
        key=lambda entry: (entry["a"], entry["b"]),
    )


# -- conformance corpus --------------------------------------------------


def test_corpus_carries_the_semantic_diff_section():
    assert len(CORPUS.get("semantic_diff", {})) >= 40


@pytest.mark.parametrize("name", sorted(CORPUS.get("semantic_diff", {})))
def test_semantic_diff_corpus(name):
    case = CORPUS["semantic_diff"][name]
    kwargs = {"profile": case.get("profile", "default")}
    if "match" in case:
        kwargs["match"] = case["match"]
    result = canon.semantic_diff(case["format"], case["a"], case["b"], **kwargs)
    actual = result.to_dict()
    assert actual["format"] == case["format"], name
    assert actual["algorithm"] == "semantic", name
    assert actual["profile"] == case.get("profile", "default"), name
    assert actual["equivalent"] == case["equivalent"], name
    assert result.equivalent == case["equivalent"], name
    assert result.is_equivalent() == case["equivalent"], name
    assert actual["operations"] == case["operations"], name
    assert actual["differences"] == case["differences"], name
    assert sorted_matches(actual["matches"]) == sorted_matches(case["matches"]), name
    for key, expected in case["statistics"].items():
        assert actual["statistics"][key] == expected, f"{name}: statistics.{key}"
    # The JSON text projection carries the same data.
    text = canon.semantic_diff_json(case["format"], case["a"], case["b"], **kwargs)
    assert json.loads(text) == actual, name
    # semantic_equivalent agrees with the corpus.
    assert (
        canon.semantic_equivalent(case["format"], case["a"], case["b"], **kwargs)
        == case["equivalent"]
    ), name


# -- result shape --------------------------------------------------------


def test_semantic_diff_xml_update_result_shape():
    result = canon.semantic_diff(
        "xml", "<root><child>old</child></root>", "<root><child>new</child></root>"
    )
    assert result.format == "xml"
    assert result.profile == "default"
    assert result.profile_definition is None
    assert result.equivalent is False
    assert result.is_equivalent() is False
    assert len(result) == 1
    assert result.summary.startswith("Not equivalent: Text content changed:")
    (operation,) = result.operations
    assert operation["type"] == "update"
    assert operation["path"] == "/root/child[1]/text[1]"
    assert operation["changes"] == {"value": {"old": "old", "new": "new"}}
    assert result.operations_of("update") == [operation]
    assert result.operations_of("insert") == []
    (difference,) = result.differences
    assert isinstance(difference, canon.SemanticDifference)
    assert difference.path == "/root[0]/child[0]/child/text()[0]"
    assert difference.dimension == "text_content"
    assert difference.reason == 'Text content changed: "old" \u2192 "new"'
    assert difference.normative is True
    assert difference.serialized_before == "old"
    assert difference.serialized_after == "new"
    assert difference.attributes_before == {}
    assert difference.attributes_after == {}
    assert difference.to_dict() == result.to_dict()["differences"][0]
    assert [d.to_dict() for d in result.normative_differences()] == [difference.to_dict()]
    assert result.informative_differences() == []
    assert result.matches[0] == {
        "a": "/root",
        "b": "/root",
        "a_label": "root",
        "b_label": "root",
    }
    assert len(result.matches) == 3
    assert result.matcher == {
        "keyed_matches": 0,
        "lcs_matches": 0,
        "move_matches": 0,
        "rename_matches": 0,
    }
    assert result.statistics == {
        "tree1_nodes": 3,
        "tree2_nodes": 3,
        "hash_matches": 0,
        "similarity_matches": 2,
        "propagation_matches": 1,
        "total_matches": 3,
        "match_ratio_tree1": 1.0,
        "match_ratio_tree2": 1.0,
        "phases_executed": ["hash_matching", "similarity_matching", "propagation"],
    }
    payload = result.to_dict()
    assert payload["format"] == "xml"
    assert payload["algorithm"] == "semantic"
    assert payload["profile"] == "default"
    assert payload["profile_definition"] is None
    assert payload["equivalent"] is False
    assert payload["summary"] == result.summary
    assert payload["operations"] == result.operations
    assert payload["differences"] == [difference.to_dict()]
    assert payload["statistics"] == result.statistics
    assert payload["matches"] == result.matches
    assert payload["matcher"] == result.matcher
    assert "SemanticDiffResult" in repr(result)
    assert "SemanticDifference" in repr(difference)


def test_semantic_diff_equivalent_documents():
    result = canon.semantic_diff("xml", "<root><a>1</a></root>", "<root><a>1</a></root>")
    assert result.equivalent is True
    assert result.summary == "Equivalent"
    assert result.differences == []
    assert result.operations == []
    assert len(result) == 0
    assert result.normative_differences() == []
    assert result.informative_differences() == []
    assert result.statistics["total_matches"] == 3


def test_semantic_diff_json_update():
    result = canon.semantic_diff("json", '{"a":1,"b":2}', '{"a":1,"b":3}')
    assert result.format == "json"
    assert result.equivalent is False
    (operation,) = result.operations
    assert operation["type"] == "update"
    assert operation["path"] == "/object/value[2]"
    assert operation["changes"] == {"value": {"old": "2", "new": "3"}}
    (difference,) = result.differences
    assert difference.dimension == "text_content"
    assert difference.path == "/object[0]/value[1]"
    assert difference.serialized_before == ""
    assert difference.serialized_after == ""
    assert difference.attributes_before == {"key": "b", "type": "integer"}
    assert difference.attributes_after == {"key": "b", "type": "integer"}


def test_semantic_diff_yaml_update():
    result = canon.semantic_diff("yaml", "a: 1\nb: 2\n", "a: 1\nb: 3\n")
    assert result.format == "yaml"
    assert result.equivalent is False
    (operation,) = result.operations
    assert operation["type"] == "update"
    assert operation["path"] == "/object/value[2]"
    assert operation["changes"] == {"value": {"old": "2", "new": "3"}}
    (difference,) = result.differences
    assert difference.dimension == "text_content"
    assert difference.attributes_before == {"key": "b", "type": "integer"}


def test_semantic_diff_html_update():
    result = canon.semantic_diff(
        "html", "<div><p>old</p></div>", "<div><p>new</p></div>"
    )
    assert result.format == "html"
    assert result.equivalent is False
    (operation,) = result.operations
    assert operation["type"] == "update"
    assert operation["changes"] == {"value": {"old": "old", "new": "new"}}
    (difference,) = result.differences
    assert difference.dimension == "text_content"
    assert difference.serialized_before == "old"
    assert difference.serialized_after == "new"


def test_semantic_diff_accepts_bytes():
    result = canon.semantic_diff("json", b'{"a":1}', b'{"a":2}')
    assert result.equivalent is False
    assert result.operations[0]["changes"] == {"value": {"old": "1", "new": "2"}}
    assert canon.semantic_equivalent("json", b'{"a":1}', b'{"a":1}') is True
    payload = json.loads(canon.semantic_diff_json("json", b'{"a":1}', b'{"a":2}'))
    assert payload["equivalent"] is False
    assert payload["operations"] == result.operations


def test_semantic_equivalent_across_formats():
    assert canon.semantic_equivalent("xml", "<r><a/></r>", "<r><a></a></r>") is True
    assert canon.semantic_equivalent("json", '{"a":1,"b":2}', '{"b":2,"a":1}') is True
    assert canon.semantic_equivalent("yaml", "a: 1\nb: 2\n", "b: 2\na: 1\n") is True
    assert canon.semantic_equivalent("xml", "<r><a/></r>", "<r><b/></r>") is False


def test_operations_of_rejects_unknown_kind():
    result = canon.semantic_diff("xml", "<r><a/></r>", "<r><a/></r>")
    with pytest.raises(ValueError, match="unknown operation type"):
        result.operations_of("bogus")


# -- profiles and match options -----------------------------------------


def test_spec_friendly_profile_normalizes_xml_whitespace():
    a = "<root><a> hello   world </a></root>"
    b = "<root><a>hello world</a></root>"
    assert canon.semantic_equivalent("xml", a, b) is False
    assert canon.semantic_equivalent("xml", a, b, profile="spec_friendly") is True
    result = canon.semantic_diff("xml", a, b, profile="spec_friendly")
    assert result.profile == "spec_friendly"
    assert result.equivalent is True


def test_match_comments_ignore():
    a = "<root><!-- hi --><a>1</a></root>"
    b = "<root><!-- bye --><a>1</a></root>"
    assert canon.semantic_equivalent("xml", a, b) is False
    assert canon.semantic_equivalent("xml", a, b, match={"comments": "ignore"}) is True
    assert (
        canon.semantic_diff("xml", a, b, match={"comments": "strict"}).equivalent is False
    )


def test_match_text_content_normalize():
    a = "<root><a> hello   world </a></root>"
    b = "<root><a>hello world</a></root>"
    assert canon.semantic_equivalent("xml", a, b) is False
    assert (
        canon.semantic_equivalent("xml", a, b, match={"text_content": "normalize"}) is True
    )


def test_match_attribute_values_normalize():
    a = '<root><a k="x  y"/></root>'
    b = '<root><a k="x y"/></root>'
    # canon-rs's semantic matcher accepts the dimension (the option is
    # carried on the policy) but attribute-value normalization does not
    # make semantically differing attribute values equivalent.
    result = canon.semantic_diff("xml", a, b, match={"attribute_values": "normalize"})
    assert result.equivalent is False
    (difference,) = result.differences
    assert difference.dimension == "attribute_values"


def test_match_element_position_ignore_marks_move_informative():
    a = '<root><item id="a">one</item><item id="b">two</item></root>'
    b = '<root><item id="b">two</item><item id="a">one</item></root>'
    strict = canon.semantic_diff("xml", a, b, match_by="id")
    assert strict.equivalent is False
    assert [(d.dimension, d.normative) for d in strict.differences] == [
        ("element_position", True)
    ]
    ignored = canon.semantic_diff(
        "xml", a, b, match_by="id", match={"element_position": "ignore"}
    )
    assert ignored.equivalent is True
    assert ignored.normative_differences() == []
    (difference,) = ignored.informative_differences()
    assert difference.dimension == "element_position"
    assert difference.normative is False
    # The operation is still reported.
    assert [operation["type"] for operation in ignored.operations] == ["move"]


def test_match_accepts_the_other_xml_dimensions():
    result = canon.semantic_diff(
        "xml",
        '<r k="1" j="2">x</r>',
        '<r j="2" k="1">x</r>',
        match={"attribute_order": "strict", "attribute_values": "normalize"},
    )
    assert result.equivalent is True


def test_match_option_validation():
    with pytest.raises(ValueError, match="unknown match option"):
        canon.semantic_diff("xml", "<r/>", "<r/>", match={"bogus": "ignore"})
    with pytest.raises(ValueError, match="invalid value"):
        canon.semantic_diff("xml", "<r/>", "<r/>", match={"comments": "maybe"})
    with pytest.raises(ValueError, match="only supported for XML and HTML"):
        canon.semantic_diff("json", "{}", "{}", match={"comments": "ignore"})
    with pytest.raises(TypeError):
        canon.semantic_diff("xml", "<r/>", "<r/>", match={"comments": 1})


# -- keyed matching (`match_by`) -----------------------------------------


def test_match_by_xml_attribute_keyed_insert_has_no_cascade():
    a = '<root><item id="a">one</item><item id="c">three</item></root>'
    b = (
        '<root><item id="a">one</item><item id="b">two</item>'
        '<item id="c">three</item></root>'
    )
    result = canon.semantic_diff("xml", a, b, match_by="@id")
    assert result.equivalent is False
    (operation,) = result.operations
    assert operation["type"] == "insert"
    assert operation["node"]["attributes"] == {"id": "b"}
    assert operation["node"]["path"] == "/root/item[2]"
    (difference,) = result.differences
    assert difference.dimension == "element_structure"
    assert difference.path == "/root[0]/item[1]"
    assert result.statistics["total_matches"] == 5
    # `@` prefix and bare attribute name are equivalent.
    assert canon.semantic_diff("xml", a, b, match_by="id").to_dict() == result.to_dict()


def test_match_by_xml_attribute_reorder_reports_move():
    a = (
        '<root><item id="a">one</item><item id="b">two</item>'
        '<item id="c">three</item></root>'
    )
    b = (
        '<root><item id="c">three</item><item id="a">one</item>'
        '<item id="b">two</item></root>'
    )
    result = canon.semantic_diff("xml", a, b, match_by="id")
    assert result.equivalent is False
    assert len(result.operations) == 1
    (operation,) = result.operations_of("move")
    assert operation["old_position"] == 2
    assert operation["new_position"] == 0
    assert operation["old_path"] == "/root/item[3]"
    assert operation["new_path"] == "/root/item[1]"
    assert operation["node1"]["attributes"] == {"id": "c"}
    (difference,) = result.differences
    assert difference.dimension == "element_position"
    assert difference.normative is True
    assert difference.path == "/root[0]/item[2]"
    assert result.statistics["total_matches"] == 7


def test_match_by_xml_attribute_delete_is_one_operation():
    a = (
        '<root><item id="a">one</item><item id="b">two</item>'
        '<item id="c">three</item></root>'
    )
    b = '<root><item id="a">one</item><item id="c">three</item></root>'
    result = canon.semantic_diff("xml", a, b, match_by="@id")
    (operation,) = result.operations
    assert operation["type"] == "delete"
    assert operation["node"]["path"] == "/root/item[2]"
    (difference,) = result.differences
    assert difference.dimension == "element_structure"


def test_match_by_json_field_path():
    a = '{"items":[{"metadata":{"name":"a"},"v":1},{"metadata":{"name":"b"},"v":2}]}'
    b = '{"items":[{"metadata":{"name":"b"},"v":2},{"metadata":{"name":"a"},"v":1}]}'
    result = canon.semantic_diff("json", a, b, match_by="metadata.name")
    assert result.equivalent is False
    assert len(result.operations_of("move")) == 1
    assert result.operations_of("insert") == []
    assert result.operations_of("delete") == []
    assert result.operations_of("update") == []


def test_match_by_json_array_insert_has_no_cascade():
    a = '{"items":[{"id":"a","v":1},{"id":"c","v":3}]}'
    b = '{"items":[{"id":"a","v":1},{"id":"b","v":2},{"id":"c","v":3}]}'
    result = canon.semantic_diff("json", a, b, match_by="id")
    (operation,) = result.operations
    assert operation["type"] == "insert"
    assert operation["node"]["path"] == "/object/array[1]/object[2]"
    assert result.statistics["total_matches"] == 8
    assert result.matcher["keyed_matches"] == 3


# -- move and rename detection (opt-in) ----------------------------------


def test_move_matching_reports_cross_parent_move():
    a = (
        "<root><a><x><leaf>v</leaf></x><keep1>k1</keep1></a>"
        "<b><keep2>k2</keep2></b></root>"
    )
    b = (
        "<root><a><keep1>k1</keep1></a>"
        "<b><keep2>k2</keep2><x><leaf>v</leaf></x></b></root>"
    )
    default = canon.semantic_diff("xml", a, b)
    assert default.operations_of("move") == []
    assert len(default.operations_of("insert")) == 1
    assert len(default.operations_of("delete")) == 1
    assert len(default.operations) == 2

    moved = canon.semantic_diff("xml", a, b, move_matching=True)
    (operation,) = moved.operations
    assert operation["type"] == "move"
    assert operation["old_path"] == "/root/a[1]/x[1]"
    assert operation["new_path"] == "/root/b[1]/x[1]"
    assert operation["old_position"] == 0
    assert operation["new_position"] == 1
    assert len(moved.operations_of("move")) == 1
    (difference,) = moved.differences
    assert difference.dimension == "element_position"
    assert difference.normative is True
    assert moved.matcher["move_matches"] > 0


def test_rename_detection_reports_label_update():
    a = "<root><a>1</a><para>shared text here</para></root>"
    b = "<root><a>1</a><section>shared text here</section></root>"
    default = canon.semantic_diff("xml", a, b)
    assert default.operations_of("update") == []
    assert len(default.operations_of("insert")) == 1
    assert len(default.operations_of("delete")) == 1

    renamed = canon.semantic_diff("xml", a, b, rename_detection=True)
    (operation,) = renamed.operations
    assert operation["type"] == "update"
    assert operation["changes"] == {"label": {"old": "para", "new": "section"}}
    assert operation["node1"]["label"] == "para"
    assert operation["node2"]["label"] == "section"
    assert len(renamed.operations) == 1
    (difference,) = renamed.differences
    assert difference.dimension == "element_structure"
    assert difference.reason == "Element name changed: <para> \u2192 <section>"
    assert difference.serialized_before == "<para>shared text here</para>"
    assert difference.serialized_after == "<section>shared text here</section>"
    assert renamed.matcher["rename_matches"] > 0


def test_rename_threshold_controls_rename_pairing():
    a = '<root><a>1</a><para a="1"><x>1</x></para></root>'
    b = '<root><a>1</a><section a="1" b="2"><x>1</x></section></root>'
    # Content tokens without label: {attr:a, child:x} vs
    # {attr:a, attr:b, child:x} — Jaccard 2/3.
    default = canon.semantic_diff("xml", a, b, rename_detection=True)
    assert default.operations_of("update") == []
    renamed = canon.semantic_diff(
        "xml", a, b, rename_detection=True, rename_threshold=0.5
    )
    (operation,) = renamed.operations_of("update")
    assert operation["changes"]["label"] == {"old": "para", "new": "section"}


# -- thresholds and phase toggles ----------------------------------------


def test_similarity_threshold_controls_similarity_phase():
    a = "<root><item><b>1</b><c>2</c></item></root>"
    b = "<root><item><b>9</b><c>3</c></item></root>"
    # Text leaves share only the `label:text` token in a 3-token set:
    # Jaccard 1/3. Element nodes have identical token sets (1.0).
    default = canon.semantic_diff("xml", a, b)
    assert default.statistics["similarity_matches"] == 4
    assert default.statistics["propagation_matches"] == 2
    lowered = canon.semantic_diff("xml", a, b, similarity_threshold=0.3)
    assert lowered.statistics["similarity_matches"] == 6
    assert lowered.statistics["propagation_matches"] == 0
    disabled = canon.semantic_diff("xml", a, b, similarity_threshold=1.0)
    assert disabled.statistics["similarity_matches"] == 0
    assert disabled.statistics["total_matches"] == 0
    assert disabled.equivalent is False
    for result in (default, lowered):
        assert sorted(
            (d.dimension, d.serialized_before, d.serialized_after)
            for d in result.differences
        ) == [("text_content", "1", "9"), ("text_content", "2", "3")]


def test_matching_phase_toggles():
    a = "<root><child>old</child></root>"
    b = "<root><child>new</child></root>"
    default = canon.semantic_diff("xml", a, b)
    assert default.statistics["phases_executed"] == [
        "hash_matching",
        "similarity_matching",
        "propagation",
    ]
    no_hash = canon.semantic_diff("xml", a, b, hash_matching=False)
    assert no_hash.statistics["phases_executed"] == [
        "similarity_matching",
        "propagation",
    ]
    assert no_hash.statistics["hash_matches"] == 0
    no_similarity = canon.semantic_diff("xml", a, b, similarity_matching=False)
    assert no_similarity.statistics["phases_executed"] == [
        "hash_matching",
        "propagation",
    ]
    assert no_similarity.statistics["similarity_matches"] == 0
    no_propagation = canon.semantic_diff("xml", a, b, propagation=False)
    assert no_propagation.statistics["phases_executed"] == [
        "hash_matching",
        "similarity_matching",
    ]
    assert no_propagation.statistics["propagation_matches"] == 0


def test_max_node_count_limit():
    doc = "<root><a>1</a></root>"
    assert canon.semantic_diff("xml", doc, doc).equivalent is True
    with pytest.raises(ValueError, match="Tree node count"):
        canon.semantic_diff("xml", doc, doc, max_node_count=2)
    assert canon.semantic_equivalent("xml", doc, doc, max_node_count=0) is True
    assert canon.semantic_equivalent("xml", doc, doc, max_node_count=3) is True


# -- errors --------------------------------------------------------------


def test_semantic_diff_refuses_string_and_unsupported_profiles():
    with pytest.raises(ValueError, match="string has no semantic tree"):
        canon.semantic_diff("string", "a", "a")
    with pytest.raises(ValueError, match="unsupported match profile"):
        canon.semantic_diff("json", "{}", "{}", profile="rendered")
    with pytest.raises(ValueError, match="unknown profile"):
        canon.semantic_diff("xml", "<r/>", "<r/>", profile="bogus")
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.semantic_diff("bogus", "a", "a")
    with pytest.raises(ValueError, match="unsupported match profile"):
        canon.semantic_equivalent("yaml", "a: 1\n", "a: 1\n", profile="rendered")


def test_semantic_diff_accepts_toml():
    result = canon.semantic_diff("toml", "a = 1\nb = 2\n", "a = 1\nb = 3\n")
    assert result.equivalent is False
    assert result.format == "toml"
    assert canon.semantic_equivalent("toml", "b = 2\na = 1\n", "a = 1\nb = 2\n") is True


def test_semantic_diff_argument_validation():
    with pytest.raises(TypeError):
        canon.semantic_diff("xml", 42, "<r/>")
    with pytest.raises(TypeError):
        canon.semantic_diff("xml", "<r/>", None)
    with pytest.raises(ValueError, match="UTF-8"):
        canon.semantic_diff("xml", b"<r>\xff</r>", "<r/>")
    with pytest.raises(ValueError, match="at least 0"):
        canon.semantic_diff("xml", "<r/>", "<r/>", max_node_count=-1)
