"""Tests for the structural three-way merge (moxml/canon-py#4).

``canon.merge(base, ours, theirs, format=...)`` returns a dict:
``merged`` (the merged document in the format's canonical form),
``clean`` (True when there are no conflicts) and ``conflicts`` (each a
dict with ``path``, ``reason``, ``base``, ``ours``, ``theirs``; absent
values are None and ``reason`` is ``value``, ``add_add``,
``modify_delete`` or ``sequence_overlap``).

The semantics port the canon-rs ``tests/merge.rs`` specs (canon-rs 0.1.6
has no shared ``merge`` conformance corpus section yet): mappings recurse
key by key, sequences align by LCS, identical edits merge once, and on a
conflict the best-effort document keeps ``ours`` while applying every
non-conflicting ``theirs`` change.
"""

import pytest

import canon


def merge_json(base, ours, theirs):
    return canon.merge(base, ours, theirs, format="json")


def merge_yaml(base, ours, theirs):
    return canon.merge(base, ours, theirs, format="yaml")


def assert_clean_equiv(result, format_name, expected):
    assert result["clean"] is True, result["conflicts"]
    assert result["conflicts"] == []
    merged = result["merged"]
    assert merged == canon.canonical_form(format_name, merged)
    assert canon.equivalent(format_name, merged, expected), merged


def assert_conflicts_symmetric(format_name, base, ours, theirs):
    forward = canon.merge(base, ours, theirs, format=format_name)
    reverse = canon.merge(base, theirs, ours, format=format_name)
    assert forward["clean"] == reverse["clean"]
    assert len(forward["conflicts"]) == len(reverse["conflicts"])
    for left, right in zip(forward["conflicts"], reverse["conflicts"]):
        assert left["path"] == right["path"]
        assert left["reason"] == right["reason"]
        assert left["base"] == right["base"]
        assert left["ours"] == right["theirs"]
        assert left["theirs"] == right["ours"]
    if forward["clean"]:
        assert forward["merged"] == reverse["merged"]


# -- result shape --------------------------------------------------------


def test_merge_result_keys_and_default_format():
    result = canon.merge('{"a":1}', '{"a":2}', '{"a":2}')
    assert set(result) == {"merged", "clean", "conflicts"}
    assert result["clean"] is True
    assert result["merged"] == '{"a":2}'
    assert result["conflicts"] == []


def test_merge_conflict_entry_shape():
    result = merge_json('{"a":1}', '{"a":2}', '{"a":3}')
    assert result["clean"] is False
    assert result["merged"] == '{"a":2}'
    (conflict,) = result["conflicts"]
    assert set(conflict) == {"path", "reason", "base", "ours", "theirs"}
    assert conflict == {
        "path": "/a",
        "reason": "value",
        "base": 1,
        "ours": 2,
        "theirs": 3,
    }


def test_merge_accepts_bytes_and_keywords():
    result = canon.merge(
        b'{"a":1}', b'{"a":9}', b'{"a":1,"b":8}', format="json"
    )
    assert result["clean"] is True
    assert result["merged"] == '{"a":9,"b":8}'


# -- mapping merge semantics --------------------------------------------


def test_json_non_overlapping_changes_compose():
    result = merge_json(
        '{"a":1,"b":{"c":2,"d":3},"list":[1,2,3]}',
        '{"a":10,"b":{"c":20,"d":3},"list":[1,2,3]}',
        '{"a":1,"b":{"c":2,"d":30},"list":[1,2,3,4]}',
    )
    assert result["clean"] is True
    assert result["merged"] == '{"a":10,"b":{"c":20,"d":30},"list":[1,2,3,4]}'


def test_json_identical_changes_merge_once():
    result = merge_json('{"a":1,"b":[1,2]}', '{"a":2,"b":[1,2,3]}', '{"a":2,"b":[1,2,3]}')
    assert_clean_equiv(result, "json", '{"a":2,"b":[1,2,3]}')
    # Identical deletions merge cleanly too.
    result = merge_json('{"a":1,"b":2}', '{"b":2}', '{"b":2}')
    assert_clean_equiv(result, "json", '{"b":2}')


def test_json_key_added_and_deleted_by_one_side():
    assert_clean_equiv(
        merge_json('{"a":1}', '{"a":1,"b":2}', '{"a":1}'), "json", '{"a":1,"b":2}'
    )
    assert_clean_equiv(
        merge_json('{"a":1,"b":2}', '{"a":1}', '{"a":1,"b":2}'), "json", '{"a":1}'
    )
    # Deletion by theirs, ours unchanged: deletion accepted.
    assert_clean_equiv(
        merge_json('{"a":1,"b":2}', '{"a":1,"b":2}', '{"a":1}'), "json", '{"a":1}'
    )
    # Deletion by both sides.
    assert_clean_equiv(
        merge_json('{"a":1,"b":2}', '{"a":1}', '{"a":1}'), "json", '{"a":1}'
    )


def test_json_add_add_conflict_and_identical_add():
    result = merge_json("{}", '{"x":1}', '{"x":2}')
    assert result["clean"] is False
    assert result["merged"] == '{"x":1}'
    (conflict,) = result["conflicts"]
    assert conflict == {
        "path": "/x",
        "reason": "add_add",
        "base": None,
        "ours": 1,
        "theirs": 2,
    }
    assert_conflicts_symmetric("json", "{}", '{"x":1}', '{"x":2}')

    # The same key added with canonically equal values is not a conflict.
    assert_clean_equiv(
        merge_json("{}", '{"x":{"a":1}}', '{ "x" : { "a" : 1 } }'),
        "json",
        '{"x":{"a":1}}',
    )


def test_json_modify_delete_conflict_both_directions():
    result = merge_json('{"a":1}', '{"a":2}', "{}")
    assert result["clean"] is False
    assert result["merged"] == '{"a":2}'
    (conflict,) = result["conflicts"]
    assert conflict == {
        "path": "/a",
        "reason": "modify_delete",
        "base": 1,
        "ours": 2,
        "theirs": None,
    }
    assert_conflicts_symmetric("json", '{"a":1}', '{"a":2}', "{}")

    result = merge_json('{"a":1}', "{}", '{"a":2}')
    assert result["clean"] is False
    assert result["merged"] == "{}"
    (conflict,) = result["conflicts"]
    assert conflict == {
        "path": "/a",
        "reason": "modify_delete",
        "base": 1,
        "ours": None,
        "theirs": 2,
    }


def test_json_root_scalar_and_type_conflicts():
    result = merge_json("1", "2", "3")
    assert result["clean"] is False
    assert result["merged"] == "2"
    assert result["conflicts"] == [
        {"path": "", "reason": "value", "base": 1, "ours": 2, "theirs": 3}
    ]
    assert_conflicts_symmetric("json", "1", "2", "3")

    result = merge_json('{"a":1}', "[1]", '{"a":2}')
    assert result["clean"] is False
    assert result["conflicts"][0]["path"] == ""
    assert result["conflicts"][0]["reason"] == "value"
    assert result["merged"] == "[1]"

    # One side replacing the root applies cleanly.
    assert_clean_equiv(merge_json('{"a":1}', "[1]", '{"a":1}'), "json", "[1]")


def test_json_conflict_paths_escape_pointer_tokens():
    result = merge_json(
        '{"a/b":1,"m~n":2}', '{"a/b":10,"m~n":20}', '{"a/b":11,"m~n":21}'
    )
    assert result["clean"] is False
    assert [c["path"] for c in result["conflicts"]] == ["/a~1b", "/m~0n"]
    assert result["merged"] == '{"a/b":10,"m~n":20}'


def test_json_formatting_and_key_order_are_not_changes():
    result = merge_json(
        '{"a":1,"b":{"x":2,"y":3}}',
        '{\n  "b" : {\n    "y": 3,\n    "x": 2\n  },\n  "a": 1\n}',
        '{"a":1,"b":{"x":2,"y":4}}',
    )
    assert_clean_equiv(result, "json", '{"a":1,"b":{"x":2,"y":4}}')
    # Escaped-but-equal strings are the same data.
    assert_clean_equiv(merge_json('{"a":1}', '{"\\u0061":1}', '{"a":2}'), "json", '{"a":2}')


def test_json_conflicts_are_ordered_by_pointer():
    result = merge_json(
        '{"z":1,"a":1,"m":{"q":1,"b":1}}',
        '{"z":2,"a":2,"m":{"q":2,"b":2}}',
        '{"z":3,"a":3,"m":{"q":3,"b":3}}',
    )
    assert result["clean"] is False
    assert [c["path"] for c in result["conflicts"]] == ["/a", "/m/b", "/m/q", "/z"]
    assert all(c["reason"] == "value" for c in result["conflicts"])
    assert result["merged"] == canon.canonical_form("json", '{"z":2,"a":2,"m":{"q":2,"b":2}}')


# -- sequence merge semantics -------------------------------------------


def test_json_sequence_positional_changes_compose():
    assert_clean_equiv(merge_json("[1,2,3]", "[10,2,3]", "[1,2,30]"), "json", "[10,2,30]")
    assert_clean_equiv(
        merge_json("[1,2,3]", "[1,9,2,3]", "[1,2,3,8]"), "json", "[1,9,2,3,8]"
    )
    assert_clean_equiv(
        merge_json("[1,2,3,4,5]", "[1,2,30,4,5]", "[1,2,3,40,5,6]"),
        "json",
        "[1,2,30,40,5,6]",
    )


def test_json_sequence_deletions_of_distinct_elements_compose():
    assert_clean_equiv(merge_json("[1,2,3]", "[2,3]", "[1,3]"), "json", "[3]")


def test_json_sequence_identical_edits_merge_once():
    assert_clean_equiv(merge_json("[1,2]", "[1,9,2]", "[1,9,2]"), "json", "[1,9,2]")
    assert_clean_equiv(merge_json("[1,2,3]", "[1,3]", "[1,3]"), "json", "[1,3]")


def test_json_sequence_insert_vs_modify_rules():
    # An insertion at the boundary of a modified element composes.
    assert_clean_equiv(merge_json("[1,2,3]", "[9,1,2,3]", "[10,2,3]"), "json", "[9,10,2,3]")

    # An insertion strictly inside a replaced range conflicts, reported
    # at the sequence pointer with the conflicting slices.
    result = merge_json("[1,2,3]", "[1,9,2,3]", "[10,3]")
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "",
            "reason": "sequence_overlap",
            "base": [1, 2],
            "ours": [1, 9, 2],
            "theirs": [10],
        }
    ]
    assert result["merged"] == "[1,9,2,3]"
    assert_conflicts_symmetric("json", "[1,2,3]", "[1,9,2,3]", "[10,3]")


def test_json_sequence_conflicting_insertions_at_same_position():
    result = merge_json("[1,2]", "[1,9,2]", "[1,8,2]")
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "",
            "reason": "sequence_overlap",
            "base": [],
            "ours": [9],
            "theirs": [8],
        }
    ]
    assert result["merged"] == "[1,9,2]"
    assert_conflicts_symmetric("json", "[1,2]", "[1,9,2]", "[1,8,2]")


def test_json_sequence_delete_vs_modify_conflicts():
    result = merge_json("[1,2]", "[2]", "[10,2]")
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "",
            "reason": "sequence_overlap",
            "base": [1],
            "ours": [],
            "theirs": [10],
        }
    ]
    assert result["merged"] == "[2]"


def test_json_sequence_element_conflicts_are_reported_at_element_paths():
    result = merge_json('{"list":[1,2]}', '{"list":[10,2]}', '{"list":[11,2]}')
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "/list/0",
            "reason": "value",
            "base": 1,
            "ours": 10,
            "theirs": 11,
        }
    ]
    assert result["merged"] == '{"list":[10,2]}'
    assert_conflicts_symmetric(
        "json", '{"list":[1,2]}', '{"list":[10,2]}', '{"list":[11,2]}'
    )


def test_json_sequence_objects_merge_structurally():
    base = '[{"id":1,"name":"a","note":"x"}]'
    ours = '[{"id":1,"name":"a2","note":"x"}]'
    theirs = '[{"id":1,"name":"a","note":"y"}]'
    result = merge_json(base, ours, theirs)
    assert_clean_equiv(result, "json", '[{"id":1,"name":"a2","note":"y"}]')

    ours = '[{"id":1,"name":"b","note":"x"}]'
    theirs = '[{"id":1,"name":"c","note":"x"}]'
    result = merge_json(base, ours, theirs)
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "/0/name",
            "reason": "value",
            "base": "a",
            "ours": "b",
            "theirs": "c",
        }
    ]
    assert result["merged"] == canon.canonical_form("json", ours)
    assert_conflicts_symmetric("json", base, ours, theirs)


def test_json_sequence_lcs_handles_duplicate_values():
    assert_clean_equiv(
        merge_json('["a","b","a"]', '["a","x","b","a"]', '["a","b","a","y"]'),
        "json",
        '["a","x","b","a","y"]',
    )


def test_json_sequence_region_conflict_paths_address_the_sequence():
    result = merge_json('{"list":[1,2]}', '{"list":[1]}', '{"list":[1,9]}')
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "/list",
            "reason": "sequence_overlap",
            "base": [2],
            "ours": [],
            "theirs": [9],
        }
    ]
    assert result["merged"] == '{"list":[1]}'
    assert_conflicts_symmetric("json", '{"list":[1,2]}', '{"list":[1]}', '{"list":[1,9]}')

    # Conflicting insertions at the end of the same array.
    result = merge_json('{"list":[1,2]}', '{"list":[1,2,3]}', '{"list":[1,2,4]}')
    assert result["clean"] is False
    assert result["conflicts"] == [
        {
            "path": "/list",
            "reason": "sequence_overlap",
            "base": [],
            "ours": [3],
            "theirs": [4],
        }
    ]
    assert result["merged"] == '{"list":[1,2,3]}'


def test_json_sequence_multiple_region_conflicts_keep_base_order():
    base = '["a","b","c","d","e","f","g"]'
    ours = '["a","b","C1","C2","d","e","F1","F2","g"]'
    theirs = '["a","b","T1","d","e","T2","T3","T4","g"]'
    result = merge_json(base, ours, theirs)
    assert result["clean"] is False
    assert len(result["conflicts"]) == 2
    assert all(
        c["path"] == "" and c["reason"] == "sequence_overlap"
        for c in result["conflicts"]
    )
    assert result["conflicts"][0]["base"] == ["c"]
    assert result["conflicts"][1]["base"] == ["f"]
    assert result["merged"] == '["a","b","C1","C2","d","e","F1","F2","g"]'
    assert_conflicts_symmetric("json", base, ours, theirs)


# -- YAML ---------------------------------------------------------------


def test_yaml_non_overlapping_changes_compose():
    result = merge_yaml("a: 1\nb:\n  c: 2\n  d: 3\n", "a: 10\nb:\n  c: 20\n  d: 3\n", "a: 1\nb:\n  c: 2\n  d: 30\n")
    assert_clean_equiv(result, "yaml", "a: 10\nb:\n  c: 20\n  d: 30\n")
    assert result["merged"] == "---\na: 10\nb:\n  c: 20\n  d: 30\n"


def test_yaml_formatting_comments_and_key_order_are_not_changes():
    result = merge_yaml("a: 1\nb: 2\n", "# reordered and commented\nb: 2\na: 1\n", "a: 1\nb: 3\n")
    assert_clean_equiv(result, "yaml", "a: 1\nb: 3\n")
    assert result["merged"] == "---\na: 1\nb: 3\n"


def test_yaml_value_conflict_shape():
    result = merge_yaml("a: 1\n", "a: 2\n", "a: 3\n")
    assert result["clean"] is False
    assert result["merged"] == "---\na: 2\n"
    assert result["conflicts"] == [
        {"path": "/a", "reason": "value", "base": 1, "ours": 2, "theirs": 3}
    ]
    assert_conflicts_symmetric("yaml", "a: 1\n", "a: 2\n", "a: 3\n")


def test_yaml_non_string_keys_merge_by_key_identity():
    result = merge_yaml("1: a\ntwo: b\n", "1: x\ntwo: b\n", "1: a\ntwo: y\n")
    assert_clean_equiv(result, "yaml", "1: x\ntwo: y\n")

    result = merge_yaml("1: a\n", "1: x\n", "1: y\n")
    assert result["clean"] is False
    assert result["conflicts"][0]["path"] == "/1"
    assert result["conflicts"][0]["reason"] == "value"


def test_yaml_int_and_float_stay_distinct_values():
    result = merge_yaml("a: 1\n", "a: 1.0\n", "a: 1\n")
    assert result["clean"] is True
    assert result["merged"] == canon.canonical_form("yaml", "a: 1.0\n")
    assert result["merged"] != canon.canonical_form("yaml", "a: 1\n")


def test_conflict_values_convert_to_python_objects():
    # A mapping/sequence conflict value arrives as plain Python data.
    result = merge_json('{"a":{"x":1}}', '{"a":{"x":2}}', '{"a":{"x":3}}')
    assert result["conflicts"] == [
        {
            "path": "/a/x",
            "reason": "value",
            "base": 1,
            "ours": 2,
            "theirs": 3,
        }
    ]
    result = merge_json('{"a":[1,2]}', '{"a":[1,9,2]}', '{"a":[1,8,2]}')
    assert result["conflicts"][0]["base"] == []
    assert result["conflicts"][0]["ours"] == [9]


# -- formats and errors --------------------------------------------------


def test_unsupported_merge_formats_are_refused():
    # canon-rs 0.1.13 merges JSON, YAML, TOML, XML and HTML; the
    # comparison-only string format is still refused by the merge lane.
    with pytest.raises(ValueError, match="Unsupported merge format"):
        canon.merge("a", "b", "c", format="string")


def test_xml_merge_is_exposed_with_canon_rs_0_1_13():
    result = canon.merge(
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>10</a><b>2</b></doc>",
        "<doc><a>1</a><b>20</b></doc>",
        format="xml",
    )
    assert result["clean"] is True
    assert result["conflicts"] == []
    assert "<a>10</a><b>20</b>" in result["merged"]


def test_xml_merge_conflict_shapes_and_selector_paths():
    result = canon.merge(
        '<doc><a x="1">old</a></doc>',
        '<doc><a x="2">old</a></doc>',
        '<doc><a x="3">old</a></doc>',
        format="xml",
    )
    assert result["clean"] is False
    assert result["merged"] == canon.canonical_form(
        "xml", '<doc><a x="2">old</a></doc>'
    )
    assert result["conflicts"] == [
        {
            "path": "doc/a/@x",
            "reason": "value",
            "base": "1",
            "ours": "2",
            "theirs": "3",
        }
    ]
    assert_conflicts_symmetric(
        "xml",
        '<doc><a x="1">old</a></doc>',
        '<doc><a x="2">old</a></doc>',
        '<doc><a x="3">old</a></doc>',
    )

    text = canon.merge(
        "<doc><a>old</a></doc>",
        "<doc><a>ours</a></doc>",
        "<doc><a>theirs</a></doc>",
        format="xml",
    )
    assert text["conflicts"] == [
        {
            "path": "doc/a/text()[1]",
            "reason": "value",
            "base": "old",
            "ours": "ours",
            "theirs": "theirs",
        }
    ]
    assert text["merged"] == canon.canonical_form("xml", "<doc><a>ours</a></doc>")


def test_xml_identity_alignment_and_identity_attribute_option():
    base = '<doc><item xml:id="a">1</item><item xml:id="b">2</item><item xml:id="c">3</item></doc>'
    ours = '<doc><item xml:id="c">3</item><item xml:id="a">1</item><item xml:id="b">2</item></doc>'
    theirs = '<doc><item xml:id="a">10</item><item xml:id="b">2</item><item xml:id="c">3</item></doc>'
    result = canon.merge(base, ours, theirs, format="xml")
    assert result["clean"] is True, result["conflicts"]
    assert result["merged"] == canon.canonical_form(
        "xml",
        '<doc><item xml:id="c">3</item><item xml:id="a">10</item><item xml:id="b">2</item></doc>',
    )

    # Without the option, `id` is an ordinary XML attribute (the default
    # key is `xml:id`), so a move and an edit overlap.
    base = '<doc><item id="a">1</item><item id="b">2</item></doc>'
    ours = '<doc><item id="b">2</item><item id="a">1</item></doc>'
    theirs = '<doc><item id="a">10</item><item id="b">2</item></doc>'
    default = canon.merge(base, ours, theirs, format="xml")
    assert default["clean"] is False
    keyed = canon.merge(base, ours, theirs, format="xml", identity_attribute="id")
    assert keyed["clean"] is True, keyed["conflicts"]
    assert keyed["merged"] == canon.canonical_form(
        "xml", '<doc><item id="b">2</item><item id="a">10</item></doc>'
    )

    # Clark notation selects a namespaced attribute; `""` disables identity
    # alignment.
    base = '<doc xmlns:x="urn:id"><item x:key="a">1</item><item x:key="b">2</item></doc>'
    ours = '<doc xmlns:x="urn:id"><item x:key="b">2</item><item x:key="a">1</item></doc>'
    theirs = '<doc xmlns:x="urn:id"><item x:key="a">10</item><item x:key="b">2</item></doc>'
    clark = canon.merge(
        base, ours, theirs, format="xml", identity_attribute="{urn:id}key"
    )
    assert clark["clean"] is True, clark["conflicts"]
    assert clark["merged"] == canon.canonical_form(
        "xml",
        '<doc xmlns:x="urn:id"><item x:key="b">2</item><item x:key="a">10</item></doc>',
    )
    disabled = canon.merge(
        '<doc><item xml:id="a">1</item><item xml:id="b">2</item></doc>',
        '<doc><item xml:id="b">2</item><item xml:id="a">1</item></doc>',
        '<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>',
        format="xml",
        identity_attribute="",
    )
    assert disabled["clean"] is False


def test_html_merge_by_id_alignment_and_conflict_selector():
    result = canon.merge(
        '<div><p id="a">one</p><p id="b">two</p></div>',
        '<div><p id="a" class="lead">one</p><p id="b">two</p></div>',
        '<div><p id="a">one</p><p id="b">TWO</p></div>',
        format="html",
    )
    assert result["clean"] is True, result["conflicts"]
    assert result["merged"] == canon.canonical_form(
        "html",
        '<div><p id="a" class="lead">one</p><p id="b">TWO</p></div>',
    )

    conflict = canon.merge(
        '<p id="a">one</p>', '<p id="a">ours</p>', '<p id="a">theirs</p>',
        format="html",
    )
    assert conflict["clean"] is False
    assert conflict["conflicts"] == [
        {
            "path": "html/body/p/text()[1]",
            "reason": "value",
            "base": "one",
            "ours": "ours",
            "theirs": "theirs",
        }
    ]
    assert conflict["merged"] == canon.canonical_form(
        "html", '<p id="a">ours</p>'
    )

    add_add = canon.merge(
        '<p id="a">x</p>',
        '<p id="a" class="ours">x</p>',
        '<p id="a" class="theirs">x</p>',
        format="html",
    )
    assert add_add["conflicts"] == [
        {
            "path": "html/body/p/@class",
            "reason": "add_add",
            "base": None,
            "ours": "ours",
            "theirs": "theirs",
        }
    ]


def test_html4_and_html5_merge_too():
    for format_name in ("html", "html4", "html5"):
        result = canon.merge(
            '<div><p id="a">one</p></div>',
            '<div><p id="a" class="x">one</p></div>',
            '<div><p id="a">ONE</p></div>',
            format=format_name,
        )
        assert result["clean"] is True, (format_name, result["conflicts"])
        assert result["merged"] == canon.canonical_form(
            "html", '<div><p id="a" class="x">ONE</p></div>'
        ), format_name


def test_malformed_markup_merge_raises_value_error():
    with pytest.raises(ValueError, match="XML parse error"):
        canon.merge("<doc>", "<doc/>", "<doc/>", format="xml")
    with pytest.raises(TypeError):
        canon.merge("<div/>", "<div/>", "<div/>", format="html", identity_attribute=42)


def test_malformed_inputs_raise_value_errors():
    with pytest.raises(ValueError):
        merge_json("{", "{}", "{}")
    with pytest.raises(ValueError):
        merge_json("{}", "[]]", "{}")
    with pytest.raises(ValueError):
        merge_yaml("a: [1, 2\n", "a: 1\n", "a: 1\n")
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.merge("{}", "{}", "{}", format="bogus")


def test_yaml_colliding_pointer_spelling_is_unrepresentable():
    with pytest.raises(ValueError, match="pointer spelling"):
        merge_yaml("1: a\n\"1\": b\n", "1: x\n\"1\": b\n", "x: 1\n")


def test_merge_argument_types_are_validated():
    with pytest.raises(TypeError):
        canon.merge(1, "{}", "{}")
    with pytest.raises(ValueError, match="UTF-8"):
        canon.merge(b"\xff", "{}", "{}")
