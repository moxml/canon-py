"""Tests for per-dimension diff options and custom profiles (moxml/canon-py#4).

``canon.diff`` and ``canon.equivalent`` carry the canon-rs ``CompareOptions``
surface: a preset ``profile`` or a ``canon.ProfileDefinition``, plus a
``match`` mapping of per-dimension options merged over the resolved profile
(Ruby Canon's ``match:`` hash). The option names mirror canon-rs
``XmlMatchOptions`` (XML/HTML) and ``JsonMatchOptions`` / ``YamlMatchOptions``
(JSON/YAML). These tests pin every dimension against the profile defaults,
the merge precedence (explicit ``match`` over the preset profile over the
format defaults), ``diff`` / ``equivalent`` agreement, symmetry, the custom
profile definitions and the refusal surface.
"""

import pytest

import canon


# -- XML dimensions -----------------------------------------------------

XML_COMMENTS = ("<root><!-- a --><x/></root>", "<root><!-- b --><x/></root>")
XML_TEXT = ("<root><a> hello   world </a></root>", "<root><a>hello world</a></root>")
XML_ATTRIBUTE_VALUES = ('<root><a k="x  y"/></root>', '<root><a k="x y"/></root>')
XML_ATTRIBUTE_ORDER = ('<r k="1" j="2"/>', '<r j="2" k="1"/>')
XML_ELEMENT_POSITION = ("<root><a/><b/></root>", "<root><b/><a/></root>")
XML_NAMESPACE_PREFIX = (
    '<a:r xmlns:a="urn:x"><a:c/></a:r>',
    '<b:r xmlns:b="urn:x"><b:c/></b:r>',
)
XML_CANONICALIZE_FIRST = ("<root><!-- a --><x/></root>", "<root><x/></root>")


def test_match_comments_ignore_and_strict():
    a, b = XML_COMMENTS
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"comments": "ignore"}) is True
    result = canon.diff("xml", a, b, match={"comments": "ignore"})
    assert result.equivalent is True
    assert result.normative_differences() == []
    # The ignored comment difference is still reported as informative.
    assert [(d.dimension, d.normative) for d in result.differences] == [
        ("comments", False)
    ]
    # The `rendered` profile ignores comments by default; `match` overrides it.
    assert canon.equivalent("xml", a, b, profile="rendered") is True
    assert canon.equivalent(
        "xml", a, b, profile="rendered", match={"comments": "strict"}
    ) is False
    assert canon.equivalent("xml", a, b, match={"comments": "strict"}) is False


def test_match_text_content_normalize_and_strict():
    a, b = XML_TEXT
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"text_content": "normalize"}) is True
    # `rendered` normalizes text; `match` overrides it back to strict.
    assert canon.equivalent("xml", a, b, profile="rendered") is True
    assert canon.equivalent(
        "xml", a, b, profile="rendered", match={"text_content": "strict"}
    ) is False
    result = canon.diff("xml", a, b, match={"text_content": "strict"})
    assert result.equivalent is False
    assert [(d.dimension, d.normative) for d in result.differences] == [
        ("text_content", True)
    ]


def test_match_attribute_values_normalize_and_strict():
    a, b = XML_ATTRIBUTE_VALUES
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"attribute_values": "normalize"}) is True
    # `spec_friendly` normalizes attribute values; `match` overrides it.
    assert canon.equivalent("xml", a, b, profile="spec_friendly") is True
    assert canon.equivalent(
        "xml", a, b, profile="spec_friendly", match={"attribute_values": "strict"}
    ) is False
    result = canon.diff("xml", a, b, match={"attribute_values": "strict"})
    assert result.equivalent is False
    assert [(d.dimension, d.normative) for d in result.differences] == [
        ("attribute_values", True)
    ]


def test_match_attribute_order_strict_and_ignore():
    a, b = XML_ATTRIBUTE_ORDER
    # XML's default profile ignores attribute order.
    assert canon.equivalent("xml", a, b) is True
    assert canon.equivalent("xml", a, b, match={"attribute_order": "strict"}) is False
    result = canon.diff("xml", a, b, match={"attribute_order": "strict"})
    assert result.equivalent is False
    assert "attribute_order" in {d.dimension for d in result.differences}
    # `strict` makes attribute order significant; `match` overrides it.
    assert canon.equivalent("xml", a, b, profile="strict") is False
    assert canon.equivalent(
        "xml", a, b, profile="strict", match={"attribute_order": "ignore"}
    ) is True


def test_match_element_position_ignore_and_strict():
    a, b = XML_ELEMENT_POSITION
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"element_position": "ignore"}) is True
    assert canon.equivalent("xml", a, b, profile="spec_friendly") is True
    assert canon.equivalent(
        "xml", a, b, profile="spec_friendly", match={"element_position": "strict"}
    ) is False
    result = canon.diff("xml", a, b, match={"element_position": "strict"})
    assert "element_position" in {d.dimension for d in result.differences}


def test_match_namespace_prefix_ignore_and_significant():
    a, b = XML_NAMESPACE_PREFIX
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"namespace_prefix": "ignore"}) is True
    # `spec_friendly` ignores prefix spelling; `match` overrides it.
    assert canon.equivalent("xml", a, b, profile="spec_friendly") is True
    assert canon.equivalent(
        "xml", a, b, profile="spec_friendly", match={"namespace_prefix": "significant"}
    ) is False
    result = canon.diff("xml", a, b, match={"namespace_prefix": "significant"})
    assert "namespace_declarations" in {d.dimension for d in result.differences}


def test_match_canonicalize_first():
    a, b = XML_CANONICALIZE_FIRST
    # The default profile compares comments strictly; C14N strips them first.
    assert canon.equivalent("xml", a, b) is False
    assert canon.equivalent("xml", a, b, match={"canonicalize_first": True}) is True
    assert (
        canon.diff("xml", a, b, match={"canonicalize_first": True}).equivalent is True
    )
    assert (
        canon.diff("xml", a, b, match={"canonicalize_first": False}).equivalent is False
    )
    # The `content_only` profile canonicalizes first by default (when
    # canonicalized, the comment is gone and there is no difference at
    # all); `match` overrides it back, so the ignored comment surfaces as
    # an informative difference.
    plain = canon.diff("xml", a, b, profile="content_only")
    assert plain.equivalent is True
    assert plain.differences == []
    overridden = canon.diff(
        "xml", a, b, profile="content_only", match={"canonicalize_first": False}
    )
    assert overridden.equivalent is True
    assert [(d.dimension, d.normative) for d in overridden.differences] == [
        ("comments", False)
    ]


# -- HTML dimensions ----------------------------------------------------


def test_html_match_comments_strict_overrides_html_default():
    a = "<div><!-- a --><p>x</p></div>"
    b = "<div><!-- b --><p>x</p></div>"
    assert canon.equivalent("html", a, b) is True
    assert canon.equivalent("html", a, b, match={"comments": "strict"}) is False
    result = canon.diff("html", a, b, match={"comments": "strict"})
    assert result.equivalent is False
    assert "comments" in {d.dimension for d in result.differences}


def test_html_match_text_content_strict_overrides_html_default():
    a = "<div><p>  a   b  </p></div>"
    b = "<div><p>a b</p></div>"
    assert canon.equivalent("html", a, b) is True
    assert canon.equivalent("html", a, b, match={"text_content": "strict"}) is False


def test_html_match_keeps_html_defaults_for_unmentioned_dimensions():
    # An override must start from HTML's default profile (normalized text,
    # ignored element position and comments), not XML's default profile.
    whitespace = ("<div><p>  a   b  </p></div>", "<div><p>a b</p></div>")
    comments = ("<div><!-- a --><p>x</p></div>", "<div><!-- b --><p>x</p></div>")
    assert canon.equivalent(
        "html", *whitespace, match={"attribute_order": "strict"}
    ) is True
    assert canon.equivalent(
        "html", *comments, match={"attribute_order": "strict"}
    ) is True
    # The explicit override still applies on top of the HTML defaults.
    assert canon.equivalent(
        "html", *whitespace, match={"text_content": "strict"}
    ) is False


# -- JSON dimensions ----------------------------------------------------


JSON_KEY_ORDER = ('{"a":1,"b":2}', '{"b":2,"a":1}')


def test_json_key_order_strict_and_ignore():
    a, b = JSON_KEY_ORDER
    # JSON's default profile ignores key order.
    assert canon.equivalent("json", a, b) is True
    assert canon.equivalent("json", a, b, match={"key_order": "strict"}) is False
    result = canon.diff("json", a, b, match={"key_order": "strict"})
    assert result.equivalent is False
    (difference,) = result.differences
    assert difference.dimension == "key_order"
    assert difference.code == "unequal_hash_key_order"
    assert difference.normative is True
    # `strict` makes key order significant; `match` overrides it.
    assert canon.equivalent("json", a, b, profile="strict") is False
    assert canon.equivalent(
        "json", a, b, profile="strict", match={"key_order": "ignore"}
    ) is True


# -- YAML dimensions ----------------------------------------------------


YAML_KEY_ORDER = ("a: 1\nb: 2\n", "b: 2\na: 1\n")


def test_yaml_key_order_strict_and_ignore():
    a, b = YAML_KEY_ORDER
    assert canon.equivalent("yaml", a, b) is True
    assert canon.equivalent("yaml", a, b, match={"key_order": "strict"}) is False
    result = canon.diff("yaml", a, b, match={"key_order": "strict"})
    assert result.equivalent is False
    assert [(d.dimension, d.code) for d in result.differences] == [
        ("key_order", "unequal_hash_key_order")
    ]
    assert canon.equivalent("yaml", a, b, profile="strict") is False
    assert canon.equivalent(
        "yaml", a, b, profile="strict", match={"key_order": "ignore"}
    ) is True


# -- diff / equivalent agreement and symmetry ---------------------------


CASES = [
    ("xml", *XML_COMMENTS, "default", {"comments": "ignore"}, True),
    ("xml", *XML_COMMENTS, "default", {"comments": "strict"}, False),
    ("xml", *XML_TEXT, "default", {"text_content": "normalize"}, True),
    ("xml", *XML_TEXT, "rendered", {"text_content": "strict"}, False),
    ("xml", *XML_ATTRIBUTE_VALUES, "default", {"attribute_values": "normalize"}, True),
    ("xml", *XML_ATTRIBUTE_VALUES, "spec_friendly", {"attribute_values": "strict"}, False),
    ("xml", *XML_ATTRIBUTE_ORDER, "default", {"attribute_order": "strict"}, False),
    ("xml", *XML_ATTRIBUTE_ORDER, "strict", {"attribute_order": "ignore"}, True),
    ("xml", *XML_ELEMENT_POSITION, "default", {"element_position": "ignore"}, True),
    ("xml", *XML_ELEMENT_POSITION, "spec_friendly", {"element_position": "strict"}, False),
    ("xml", *XML_NAMESPACE_PREFIX, "default", {"namespace_prefix": "ignore"}, True),
    (
        "xml",
        *XML_NAMESPACE_PREFIX,
        "spec_friendly",
        {"namespace_prefix": "significant"},
        False,
    ),
    ("xml", *XML_CANONICALIZE_FIRST, "default", {"canonicalize_first": True}, True),
    (
        "xml",
        *XML_CANONICALIZE_FIRST,
        "content_only",
        {"canonicalize_first": False},
        True,
    ),
    (
        "html",
        "<div><!-- a --><p>x</p></div>",
        "<div><!-- b --><p>x</p></div>",
        "default",
        {"comments": "strict"},
        False,
    ),
    (
        "html",
        "<div><p>  a   b  </p></div>",
        "<div><p>a b</p></div>",
        "default",
        {"text_content": "strict"},
        False,
    ),
    (
        "html",
        "<div><p>  a   b  </p></div>",
        "<div><p>a b</p></div>",
        "default",
        {"attribute_order": "strict"},
        True,
    ),
    ("json", *JSON_KEY_ORDER, "default", {"key_order": "strict"}, False),
    ("json", *JSON_KEY_ORDER, "strict", {"key_order": "ignore"}, True),
    ("json", *JSON_KEY_ORDER, "default", None, True),
    ("yaml", *YAML_KEY_ORDER, "default", {"key_order": "strict"}, False),
    ("yaml", *YAML_KEY_ORDER, "strict", {"key_order": "ignore"}, True),
    ("yaml", *YAML_KEY_ORDER, "default", None, True),
]


@pytest.mark.parametrize(
    "format_name, first, second, profile, match, expected",
    CASES,
    ids=[
        f"{case[0]}-{case[3]}-{'-'.join(sorted(case[4])) if case[4] else 'no-match'}-{case[5]}"
        for case in CASES
    ],
)
def test_diff_and_equivalent_agree_and_are_symmetric(
    format_name, first, second, profile, match, expected
):
    assert (
        canon.equivalent(format_name, first, second, profile=profile, match=match)
        is expected
    )
    assert (
        canon.equivalent(format_name, second, first, profile=profile, match=match)
        is expected
    )
    forward = canon.diff(format_name, first, second, profile=profile, match=match)
    backward = canon.diff(format_name, second, first, profile=profile, match=match)
    assert forward.equivalent is expected
    assert backward.equivalent is expected
    assert forward.format == format_name
    assert forward.profile == profile
    assert forward.profile_definition is None
    if expected:
        # Ignored dimensions may still surface as informative differences.
        assert forward.normative_differences() == []
        assert backward.normative_differences() == []
        assert all(not d.normative for d in forward.differences)
    else:
        assert any(d.normative for d in forward.differences)
        assert any(d.normative for d in backward.differences)
    assert sorted(d.dimension for d in forward.differences) == sorted(
        d.dimension for d in backward.differences
    )


def test_match_merges_over_the_profile_and_reports_the_profile():
    a, b = XML_COMMENTS
    result = canon.diff("xml", a, b, profile="rendered", match={"attribute_order": "strict"})
    assert result.profile == "rendered"
    assert result.profile_definition is None
    # The unmentioned dimension keeps the profile's behavior (comments ignored).
    assert result.equivalent is True


def test_empty_match_equals_the_profile_default():
    for format_name, a, b, profile in (
        ("xml", *XML_COMMENTS, "default"),
        ("xml", *XML_TEXT, "rendered"),
        ("html", "<div><!-- a --><p>x</p></div>", "<div><p>x</p></div>", "default"),
        ("json", *JSON_KEY_ORDER, "default"),
        ("json", *JSON_KEY_ORDER, "strict"),
        ("yaml", *YAML_KEY_ORDER, "default"),
        ("yaml", *YAML_KEY_ORDER, "strict"),
    ):
        plain = canon.diff(format_name, a, b, profile=profile).to_dict()
        empty = canon.diff(format_name, a, b, profile=profile, match={}).to_dict()
        assert empty == plain, (format_name, profile)


def test_match_accepts_bytes_documents():
    a, b = XML_COMMENTS
    assert (
        canon.equivalent(
            "xml", a.encode("utf-8"), b.encode("utf-8"), match={"comments": "ignore"}
        )
        is True
    )
    assert (
        canon.diff("xml", a.encode(), b.encode(), match={"comments": "ignore"}).equivalent
        is True
    )


# -- refusals -----------------------------------------------------------


def test_unknown_match_option_per_format():
    with pytest.raises(ValueError, match="unknown match option 'bogus'"):
        canon.equivalent("xml", "<r/>", "<r/>", match={"bogus": "ignore"})
    with pytest.raises(ValueError, match="unknown match option 'key_order'"):
        canon.diff("xml", "<r/>", "<r/>", match={"key_order": "strict"})
    with pytest.raises(ValueError, match="unknown match option 'comments'"):
        canon.diff("json", "{}", "{}", match={"comments": "ignore"})
    with pytest.raises(ValueError, match="unknown match option 'text_content'"):
        canon.equivalent("yaml", "a: 1\n", "a: 1\n", match={"text_content": "strict"})


def test_invalid_match_value():
    with pytest.raises(ValueError, match="invalid value 'maybe' for match option 'comments'"):
        canon.diff("xml", "<r/>", "<r/>", match={"comments": "maybe"})
    with pytest.raises(
        ValueError, match="invalid value 'always' for match option 'key_order'"
    ):
        canon.equivalent("json", "{}", "{}", match={"key_order": "always"})
    with pytest.raises(ValueError, match="significant or ignore"):
        canon.diff("xml", "<r/>", "<r/>", match={"namespace_prefix": "strict"})


def test_match_value_types_are_validated():
    with pytest.raises(TypeError):
        canon.diff("xml", "<r/>", "<r/>", match={"comments": 1})
    with pytest.raises(TypeError):
        canon.equivalent("json", "{}", "{}", match={"key_order": True})
    with pytest.raises(TypeError, match="canonicalize_first"):
        canon.diff("xml", "<r/>", "<r/>", match={"canonicalize_first": "yes"})
    with pytest.raises(TypeError):
        canon.equivalent("xml", "<r/>", "<r/>", match={"comments": "ignore"}, profile=42)
    with pytest.raises(TypeError):
        canon.diff("xml", "<r/>", "<r/>", match=["comments"])


def test_match_is_refused_for_string_and_for_unsupported_profiles():
    with pytest.raises(ValueError, match="string"):
        canon.equivalent("string", "a", "a", match={"comments": "ignore"})
    with pytest.raises(ValueError):
        canon.diff("json", "{}", "{}", profile="rendered", match={"key_order": "strict"})
    with pytest.raises(ValueError):
        canon.equivalent("yaml", "a: 1\n", "a: 1\n", profile="html4", match={"key_order": "strict"})


# -- custom profile definitions -----------------------------------------


XML_DEFAULT_OPTIONS = {
    "text_content": "strict",
    "attribute_values": "strict",
    "attribute_order": "ignore",
    "element_position": "strict",
    "comments": "strict",
    "namespace_prefix": "significant",
    "canonicalize_first": False,
}


def test_profile_definition_xml():
    a, b = XML_COMMENTS
    definition = canon.ProfileDefinition(
        "lenient", format="xml", match={"comments": "ignore"}
    )
    assert definition.name == "lenient"
    assert definition.format == "xml"
    assert definition.options == {**XML_DEFAULT_OPTIONS, "comments": "ignore"}
    assert "lenient" in repr(definition)
    assert "xml" in repr(definition)
    assert definition.to_dict() == {
        "name": "lenient",
        "format": "xml",
        "options": definition.options,
    }
    # The definition's own methods.
    assert definition.equivalent("xml", a, b) is True
    direct = definition.diff("xml", a, b)
    assert direct.equivalent is True
    assert direct.profile == "default"
    assert direct.profile_definition == "lenient"
    # And passing it as the `profile` of diff / equivalent.
    assert canon.equivalent("xml", a, b, profile=definition) is True
    result = canon.diff("xml", a, b, profile=definition)
    assert result.equivalent is True
    assert result.profile == "default"
    assert result.profile_definition == "lenient"
    assert result.to_dict()["profile_definition"] == "lenient"
    # It names a strict-comments profile: the comment documents differ.
    strict = canon.ProfileDefinition("strict_comments", match={"comments": "strict"})
    assert strict.format == "xml"
    assert canon.equivalent("xml", a, b, profile=strict) is False
    assert canon.diff("xml", a, b, profile=strict).profile_definition == "strict_comments"


def test_profile_definition_html_defaults():
    definition = canon.ProfileDefinition(
        "ordered", format="html", match={"attribute_order": "strict"}
    )
    assert definition.format == "html"
    assert definition.options == {
        "text_content": "normalize",
        "attribute_values": "strict",
        "attribute_order": "strict",
        "element_position": "ignore",
        "comments": "ignore",
        "namespace_prefix": "significant",
        "canonicalize_first": False,
    }
    a, b = "<div><p>  a   b  </p></div>", "<div><p>a b</p></div>"
    assert canon.equivalent("html", a, b, profile=definition) is True


def test_profile_definition_json_and_yaml():
    definition = canon.ProfileDefinition(
        "strict_keys", format="json", match={"key_order": "strict"}
    )
    assert definition.options == {"key_order": "strict"}
    a, b = JSON_KEY_ORDER
    assert definition.equivalent("json", a, b) is False
    assert canon.equivalent("json", a, b, profile=definition) is False
    result = canon.diff("json", a, b, profile=definition)
    assert result.equivalent is False
    assert result.profile_definition == "strict_keys"
    assert [(d.dimension, d.code) for d in result.differences] == [
        ("key_order", "unequal_hash_key_order")
    ]
    default = canon.ProfileDefinition("plain", format="json")
    assert default.options == {"key_order": "ignore"}
    assert canon.equivalent("json", a, b, profile=default) is True

    yaml_definition = canon.ProfileDefinition(
        "strict_keys", format="yaml", match={"key_order": "strict"}
    )
    y, z = YAML_KEY_ORDER
    assert canon.equivalent("yaml", y, z, profile=yaml_definition) is False
    assert (
        canon.diff("yaml", y, z, profile=yaml_definition).profile_definition
        == "strict_keys"
    )


def test_profile_definition_is_format_specific():
    definition = canon.ProfileDefinition("lenient", format="xml", match={"comments": "ignore"})
    with pytest.raises(ValueError, match="is for xml, not json"):
        definition.equivalent("json", "{}", "{}")
    with pytest.raises(ValueError, match="is for xml, not html"):
        definition.diff("html", "<div></div>", "<div></div>")
    with pytest.raises(ValueError, match="is for xml, not json"):
        canon.equivalent("json", "{}", "{}", profile=definition)
    with pytest.raises(ValueError, match="is for xml, not json"):
        canon.diff("json", "{}", "{}", profile=definition)


def test_profile_definition_cannot_be_combined_with_match():
    definition = canon.ProfileDefinition("lenient", format="xml", match={"comments": "ignore"})
    with pytest.raises(ValueError, match="cannot be combined"):
        canon.diff("xml", "<r/>", "<r/>", profile=definition, match={"comments": "strict"})
    with pytest.raises(ValueError, match="cannot be combined"):
        canon.equivalent(
            "xml", "<r/>", "<r/>", profile=definition, match={"comments": "strict"}
        )


def test_profile_definition_refusals():
    with pytest.raises(ValueError, match="string format"):
        canon.ProfileDefinition("plain", format="string")
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.ProfileDefinition("plain", format="bogus")
    with pytest.raises(ValueError, match="unknown match option"):
        canon.ProfileDefinition("plain", format="toml", match={"text_content": "strict"})
    with pytest.raises(ValueError, match="unknown match option"):
        canon.ProfileDefinition("bad", format="xml", match={"bogus": "ignore"})
    with pytest.raises(ValueError, match="invalid value"):
        canon.ProfileDefinition("bad", format="json", match={"key_order": "maybe"})
    with pytest.raises(TypeError):
        canon.ProfileDefinition("bad", format="xml", match={"comments": 1})
    with pytest.raises(TypeError):
        canon.ProfileDefinition(42)
    with pytest.raises(TypeError):
        canon.equivalent("xml", "<r/>", "<r/>", profile=[])


# -- semantic diff shares the extended XML/HTML match options -----------


def test_semantic_diff_accepts_namespace_prefix_and_canonicalize_first():
    a, b = XML_CANONICALIZE_FIRST
    assert (
        canon.semantic_equivalent("xml", a, b, match={"canonicalize_first": True})
        is True
    )
    # The semantic tree labels elements by namespace URI (not by prefix
    # spelling), so semantic equivalence holds under either
    # namespace_prefix setting; both values are accepted.
    prefixed_a, prefixed_b = XML_NAMESPACE_PREFIX
    assert (
        canon.semantic_equivalent(
            "xml", prefixed_a, prefixed_b, match={"namespace_prefix": "ignore"}
        )
        is True
    )
    assert (
        canon.semantic_equivalent(
            "xml", prefixed_a, prefixed_b, match={"namespace_prefix": "significant"}
        )
        is True
    )
    with pytest.raises(TypeError, match="canonicalize_first"):
        canon.semantic_equivalent("xml", "<r/>", "<r/>", match={"canonicalize_first": 1})


def test_semantic_diff_keeps_xml_only_match_options():
    with pytest.raises(ValueError, match="only supported for XML and HTML"):
        canon.semantic_diff("json", "{}", "{}", match={"key_order": "strict"})
