"""Tests for exclusive C14N and node-set subset canonicalization
(moxml/canon-py#17).

``canon.xml_excl_c14n`` binds W3C Exclusive XML Canonicalization
(REC xml-exc-c14n), whole document or an XPath-selected node-set; the
InclusiveNamespaces PrefixList is the optional
``inclusive_ns_prefixes`` keyword. ``canon.xml_c14n_subset`` binds
Canonical XML 1.1 node-set (subset) canonicalization selected by an
XPath expression.

The byte-level Ruby parity corpus lives in the shared conformance views
(``xml_excl_c14n`` — 71 rows — and ``xml_c14n_subset`` — 47 rows); the
remaining tests pin the Python argument handling and error mapping.
"""

import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


# -- conformance corpus --------------------------------------------------


def test_corpus_carries_the_sections():
    assert len(CORPUS.get("xml_excl_c14n", {})) >= 71
    assert len(CORPUS.get("xml_c14n_subset", {})) >= 47


@pytest.mark.parametrize("name", sorted(CORPUS.get("xml_excl_c14n", {})))
def test_xml_excl_c14n_corpus(name):
    case = CORPUS["xml_excl_c14n"][name]
    kwargs = {
        "with_comments": case.get("with_comments", False),
        "inclusive_ns_prefixes": case.get("inclusive_ns_prefixes", []),
        "xpath": case.get("xpath"),
    }
    if case.get("error"):
        with pytest.raises(ValueError):
            canon.xml_excl_c14n(case["input"], **kwargs)
        return
    actual = canon.xml_excl_c14n(case["input"], **kwargs)
    assert actual == case["canonical"], name
    # Bytes input is accepted as UTF-8.
    assert canon.xml_excl_c14n(case["input"].encode("utf-8"), **kwargs) == actual, name


@pytest.mark.parametrize("name", sorted(CORPUS.get("xml_c14n_subset", {})))
def test_xml_c14n_subset_corpus(name):
    case = CORPUS["xml_c14n_subset"][name]
    kwargs = {"with_comments": case.get("with_comments", False)}
    if case.get("error"):
        with pytest.raises(ValueError):
            canon.xml_c14n_subset(case["input"], case["xpath"], **kwargs)
        return
    actual = canon.xml_c14n_subset(case["input"], case["xpath"], **kwargs)
    assert actual == case["canonical"], name
    assert (
        canon.xml_c14n_subset(
            case["input"].encode("utf-8"),
            case["xpath"].encode("utf-8"),
            **kwargs,
        )
        == actual
    ), name


# -- exclusive C14N surface ----------------------------------------------


def test_exclusive_c14n_whole_document_defaults():
    assert canon.xml_excl_c14n("<r/>") == "<r></r>"
    assert (
        canon.xml_excl_c14n('<r xmlns="urn:d"><c/></r>')
        == '<r xmlns="urn:d"><c></c></r>'
    )
    # Unused namespace declarations are not rendered by exclusive C14N.
    assert (
        canon.xml_excl_c14n('<r xmlns:a="urn:a" xmlns:b="urn:b"><x/></r>')
        == "<r><x></x></r>"
    )
    assert canon.xml_excl_c14n("<r><!-- c -->x</r>") == "<r>x</r>"
    assert (
        canon.xml_excl_c14n("<r><!-- c -->x</r>", with_comments=True)
        == "<r><!-- c -->x</r>"
    )


def test_exclusive_c14n_inclusive_namespace_prefixes():
    xml = '<r xmlns:a="urn:a" xmlns:b="urn:b"><x/></r>'
    assert (
        canon.xml_excl_c14n(xml, inclusive_ns_prefixes=["a"])
        == '<r xmlns:a="urn:a"><x></x></r>'
    )
    # A trailing ':' is spelling.
    assert (
        canon.xml_excl_c14n(xml, inclusive_ns_prefixes=["a:"])
        == '<r xmlns:a="urn:a"><x></x></r>'
    )
    # Tuples and None are accepted; an unmatched token keeps the document
    # exclusive.
    assert (
        canon.xml_excl_c14n(xml, inclusive_ns_prefixes=("a",))
        == '<r xmlns:a="urn:a"><x></x></r>'
    )
    assert canon.xml_excl_c14n(xml, inclusive_ns_prefixes=None) == "<r><x></x></r>"
    assert (
        canon.xml_excl_c14n(xml, inclusive_ns_prefixes=["nosuch"])
        == "<r><x></x></r>"
    )
    # `#default` imports the default namespace.
    assert (
        canon.xml_excl_c14n(
            '<a:r xmlns:a="urn:a" xmlns="urn:d"><a:c/></a:r>',
            inclusive_ns_prefixes=["#default"],
        )
        == '<a:r xmlns="urn:d" xmlns:a="urn:a"><a:c></a:c></a:r>'
    )


def test_exclusive_c14n_xpath_subset_selection():
    xml = '<root xmlns:x="urn:x"><a/><x:b><x:c/></x:b><x:d/></root>'
    xpath = "<XPath xmlns:x=\"urn:x\">(//. | //@* | //namespace::*)[ancestor-or-self::x:b]</XPath>"
    assert (
        canon.xml_excl_c14n(xml, xpath=xpath)
        == '<x:b xmlns:x="urn:x"><x:c></x:c></x:b>'
    )
    assert (
        canon.xml_excl_c14n(xml.encode("utf-8"), xpath=xpath.encode("utf-8"))
        == '<x:b xmlns:x="urn:x"><x:c></x:c></x:b>'
    )
    # Attribute and text predicates select the matching nodes.
    assert (
        canon.xml_excl_c14n(
            "<root><a id=\"1\"><b id=\"2\">t</b></a><c id=\"3\"/></root>",
            xpath="//a/@id",
        )
        == ' id="1"'
    )
    assert (
        canon.xml_excl_c14n(
            "<root><keep>1</keep><drop>2</drop></root>",
            xpath="(//. | //@* | //namespace::*)[self::text() and parent::keep]",
        )
        == "1"
    )


def test_xml_c14n_subset_basics():
    assert (
        canon.xml_c14n_subset("<root><a>1</a><b>2</b></root>", "/root/b")
        == "<b>2</b>"
    )
    assert (
        canon.xml_c14n_subset(
            "<root><a>1</a><b>2</b><c>3</c></root>", "//a | //c"
        )
        == "<a>1</a><c>3</c>"
    )
    # Node-set comments participate only with with_comments=True.
    assert (
        canon.xml_c14n_subset(
            "<root><a><!-- inner -->text</a></root>",
            "//a",
            with_comments=True,
        )
        == "<a><!-- inner -->text</a>"
    )
    assert (
        canon.xml_c14n_subset(
            "<root><a><!-- inner -->text</a></root>", "//a"
        )
        == "<a>text</a>"
    )
    # Inherited xml:lang / xml:base render on the selected root.
    assert (
        canon.xml_c14n_subset('<a xml:lang="en"><b><c>t</c></b></a>', "//c")
        == '<c xml:lang="en">t</c>'
    )


# -- errors and argument validation --------------------------------------


def test_relative_namespace_uri_is_refused():
    with pytest.raises(ValueError, match="Relative namespace URI"):
        canon.xml_excl_c14n('<root xmlns:bad="relative/uri"/>')
    with pytest.raises(ValueError, match="Relative namespace URI"):
        canon.xml_c14n_subset(
            '<root xmlns:bad="relative/uri"><b/></root>', "//b"
        )


def test_xpath_errors_are_value_errors():
    with pytest.raises(ValueError):
        canon.xml_excl_c14n(
            "<r><a/></r>",
            xpath="<XPath>(//. | //@* | //namespace::*)[foo()]</XPath>",
        )
    with pytest.raises(ValueError):
        canon.xml_excl_c14n(
            "<r><a/></r>",
            xpath="<XPath>(//. | //@* | //namespace::*)[self::text(]</XPath>",
        )


def test_argument_types_are_validated():
    with pytest.raises(TypeError):
        canon.xml_excl_c14n(
            "<r/>", inclusive_ns_prefixes='["a"]'
        )
    with pytest.raises(TypeError):
        canon.xml_excl_c14n("<r/>", inclusive_ns_prefixes="a")
    with pytest.raises(TypeError):
        canon.xml_excl_c14n("<r/>", inclusive_ns_prefixes=[1])
    with pytest.raises(TypeError):
        canon.xml_excl_c14n(42)
    with pytest.raises(ValueError, match="UTF-8"):
        canon.xml_excl_c14n(b"<r>\xff</r>")
    with pytest.raises(TypeError):
        canon.xml_c14n_subset(42, "//a")
    with pytest.raises(TypeError):
        canon.xml_c14n_subset("<r/>", 42)
