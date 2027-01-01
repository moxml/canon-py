"""Tests for the canon Python runtime.

The conformance tests drive every row of the canon-rs corpus through
the bindings — the same canonical bytes, digests, equivalence answers
and structured differences the Ruby canon gem and the Rust crate pin.
The dataset is derived from the pinned moxml/conformance corpus by
``scripts/fetch-conformance.sh`` (``tools/export_legacy_views.py``); the
legacy views are untracked and must not be committed.
"""

import json
import re
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))
HTML = json.loads((DATA / "html_conformance.json").read_text(encoding="utf-8"))
XML_PROFILES = ("default", "strict", "rendered", "spec_friendly", "content_only")
HTML_PROFILES = XML_PROFILES + ("html4", "html5")
EQUIVALENCE_SECTIONS = {
    "xml_equivalence": "xml",
    "yaml_equivalence": "yaml",
    "json_equivalence": "json",
}
JCS_REFUSALS = ("reject-duplicate", "reject-lone-surrogate", "reject-big-int", "reject-too-big-float")


def pairs(result):
    return [(difference.path, difference.code) for difference in result.differences]


# -- package -----------------------------------------------------------


def test_version_is_exposed():
    assert canon.__version__ == canon.version()
    assert canon.__version__


def test_type_markers_are_shipped():
    package = Path(canon.__file__).parent
    assert (package / "py.typed").is_file()
    assert (package / "_native.pyi").is_file()


def test_stub_declares_every_exported_name():
    import ast

    package = Path(canon.__file__).parent
    stub = ast.parse((package / "_native.pyi").read_text(encoding="utf-8"))
    declared = {
        node.name
        for node in stub.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef))
    }
    declared.update(
        node.target.id
        for node in stub.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    )
    assert declared >= set(canon.__all__)


# -- XML C14N ----------------------------------------------------------


@pytest.mark.parametrize("name", CORPUS["xml_c14n"])
def test_xml_c14n_goldens(name):
    case = CORPUS["xml_c14n"][name]
    if case.get("error") or isinstance(case.get("canonical"), dict):
        with pytest.raises(ValueError):
            canon.canonical_form("xml", case["input"])
        return
    form = canon.canonical_form(
        "xml", case["input"], with_comments=case.get("with_comments", False)
    )
    assert form == case["canonical"], name
    if "digest" in case:
        assert canon.canonical_digest("xml", case["input"]) == case["digest"], name


def test_xml_comments_are_dropped_unless_kept():
    assert canon.canonical_form("xml", "<r><!-- c --><a/></r>") == "<r><a></a></r>"
    assert (
        canon.canonical_form("xml", "<r><!-- c --><a/></r>", with_comments=True)
        == "<r><!-- c --><a></a></r>"
    )


def test_xml_relative_namespace_uri_is_refused():
    with pytest.raises(ValueError, match="Relative namespace URI"):
        canon.canonical_form("xml", '<r xmlns:e="relative"><e:a/></r>')


def test_canonical_bytes_are_the_utf8_form():
    assert canon.canonical_bytes("xml", '<r b="2" a="1"/>') == b'<r a="1" b="2"></r>'


def test_content_accepts_bytes_and_refuses_other_types():
    assert canon.canonical_form("xml", b"<r/>") == "<r></r>"
    with pytest.raises(ValueError, match="UTF-8"):
        canon.canonical_form("xml", b"<r>\xff</r>")
    with pytest.raises(TypeError):
        canon.canonical_form("xml", 42)


# -- JSON: RFC 8785 JCS and Ruby's formatter ---------------------------


@pytest.mark.parametrize("name", CORPUS["jcs"])
def test_jcs_goldens(name):
    case = CORPUS["jcs"][name]
    if isinstance(case.get("canonical"), str):
        assert canon.jcs_canonicalize(case["input"]) == case["canonical"], name
        return
    with pytest.raises(ValueError):
        canon.jcs_canonicalize(case["input"])


@pytest.mark.parametrize("name", JCS_REFUSALS)
def test_jcs_refusals(name):
    with pytest.raises(ValueError):
        canon.jcs_canonicalize(CORPUS["jcs"][name]["input"])


def test_jcs_duplicate_keys_are_refused_regardless_of_the_json_stack():
    # The Rust contract refuses duplicates unconditionally — the Ruby
    # gem's refusal follows the resolved json gem (moxml/canon#389).
    with pytest.raises(ValueError, match='duplicate key "a"'):
        canon.jcs_canonicalize('{"a":1,"a":2}')


def test_jcs_is_idempotent():
    for doc in ('{"a":1,"b":[true,null],"c":{"d":"e"}}', "[1e21,1e-7]", "{}", "[]"):
        once = canon.jcs_canonicalize(doc)
        assert canon.jcs_canonicalize(once) == once


@pytest.mark.parametrize("name", CORPUS["json_formatter"])
def test_ruby_json_formatter_goldens(name):
    case = CORPUS["json_formatter"][name]
    if "form" not in case:
        with pytest.raises(ValueError):
            canon.ruby_canonical_form("json", case["input"])
        return
    assert canon.ruby_canonical_form("json", case["input"]) == case["form"], name
    assert canon.ruby_canonical_digest("json", case["input"]) == case["digest"], name


def test_jcs_and_ruby_json_forms_are_distinct():
    doc = '{"b": 2, "a": 1}'
    assert canon.canonical_form("json", doc) == '{"a":1,"b":2}'
    assert canon.ruby_canonical_form("json", doc) == '{\n  "a": 1,\n  "b": 2\n}'


# -- YAML --------------------------------------------------------------


@pytest.mark.parametrize("name", CORPUS["yaml_canon"])
def test_yaml_goldens(name):
    case = CORPUS["yaml_canon"][name]
    if case.get("error") or isinstance(case.get("form"), dict):
        with pytest.raises(ValueError):
            canon.canonical_form("yaml", case["input"])
        return
    assert canon.canonical_form("yaml", case["input"]) == case["form"], name
    if "digest" in case:
        assert canon.canonical_digest("yaml", case["input"]) == case["digest"], name


# -- digest stability ----------------------------------------------------


@pytest.mark.parametrize("format_name", CORPUS["digest_stability"])
def test_digest_stability_pins(format_name):
    case = CORPUS["digest_stability"][format_name]
    digest = (
        canon.ruby_canonical_digest
        if format_name == "json"
        else canon.canonical_digest
    )
    form = (
        canon.ruby_canonical_form
        if format_name == "json"
        else canon.canonical_form
    )
    assert digest(format_name, case["doc"]) == case["digest"]
    assert digest(format_name, form(format_name, case["doc"])) == case["digest"]


def test_digest_is_lowercase_sha256_hex():
    digest = canon.canonical_digest("xml", "<root/>")
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


# -- HTML ---------------------------------------------------------------


def is_xhtml_input(text):
    """Ruby `HtmlFormatter.xhtml?`: XHTML input takes the XML lane."""
    if "XHTML" in text or 'xmlns="http://www.w3.org/1999/xhtml"' in text:
        return True
    return re.search(r"xmlns:[A-Za-z0-9_]", text) is not None


@pytest.mark.parametrize("name", HTML["html_canon"])
def test_html_goldens(name):
    case = HTML["html_canon"][name]
    form = canon.canonical_form("html", case["input"])
    assert form == case["form"], name
    assert canon.ruby_canonical_form("html", case["input"]) == form, name
    if not is_xhtml_input(case["input"]):
        assert canon.canonical_form("html4", case["input"]) == form, name


@pytest.mark.parametrize("name", HTML["html_equivalence"])
def test_html_equivalence_goldens(name):
    case = HTML["html_equivalence"][name]
    for profile, expected in case["results"].items():
        actual = canon.equivalent("html", case["a"], case["b"], profile=profile)
        assert actual is expected, (name, profile)


# -- equivalence ----------------------------------------------------------


@pytest.mark.parametrize("section", EQUIVALENCE_SECTIONS)
def test_equivalence_goldens(section):
    format_name = EQUIVALENCE_SECTIONS[section]
    for name, case in CORPUS[section].items():
        for profile, expected in case["results"].items():
            actual = canon.equivalent(format_name, case["a"], case["b"], profile=profile)
            assert actual is expected, (section, name, profile)


def test_string_format_compares_plain_text():
    assert canon.equivalent("string", "a", "b") is False
    assert canon.equivalent("string", "a", "a") is True
    with pytest.raises(ValueError):
        canon.canonical_form("string", "a")


def test_format_names_are_case_insensitive_and_validated():
    assert canon.canonical_form("XML", "<r/>") == "<r></r>"
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.canonical_form("bogus", "a = 1")
    with pytest.raises(ValueError, match="unknown profile"):
        canon.equivalent("xml", "<r/>", "<r/>", profile="lenient")


def test_rendered_profile_is_xml_only():
    with pytest.raises(ValueError):
        canon.equivalent("json", "{}", "{}", profile="rendered")
    assert canon.equivalent("xml", "<r/>", "<r></r>", profile="rendered") is True


# -- structured differences ---------------------------------------------


@pytest.mark.parametrize("section", ("json_diffs", "yaml_diffs"))
def test_structured_diff_goldens(section):
    format_name = section.split("_")[0]
    for name, case in CORPUS[section].items():
        result = canon.diff(
            format_name, case["a"], case["b"], profile=case["profile"]
        )
        assert result.equivalent is case["equivalent"], (section, name)
        assert result.is_equivalent() is case["equivalent"], (section, name)
        assert pairs(result) == [
            (difference["path"], difference["code"])
            for difference in case["differences"]
        ], (section, name)


def test_difference_missing_and_null_values_are_none():
    first, second = canon.diff("json", '{"a":1}', '{"b":2}').differences
    assert (first.value_a, first.value_b) == (1, None)
    assert (second.value_a, second.value_b) == (None, 2)
    assert first.to_dict()["value_b"] is None
    (null_change,) = canon.diff("json", '{"a":null}', '{"a":1}').differences
    assert null_change.value_a is None
    assert null_change.value_b == 1


def test_difference_carries_its_values_and_flags():
    result = canon.diff("json", '{"outer":{"inner":1}}', '{"outer":{"inner":2}}')
    assert result.equivalent is False
    assert result.format == "json"
    assert result.profile == "default"
    (difference,) = result.differences
    assert difference.path == "outer.inner"
    assert difference.code == "unequal_primitives"
    assert difference.dimension == "value"
    assert difference.normative is True
    assert difference.value_a == 1
    assert difference.value_b == 2
    assert difference.reason
    assert "outer.inner" in repr(difference)
    assert difference.to_dict() == {
        "path": "outer.inner",
        "dimension": "value",
        "code": "unequal_primitives",
        "reason": difference.reason,
        "value_a": 1,
        "value_b": 2,
        "normative": True,
    }


def test_comparison_result_views_and_dict():
    result = canon.diff(
        "xml", "<root><a/></root>", "<root><b/></root>", profile="spec_friendly"
    )
    assert len(result) == len(result.differences) > 0
    assert list(result.normative_differences()) == list(result.differences)
    assert result.informative_differences() == []
    assert result.to_dict() == {
        "format": "xml",
        "profile": "spec_friendly",
        "profile_definition": None,
        "equivalent": False,
        "summary": result.summary,
        "differences": [d.to_dict() for d in result.differences],
    }
    assert result.profile_definition is None
    assert "spec_friendly" in repr(result)


def test_equivalent_documents_have_no_differences():
    result = canon.diff("yaml", "a: 1\nb: 2\n", "b: 2\na: 1\n")
    assert result.equivalent is True
    assert result.differences == []
    assert len(result) == 0
