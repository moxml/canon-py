"""Cross-runtime canonical identity (moxml/canon-rs#6).

The vendored conformance corpus carries the shared ``digests`` section:
every runtime (the Ruby canon gem, the Rust crate, the TypeScript wasm
bundle and these Python bindings) hashes the same canonical bytes for
each case. Rust, TypeScript and Python assert the same corpus; the
Ruby identity script re-derives it from the released gem.

The ``patch`` section (RFC 6902 JSON Patch, RFC 7396 JSON Merge Patch,
RFC 5261 XML Patch) is driven the same way: every runtime generates and
applies the same patches from the shared corpus (canon-rs 0.1.5 added
the section; this suite covers it from canon-rs 0.1.6).

The ``streaming_digests`` section pins the streaming canonical digest
(canon-rs 0.1.8): the Ruby identity script re-derives it with
``Canon::Digest.digest_io`` and these bindings assert the same digests
through ``canon.digest_io`` (JSON rows in the JCS lane).
"""

import hashlib
import io
import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))
PATCH_SECTIONS = ("patch_generate", "patch_apply", "merge_apply", "merge_generate")


def patch_case(section, name):
    return CORPUS["patch"][section][name]


def patch_document(case, field):
    """The corpus document as the patch text the bindings accept.

    XML patches are stored as text; JSON/YAML operations and merge
    patches are stored as JSON data and ride as JSON text.
    """
    value = case[field]
    return value if isinstance(value, str) else json.dumps(value)


def test_corpus_carries_the_digests_section():
    assert len(CORPUS.get("digests", {})) >= 5


@pytest.mark.parametrize("name", sorted(CORPUS.get("digests", {})))
def test_digest_identity(name):
    case = CORPUS["digests"][name]
    digest = case["digest"]
    if case.get("lane") == "jcs":
        form = canon.canonical_form("json", case["input"])
        assert hashlib.sha256(canon.canonical_bytes("json", case["input"])).hexdigest() == digest
        assert canon.canonical_digest("json", case["input"]) == digest
        assert hashlib.sha256(form.encode("utf-8")).hexdigest() == digest
        return
    assert canon.ruby_canonical_digest(case["format"], case["input"]) == digest
    form = canon.ruby_canonical_form(case["format"], case["input"])
    assert hashlib.sha256(form.encode("utf-8")).hexdigest() == digest


# -- patch identity ------------------------------------------------------


@pytest.mark.parametrize("section", PATCH_SECTIONS)
def test_corpus_carries_the_patch_section(section):
    assert len(CORPUS.get("patch", {}).get(section, {})) >= 1


@pytest.mark.parametrize(
    "name", sorted(CORPUS.get("patch", {}).get("patch_generate", {}))
)
def test_patch_generate_identity(name):
    case = patch_case("patch_generate", name)
    if "error" in case:
        with pytest.raises(ValueError) as excinfo:
            canon.patch(case["from"], case["to"], format=case["format"])
        assert case["error"] in str(excinfo.value)
        return
    actual = canon.patch(case["from"], case["to"], format=case["format"])
    if isinstance(case["patch"], str):
        assert actual == case["patch"], name
    else:
        assert json.loads(actual) == case["patch"], name


@pytest.mark.parametrize("name", sorted(CORPUS.get("patch", {}).get("patch_apply", {})))
def test_patch_apply_identity(name):
    case = patch_case("patch_apply", name)
    patch = patch_document(case, "patch")
    if "error" in case:
        with pytest.raises(ValueError) as excinfo:
            canon.apply_patch(case["document"], patch, format=case["format"])
        assert case["error"] in str(excinfo.value), name
        return
    assert canon.apply_patch(case["document"], patch, format=case["format"]) == case["result"], name


@pytest.mark.parametrize("name", sorted(CORPUS.get("patch", {}).get("merge_apply", {})))
def test_merge_patch_identity(name):
    case = patch_case("merge_apply", name)
    patch = patch_document(case, "patch")
    actual = canon.merge_patch(case["target"], patch, format=case["format"])
    assert actual == case["result"], name


@pytest.mark.parametrize(
    "name", sorted(CORPUS.get("patch", {}).get("merge_generate", {}))
)
def test_merge_generate_identity(name):
    case = patch_case("merge_generate", name)
    if "error" in case:
        with pytest.raises(ValueError) as excinfo:
            canon.merge_generate(case["from"], case["to"], format=case["format"])
        assert case["error"] in str(excinfo.value), name
        return
    actual = canon.merge_generate(case["from"], case["to"], format=case["format"])
    assert json.loads(actual) == case["patch"], name


# -- streaming digest identity -------------------------------------------


def test_corpus_carries_the_streaming_digests_section():
    assert len(CORPUS.get("streaming_digests", {})) >= 50


@pytest.mark.parametrize("name", sorted(CORPUS.get("streaming_digests", {})))
def test_streaming_digest_identity(name):
    case = CORPUS["streaming_digests"][name]
    format_name = case["format"]
    input_text = case["input"]
    assert canon.digest_io(input_text, format_name) == case["digest"], name
    assert (
        canon.digest_io(io.BytesIO(input_text.encode("utf-8")), format_name)
        == case["digest"]
    ), name
    assert canon.canonical_digest(format_name, input_text) == case["digest"], name
    out = bytearray()
    canon.canonicalize_io(io.BytesIO(input_text.encode("utf-8")), out, format_name)
    assert out.decode("utf-8") == canon.canonical_form(format_name, input_text), name


@pytest.mark.parametrize("format_name", sorted(CORPUS.get("digest_stability", {})))
def test_digest_stability_rows_stream(format_name):
    case = CORPUS["digest_stability"][format_name]
    streamed = canon.digest_io(case["doc"], format_name)
    if format_name == "json":
        # Streaming JSON emits RFC 8785 JCS; the stability pin rides
        # Ruby's pretty formatter digest.
        assert streamed == canon.canonical_digest("json", case["doc"])
        assert streamed != case["digest"]
    else:
        assert streamed == case["digest"]


@pytest.mark.parametrize("name", sorted(CORPUS.get("digests", {})))
def test_digests_rows_stream(name):
    case = CORPUS["digests"][name]
    format_name = case["format"]
    streamed = canon.digest_io(case["input"], format_name)
    if case.get("lane") == "jcs" or format_name != "json":
        assert streamed == case["digest"], name
    else:
        assert streamed == canon.canonical_digest("json", case["input"]), name
