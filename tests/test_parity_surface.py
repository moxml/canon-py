"""Cross-runtime API parity contract gate (moxml/canon#455).

Every operation the shared manifest marks ``shipped`` for Python must be
exported by the ``canon`` package, and the option vocabulary (match
profiles, semantic diff options) must match the manifest. The manifest is
vendored at ``tests/data/parity_matrix.json``; the canonical copy lives in
moxml/canon ``docs/_references/parity-matrix.json``.
"""

import inspect
import json
from pathlib import Path

import pytest

import canon

DATA = Path(__file__).parent / "data"
MANIFEST = json.loads((DATA / "parity_matrix.json").read_text(encoding="utf-8"))


def shipped_operations():
    return [
        operation
        for operation in MANIFEST["operations"]
        if operation["runtimes"].get("python", {}).get("status") == "shipped"
    ]


def option_entry(option_id):
    option = next(o for o in MANIFEST["options"] if o["id"] == option_id)
    return option["runtimes"]["python"]


def test_manifest_is_the_shared_parity_matrix():
    assert MANIFEST["meta"]["issue"] == "moxml/canon#455"
    assert MANIFEST["runtimes"]["python"]["check"] == "tests/test_parity_surface.py"
    ids = [operation["id"] for operation in MANIFEST["operations"]]
    assert len(ids) == len(set(ids))


def test_covers_the_canonical_operations():
    ids = {operation["id"] for operation in shipped_operations()}
    assert {
        "canonical_form",
        "canonical_digest",
        "streaming_digest",
        "equivalent",
        "diff",
        "semantic_diff",
        "patch_generate",
        "patch_apply",
        "merge_patch",
        "merge_3way",
    } <= ids


def test_shipped_symbols_are_exported():
    missing = []
    for operation in shipped_operations():
        for symbol in operation["runtimes"]["python"].get("symbols", []):
            if not hasattr(canon, symbol):
                missing.append(f"{operation['id']}: {symbol}")
    assert not missing, "missing canon attributes: " + ", ".join(missing)


def test_shipped_symbols_are_in_all():
    declared = set(canon.__all__)
    missing = []
    for operation in shipped_operations():
        for symbol in operation["runtimes"]["python"].get("symbols", []):
            if symbol not in declared:
                missing.append(symbol)
    assert not missing, "symbols missing from canon.__all__: " + ", ".join(sorted(missing))


def test_match_profiles_match_the_manifest():
    entry = option_entry("match_profiles")
    assert entry["status"] == "shipped"
    values = entry["values"]
    assert "default" in values
    for profile in values:
        assert canon.equivalent("xml", "<r/>", "<r/>", profile=profile) is True
    with pytest.raises(ValueError):
        canon.equivalent("xml", "<r/>", "<r/>", profile="not-a-profile")


def test_diff_takes_profile_and_match():
    assert list(inspect.signature(canon.diff).parameters) == [
        "format",
        "first",
        "second",
        "profile",
        "match",
    ]


def option_parameters(function):
    signature = inspect.signature(function)
    positional = {"format", "first", "second"}
    return sorted(name for name in signature.parameters if name not in positional)


def test_semantic_options_match_the_manifest():
    entry = option_entry("semantic_options")
    assert entry["status"] == "shipped"
    expected = sorted(entry["values"])
    assert option_parameters(canon.semantic_diff) == expected
    assert option_parameters(canon.semantic_diff_json) == expected
    assert option_parameters(canon.semantic_equivalent) == expected


def test_semantic_diff_accepts_the_documented_options():
    result = canon.semantic_diff(
        "xml",
        "<r><a>1</a></r>",
        "<r><b>2</b></r>",
        similarity_threshold=0.5,
        hash_matching=False,
        similarity_matching=True,
        propagation=True,
        max_node_count=5000,
        match={"comments": "ignore"},
    )
    assert hasattr(result, "operations")


def test_match_dimensions_are_a_tracked_gap():
    entry = option_entry("match_dimensions")
    assert entry["status"] == "planned"
    assert "values" not in entry
    assert entry["ref"].startswith("moxml/canon-py#")
