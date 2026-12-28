"""Cross-runtime canonical identity (moxml/canon-rs#6).

The vendored conformance corpus carries the shared ``digests`` section:
every runtime (the Ruby canon gem, the Rust crate, the TypeScript wasm
bundle and these Python bindings) hashes the same canonical bytes for
each case. Rust, TypeScript and Python assert the same corpus; the
Ruby identity script re-derives it from the released gem.
"""

import hashlib
import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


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
