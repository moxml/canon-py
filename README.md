# canon-py

The Python runtime of [canon](https://github.com/moxml/canon) — canonical
forms (Inclusive C14N 1.1, Exclusive C14N and XPath subset C14N for XML,
RFC 8785 JCS for JSON, YAML, canonical TOML and HTML), canonical SHA-256
digests (in-memory and streaming), canonical equivalence comparison with
structured differences, the semantic tree diff (signature-based matching
producing INSERT / DELETE / UPDATE / MOVE operations), the standard patch
formats (RFC 6902 JSON Patch, RFC 7396 JSON Merge Patch, RFC 5261 XML
Patch) and the structural three-way merge for JSON, YAML, TOML, XML and
HTML, deterministic CBOR (RFC 8949 Section 4.2.1), RDF Dataset
Canonicalization 1.0 (RDFC-1.0 for N-Quads), JSON-LD 1.1 expansion to
RDF, YAML multi-document streams, JSON Lines and the agent payload
signing-preimage helpers (JCS preimage, deterministic CBOR, RFC 7515 JWS
signing input, RFC 7638 JWK thumbprint), bound through **PyO3**.

The runtime is a binding over [canon-rs](https://github.com/moxml/canon-rs)
(the one Rust implementation of the contract, itself pinned byte for byte
against the Ruby `canon` gem): the same canonical bytes, digests and
equivalence answers as every other canon runtime — not a Python-specific
dialect. The leptris and yeptris engines are compiled into the wheels from
their bundled sources, so there is nothing to install besides the package.

One repository per runtime: [canon](https://github.com/moxml/canon) (Ruby),
[canon-rs](https://github.com/moxml/canon-rs) (Rust), **canon-py** (Python)
and [canon-ts](https://github.com/moxml/canon-ts) (TypeScript and WASM).

## Install

```
pip install moxml-canon
```

(PyPI distribution name `moxml-canon`; the import package is `canon` — the
`canon-py` name is taken too closely by existing PyPI projects.)

Python 3.10+ (abi3 wheels: one wheel per platform covering the whole
CPython range; Linux manylinux2014/musllinux, macOS universal2, Windows).

## Use

```python
import canon

# Canonical forms
canon.canonical_form("xml", '<r b="2" a="1"/>')        # <r a="1" b="2"></r>
canon.canonical_form("xml", "<r><!-- c --><a/></r>", with_comments=True)
                                                       # <r><!-- c --><a></a></r>
canon.canonical_form("json", '{ "b": 2, "a": 1 }')     # {"a":1,"b":2}  (RFC 8785 JCS)
canon.canonical_form("yaml", "z: 3\na: 1\n")           # ---\na: 1\nz: 3\n
canon.canonical_form("html", "<p>hi</p>")              # <html><head></head><body><p>hi</p></body></html>

# Digests: lowercase SHA-256 hex of the canonical form
canon.canonical_digest("xml", "<root/>")
canon.canonical_bytes("yaml", "a: 1\n")

# Streaming digest and canonical writer: hash / write the canonical form
# while reading in chunks (default 64 KiB, DEFAULT_CHUNK_SIZE), never
# holding the whole document. Accepts binary file-like objects, or the
# document content as bytes/str.
with open("doc.xml", "rb") as handle:
    canon.digest_io(handle, "xml")                     # == canonical_digest("xml", whole)
canon.digest_file("doc.yaml", "yaml")
with open("doc.xml", "rb") as src, open("doc.c14n.xml", "wb") as dst:
    canon.canonicalize_io(src, dst, "xml")             # == canonical_form("xml", whole)
canon.canonicalize_file("doc.json", "doc.canon.json", "json")

# Ruby Canon.format / Canon.digest parity (JSON differs: Ruby's sorted
# pretty formatter, not JCS)
canon.ruby_canonical_form("json", '{"b": 2, "a": 1}')  # {\n  "a": 1,\n  "b": 2\n}
canon.ruby_canonical_digest("yaml", "a: 1\n")

# RFC 8785 alone
canon.jcs_canonicalize('{ "a": 1 }')                    # {"a":1}

# Equivalence and structured differences
canon.equivalent("xml", "<r><a/></r>", "<r><a></a></r>")      # True
canon.equivalent("json", '{"a":1,"b":2}', '{"b":2,"a":1}', profile="strict")  # False

# Per-dimension match options (merged over the profile) and custom profiles
canon.equivalent(
    "xml",
    "<root><!-- a --><x/></root>",
    "<root><!-- b --><x/></root>",
    match={"comments": "ignore"},  # True
)
canon.equivalent("json", '{"a":1,"b":2}', '{"b":2,"a":1}', match={"key_order": "strict"})  # False
custom = canon.ProfileDefinition("lenient", format="xml", match={"text_content": "normalize"})
canon.equivalent("xml", "<r> a  b </r>", "<r>a b</r>", profile=custom)       # True
custom.options                    # the effective per-dimension option dict

result = canon.diff("json", '{"outer":{"inner":1}}', '{"outer":{"inner":2}}')
result.equivalent                  # False
result.is_equivalent()             # False
for difference in result.differences:
    print(difference.path, difference.code, difference.value_a, difference.value_b)
    # outer.inner unequal_primitives 1 2
result.normative_differences()     # the differences that affect equivalence
result.informative_differences()    # tracked, but excluded from equivalence
result.summary                   # Ruby Canon's one-line summary
result.to_dict()                   # JSON-serializable shape

# Semantic tree diff: signature and subtree-hash matching reporting
# INSERT / DELETE / UPDATE / MOVE operations
semantic = canon.semantic_diff(
    "xml", "<root><child>old</child></root>", "<root><child>new</child></root>"
)
semantic.equivalent               # False
semantic.operations                # [{"type": "update", "path": ..., "changes": ...}]
semantic.differences               # [SemanticDifference(...)]
semantic.statistics                # matching phase counts
semantic.to_dict()                 # Ruby semantic result shape
canon.semantic_equivalent("json", '{"a":1}', '{"a":1}')  # True
canon.semantic_diff_json("xml", "<r><a/></r>", "<r><a/></r>")  # compact JSON text
canon.semantic_diff(
    "xml",
    '<root><item id="a"/><item id="c"/></root>',
    '<root><item id="a"/><item id="b"/><item id="c"/></root>',
    match_by="id",                 # keyed matching: one insert, no cascade
)
canon.semantic_diff(
    "xml", "<root><a>1</a></root>", "<root><b>1</b></root>", rename_detection=True
)

# Standard patch formats: RFC 6902 JSON Patch (JSON, YAML and TOML) and
# RFC 5261 XML Patch. JSON/YAML/TOML operations are compact JSON Patch
# text; a TOML date-time or null value cannot ride a JSON operation and
# is refused.
ops = canon.patch('{"a":1,"b":2}', '{"a":1,"b":3}')   # [{"op":"replace","path":"/b","value":3}]
canon.apply_patch('{"a":1,"b":2}', ops)               # canonical form of the patched document
diff = canon.patch("<doc><a>1</a></doc>", "<doc><a>2</a></doc>", format="xml")
canon.apply_patch("<doc><a>1</a></doc>", diff, format="xml")

# RFC 7396 JSON Merge Patch (JSON, YAML and TOML; a TOML merge patch is
# a TOML document)
canon.merge_patch('{"a":1,"b":2}', '{"b":null}')      # {\n  "a": 1\n}
canon.merge_generate('{"a":1,"b":2}', '{"a":1,"c":3}')  # {"b":null,"a":1,"c":3}

# Structural three-way merge (JSON, YAML, TOML, XML and HTML)
result = canon.merge(
    '{"a":1,"b":{"c":2,"d":3}}',
    '{"a":1,"b":{"c":9,"d":3}}',
    '{"a":1,"b":{"c":2,"d":4}}',
    format="json",
)
result["clean"]                     # True
result["merged"]                    # {"a":1,"b":{"c":9,"d":4}}  (canonical form)
result["conflicts"]                 # [] when clean; entries carry path/reason/base/ours/theirs

# XML/HTML merge aligns elements by xml:id (XML) or id (HTML); pass
# identity_attribute to select another key or "" to disable alignment.
merged = canon.merge(
    '<doc><item xml:id="a">1</item><item xml:id="b">2</item></doc>',
    '<doc><item xml:id="b">2</item><item xml:id="a">1</item></doc>',
    '<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>',
    format="xml",
)
merged["clean"]                     # True (the move and edit compose)
conflict = canon.merge("<doc><a x='1'/></doc>", "<doc><a x='2'/></doc>",
                       "<doc><a x='3'/></doc>", format="xml")
conflict["conflicts"]               # [{'path': 'doc/a/@x', 'reason': 'value', ...}]

# TOML 1.1 canonical form, digest, equivalence and diff
canon.toml_canonical_form('b = 2\na = 1\n')            # a = 1\nb = 2\n
canon.toml_canonical_digest('b = 2\na = 1\n')
canon.toml_equivalent("a = {b = 1}\n", "[a]\nb = 1\n")  # True
canon.toml_diff("a = 1\n", "a = 1.0\n").differences     # [Difference(path='a', code='unequal_types', ...)]
canon.patch("a = 1\n", "a = 2\n", format="toml")        # [{"op":"replace","path":"/a","value":2}]
canon.merge("a = 1\n[t]\nx = 'base'\n", "a = 2\n[t]\nx = 'base'\n",
            "a = 1\n[t]\nx = 'theirs'\n", format="toml")  # clean merge

# Deterministic CBOR (RFC 8949 Section 4.2.1): canonical bytes, digest,
# equivalence and structured differences
canon.cbor_canonical_form(bytes.fromhex("a2616202616101"))   # b'\xa2aa\x01ab\x02'
canon.cbor_canonical_digest(bytes.fromhex("bf61610161629f0203ffff"))
canon.cbor_equivalent(bytes.fromhex("f90000"), bytes.fromhex("f98000"))  # False (0.0 vs -0.0)
canon.cbor_diff(bytes.fromhex("a26161820102616203"), bytes.fromhex("a26161830104056163f5"))
# {"equivalent": False, "differences": [{"path": "/a/1", "kind": "value_mismatch", ...}, ...]}

# W3C Exclusive XML Canonicalization (whole document or XPath subset)
canon.xml_excl_c14n('<a:r xmlns:a="urn:a" xmlns="urn:d"><a:c/></a:r>')
# <a:r xmlns:a="urn:a"><a:c></a:c></a:r>
canon.xml_excl_c14n('<r xmlns:a="urn:a" xmlns:b="urn:b"><x/></r>',
                    inclusive_ns_prefixes=["a"])       # <r xmlns:a="urn:a"><x></x></r>
canon.xml_excl_c14n('<root xmlns:x="urn:x"><a/><x:b><x:c/></x:b></root>',
                    xpath='<XPath xmlns:x="urn:x">(//. | //@* | //namespace::*)[ancestor-or-self::x:b]</XPath>')
# <x:b xmlns:x="urn:x"><x:c></x:c></x:b>

# Canonical XML 1.1 node-set (subset) canonicalization
canon.xml_c14n_subset("<root><a>1</a><b>2</b></root>", "/root/b")  # <b>2</b>
canon.xml_c14n_subset("<root><a>1</a><b>2</b><c>3</c></root>", "//a | //c")
# <a>1</a><c>3</c>

# RDF Dataset Canonicalization 1.0 (RDFC-1.0 for N-Quads)
nquads = "<http://example.com/#p> <http://example.com/#q> _:e0 .\n"
canon.rdfc_canonicalize(nquads)                       # <http://example.com/#p> <http://example.com/#q> _:c14n0 .\n
canon.rdfc_canonical_digest(nquads)                   # lowercase SHA-256 hex of the canonical N-Quads
canon.rdfc_equivalent(nquads, nquads.replace("_:e0", "_:zz9"))  # True
canon.rdfc_diff("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n")
# {"equivalent": False, "differences": [{"graph": "", "kind": "missing_quad", "statement": ...}, ...]}

# JSON-LD 1.1 expansion to RDF, canonicalized under RDFC-1.0 (remote
# contexts are refused: no network access)
doc = '{"@context":{"name":"http://example.org/name"},"@id":"http://example.org/a","name":"Alice"}'
canon.jsonld_canonical_rdf(doc)     # <http://example.org/a> <http://example.org/name> "Alice" .\n
canon.jsonld_canonical_digest(doc)  # lowercase SHA-256 hex of the canonical N-Quads
canon.jsonld_equivalent(doc, doc.replace("Alice", "Alan"))  # False

# YAML multi-document streams and JSON Lines
canon.yaml_multidoc_canonical_form("a: 1\n---\nb: 2\n")   # ---\na: 1\n---\nb: 2\n
canon.yaml_multidoc_canonical_digest("a: 1\n---\nb: 2\n")
canon.yaml_multidoc_digests("a: 1\n---\nb: 2\n")          # per-document digests
canon.yaml_multidoc_equivalent("a: 1\n---\nb: 2\n", "b: 2\n---\na: 1\n")  # False (order matters)
canon.jsonl_canonical_form('{"b":2,"a":1}\n')             # {"a":1,"b":2}\n
canon.jsonl_canonical_digest("3\n1\n2\n", sorted=True)    # sorted-set mode
canon.jsonl_digests("1\n2\n")                             # per-record digests
canon.jsonl_equivalent("1\n2\n", "2\n1\n")                # False (sorted=True -> True)

# Agent payload signing preimages (RFC 8785 JCS, RFC 7638 JWK thumbprint,
# RFC 7515 JWS signing input, deterministic CBOR claims). The helpers are
# flat top-level exports and also live under canon.agent_payload.
canon.jcs_preimage('{ "b": 2, "a": 1 }')          # {"a":1,"b":2}
canon.digest('{ "b": 2, "a": 1 }')                # SHA-256 hex of the preimage
jwk = '{"kty":"RSA","n":"0vx7ago...","e":"AQAB","kid":"2011-04-29"}'
canon.jwk_thumbprint_preimage(jwk)                # {"e":"AQAB","kty":"RSA","n":"0vx7ago..."}
canon.jwk_thumbprint(jwk)                         # unpadded base64url SHA-256 thumbprint
canon.jws_signing_input(
    '{"typ":"JOSE","alg":"ES256"}', '{"b":2,"a":1}'
)                                                 # BASE64URL(JCS(header)).BASE64URL(JCS(payload))
canon.jws_signing_input_bytes('{"alg":"ES256"}', b"raw payload octets")
canon.agent_payload.cbor_canonical_form(bytes.fromhex("a2616202616101"))  # b'\xa2aa\x01ab\x02'
canon.cbor_digest(claim_bytes)
canon.base64url(b"foo")                           # Zm9v

# Wave-2 signing preimages and CBOR-LD (flat top-level exports under their
# canon-rs names). Create/verify helpers take the pluggable non-cryptographic
# "test" backend for structural round-trips; verification results are JSON
# text, matching the wasm face.
import json
message = canon.cose_sign1_create(
    b"This is the content.", bytes.fromhex("a201270300"), b"smoke-cose-key",
    tagged=True, backend="test",
)
json.loads(canon.cose_sign1_verify(message, public_key, backend="test"))
# {"valid": true, "reason": null}
canon.c2pa_claim_digest(bytes.fromhex("a1616101"))
canon.scitt_inclusion_proof_content(8, 7, ["02" * 32, "03" * 32])
canon.data_integrity_hash_data_hex(document, proof_options, "eddsa-jcs-2022")
canon.jws_encode_protected_header('{"alg":"EdDSA","kid":"key-1"}')  # base64url(JCS(header))
canon.agent_card_canonical_payload('{"name":"Agent","version":"1.0"}')
canon.pq_delegation_composite_kid(ed25519_public_hex, ml_dsa_65_public_hex)
canon.cborld_encode('{"@context":{"foo":"ex:foo"},"foo":"bar"}')    # tag-51997 bytes
canon.cborld_decode(payload)                                        # compact JSON-LD text
```

## Surface

- `canonical_form(format, content, *, with_comments=False)` — Inclusive
  C14N 1.1 for XML (comments dropped unless `with_comments`), RFC 8785 JCS
  for JSON, the key-sorted YAML form, the canonical TOML form, the HTML
  canonical form. `format` is `"xml"`, `"json"`, `"yaml"`, `"toml"`,
  `"html"`, `"html4"`, `"html5"` (or `"string"`, comparison-only —
  refused here).
- `canonical_bytes(format, content)` — the canonical form as UTF-8 bytes.
- `canonical_digest(format, content)` — lowercase SHA-256 hex of the
  canonical form (matches `Canon.digest_xml` / `Canon.digest_yaml`; for
  JSON, the digest of the JCS form).
- `digest_io(file_like, format, *, chunk_size=DEFAULT_CHUNK_SIZE)` —
  streaming canonical digest: reads `file_like.read(chunk_size)` in a
  loop (or the document content given as `bytes`, `bytearray` or `str`)
  through the streaming state machine and returns the lowercase SHA-256
  hex digest. Equal to `canonical_digest(format, whole)` for XML, YAML,
  HTML and TOML; for JSON the streamed form is RFC 8785 JCS (the
  `canonical_form("json", ...)` digest, as `canonical_digest` is).
- `digest_file(path, format, *, chunk_size=DEFAULT_CHUNK_SIZE)` — the
  file-path wrapper for `digest_io` (`str` or `os.PathLike`).
- `canonicalize_io(reader, writer, format, *, chunk_size=DEFAULT_CHUNK_SIZE,
  with_comments=False)` — streaming canonical writer: reads `reader`
  (binary file-like, or `bytes`/`bytearray`/`str` content), writes the
  canonical bytes to `writer` (binary file-like, or a `bytearray` to
  extend), flushes a writer that has `flush()`, and returns `None`. The
  bytes equal `canonical_form(format, whole)` (`with_comments=True`
  retains XML comments).
- `canonicalize_file(src_path, dst_path, format, *, chunk_size=...,
  with_comments=False)` — the file-path wrapper for `canonicalize_io`
  (creates or truncates `dst_path`).
- `DEFAULT_CHUNK_SIZE` — 65,536 bytes, the Ruby
  `Canon::Digest::DEFAULT_CHUNK_SIZE` read size.
- `ruby_canonical_form(format, content)` / `ruby_canonical_digest(format,
  content)` — exact `Canon.format` / `Canon.digest` parity for every format
  (JSON: Ruby's sorted pretty formatter).
- `jcs_canonicalize(content)` — RFC 8785 alone; refuses duplicate keys,
  lone surrogates, integers beyond 2^53 and non-finite numbers.
- `equivalent(format, first, second, *, profile=None, match=None)` —
  canonical equivalence under a profile (the `default` profile when
  `profile` is omitted): `default`, `strict`, `rendered`
  (XML/HTML only), `spec_friendly`, `content_only`, `html4` / `html5`
  (HTML only) — or a `ProfileDefinition`. `match` carries per-dimension
  options merged over the profile (see "Per-dimension match options and
  custom profiles" below). TOML takes `default`, `strict`,
  `spec_friendly` and `content_only`.
- `diff(format, first, second, *, profile=None, match=None)` — a
  `ComparisonResult`: `format`, `profile`, `profile_definition`,
  `equivalent`, `differences`, `summary`, with `is_equivalent()`,
  `normative_differences()`, `informative_differences()`, `to_dict()` and
  `len()`. Takes the same `profile` and `match` options as `equivalent`.
- `ProfileDefinition(name, *, format="xml", match=None)` — a named custom
  match profile (canon-rs `ProfileDefinition`; Ruby Canon's
  `define_profile`): the per-dimension `match` options resolved over the
  format's default profile. Properties `name`, `format` and `options`
  (the effective per-dimension option dict); methods
  `diff(format, first, second)`, `equivalent(format, first, second)` and
  `to_dict()`. Passing the definition as the `profile` of `canon.diff` /
  `canon.equivalent` reports its name in
  `ComparisonResult.profile_definition`; it must be used with the format
  it was defined for, and cannot be combined with `match`.
- `Difference` — `path`, `dimension`, `code` (Ruby Canon's snake_case
  diff codes), `reason`, `value_a`, `value_b`, `normative`, `to_dict()`.
- `semantic_diff(format, first, second, *, profile="default",
  similarity_threshold=0.95, hash_matching=True, similarity_matching=True,
  propagation=True, match_by=None, rename_detection=False,
  rename_threshold=0.9, move_matching=False, max_node_count=100000,
  match=None)` — the semantic tree diff of XML, JSON, YAML, TOML or
  HTML:
  a `SemanticDiffResult` (`format`, `profile`, `profile_definition`,
  `equivalent`, `summary`, `differences` as `SemanticDifference` objects,
  `operations` as dicts keyed by `type` — `insert`, `delete`, `update`,
  `move`, `merge`, `split`, `upgrade`, `downgrade` — plus `statistics`,
  `matches` and `matcher`, with `is_equivalent()`,
  `normative_differences()`, `informative_differences()`,
  `operations_of(kind)`, `to_dict()` and `len()`). `match_by` aligns
  children by identity (XML/HTML attribute name such as `id` or `xml:id`;
  JSON/YAML field path such as `id` or `metadata.name`);
  `move_matching` reports hash-identical moved subtrees as MOVE and
  `rename_detection` reports same-parent label changes as UPDATE (both
  off by default, matching Ruby's delete+insert output); `match` sets
  XML/HTML per-dimension options over the profile — `comments`,
  `attribute_order` (`strict`/`ignore`), `attribute_values`,
  `text_content` (`strict`/`normalize`), `element_position`
  (`strict`/`ignore`), `namespace_prefix` (`significant`/`ignore`) and
  `canonicalize_first` (bool); `max_node_count` limits the tree size (`0`
  disables the check).
- `SemanticDifference` — `path`, `dimension`, `reason`, `normative`,
  `serialized_before`, `serialized_after`, `attributes_before`,
  `attributes_after`, `to_dict()`.
- `semantic_diff_json(format, first, second, *, ...)` — the same options
  as `semantic_diff`; the result as compact JSON text (the Ruby semantic
  result shape: `format`, `algorithm`, `profile`, `profile_definition`,
  `equivalent`, `summary`, `differences`, `operations`, `statistics`,
  `matches`, `matcher`).
- `semantic_equivalent(format, first, second, *, ...)` — the same
  options as `semantic_diff`; True when the documents are semantically
  equivalent.
- `patch(a, b, *, format="json")` — generate a patch taking `a` to `b`:
  RFC 6902 operations as compact JSON text for JSON, YAML and TOML, an
  RFC 5261 `<diff>` document for XML.
- `apply_patch(doc, patch, *, format="json")` — apply an RFC 6902
  operations document (JSON/YAML/TOML) or an RFC 5261 `<diff>` document
  (XML) and return the patched document in the format's canonical form.
  A TOML date-time or null value cannot ride a JSON operation and is
  refused.
- `merge_patch(target, patch, *, format="json")` — apply an RFC 7396
  Merge Patch and return the canonical form of the patched document
  (JSON, YAML and TOML; a TOML merge patch is a TOML document).
- `merge_generate(source, target, *, format="json")` — generate the RFC
  7396 merge patch taking `source` to `target`, as compact JSON text;
  refuses a target carrying a `null` member (JSON/YAML/TOML).
- `merge(base, ours, theirs, *, format="json", identity_attribute=None)`
  — structural three-way merge for JSON, YAML, TOML, XML, HTML, HTML4 and
  HTML5 (`"string"` is refused). Returns a dict: `merged` (the merged
  document in canonical form), `clean` (True when there are no conflicts)
  and `conflicts` — each a dict with `path` (RFC 6901 pointer for the
  tree formats, selector path such as `doc/item[2]/@status` for
  XML/HTML), `reason` (`"value"`, `"add_add"`, `"modify_delete"` or
  `"sequence_overlap"`), `base`, `ours` and `theirs` (strings for
  XML/HTML attribute/text/element values); absent values are `None`. On
  a conflicted merge the best-effort `merged` document keeps `ours` at
  each conflict and applies every non-conflicting `theirs` change. XML
  and HTML align elements by `xml:id` (XML) or `id` (HTML);
  `identity_attribute` selects another identity attribute (bare local
  name, `prefix:name` or Clark `{urn:...}name`) and `""` disables
  identity alignment (ignored by the JSON/YAML/TOML merge).
- `cbor_canonical_form(input)` — RFC 8949 Section 4.2.1 deterministic
  encoding of any well-formed CBOR document (definite or indefinite
  length, preferred or non-preferred serialization): shortest-form
  arguments, map keys sorted bytewise by their deterministic encodings,
  floats in their shortest binary16/32/64 form (every NaN canonical
  `f97e00`; `-0.0` distinct from `+0.0`), definite lengths only. Returns
  `bytes`; `input` is `bytes` or `bytearray`.
- `cbor_canonical_digest(input)` — lowercase SHA-256 hex of the
  deterministic CBOR encoding.
- `cbor_equivalent(first, second)` — True when two CBOR documents share
  one canonical form (maps compare key-order-insensitively, all NaNs are
  equal, integers and floats are different types).
- `cbor_diff(first, second)` — structured data-model comparison: a dict
  with `equivalent` and `differences`, each a dict with `path` (JSON
  Pointer over arrays and text keys), `kind` (`"missing_node"`,
  `"extra_node"`, `"type_mismatch"`, `"value_mismatch"`), `message`,
  `value_a` and `value_b` (diagnostic notation; absent items are `None`).
- `rdfc_canonicalize(input)` — W3C RDF Dataset Canonicalization 1.0
  canonical N-Quads form: blank node relabeling `_:c14n0`, `_:c14n1`,
  ..., canonical N-Quads escaping and statements sorted into code point
  order, one per line ending ` .\n`. `input` is `str` or UTF-8 `bytes`.
- `rdfc_canonical_digest(input)` — lowercase SHA-256 hex of the
  canonical N-Quads form.
- `rdfc_equivalent(first, second)` — True when two N-Quads documents
  describe isomorphic RDF datasets.
- `rdfc_diff(first, second)` — structured statement-level comparison
  over the canonical forms: a dict with `equivalent` and `differences`,
  each a dict with `graph` (`""` for the default graph, otherwise the
  canonical graph term), `kind` (`"missing_quad"` or `"extra_quad"`),
  `message` and `statement` (the canonical N-Quads statement without its
  trailing newline).
- `xml_excl_c14n(xml, *, with_comments=False, inclusive_ns_prefixes=None,
  xpath=None)` — W3C Exclusive XML Canonicalization (REC xml-exc-c14n),
  whole document or an XPath-selected node-set. `inclusive_ns_prefixes`
  is the InclusiveNamespaces PrefixList (`"#default"` for the default
  namespace, otherwise bare prefixes; a trailing `:` is spelling); `xpath`
  is the C14N node-set selection expression.
- `xml_c14n_subset(xml, xpath, *, with_comments=False)` — Canonical XML
  1.1 node-set (subset) canonicalization selected by `xpath`.
- `yaml_multidoc_canonical_form(input)` / `yaml_multidoc_canonical_digest(
  input)` / `yaml_multidoc_digests(input)` / `yaml_multidoc_equivalent(
  first, second)` — YAML multi-document streams: every `---`-separated
  document canonicalized with the single-document canonicalizer and
  concatenated (`""` for a document-less stream; a bare `---` is one null
  document); the digest is the SHA-256 of the canonical stream bytes, and
  `digests` returns the per-document digests in stream order. Equivalence
  is document-count aware.
- `jsonl_canonical_form(input, *, sorted=False)` / `jsonl_canonical_digest(
  input, *, sorted=False)` / `jsonl_digests(input, *, sorted=False)` /
  `jsonl_equivalent(first, second, *, sorted=False)` — JSON Lines /
  NDJSON: one RFC 8785 JCS canonical record per line ending `\n`; the
  digest is SHA-256 of the canonical records joined by `\n` without the
  final terminator (a one-record digest equals `canonical_digest("json",
  record)`). `sorted=True` selects the sorted-set dataset mode (records
  sorted bytewise, a sorted multiset); `False` is order-sensitive.
- `toml_canonical_form(content)` / `toml_canonical_digest(content)` — the
  canonical TOML 1.1 form and its lowercase SHA-256 hex digest.
- `toml_equivalent(first, second, *, profile=None, match=None)` /
  `toml_diff(first, second, *, profile=None, match=None)` — TOML
  data-model equivalence and structured `ComparisonResult` diff; take the
  same optional `profile` and `match` (`key_order`) options as
  `canon.equivalent` / `canon.diff`.
- `jsonld_canonical_rdf(input)` / `jsonld_canonical_digest(input)` /
  `jsonld_equivalent(first, second)` — W3C JSON-LD 1.1 expansion to an
  RDF dataset, canonicalized under RDFC-1.0 (canonical N-Quads, its
  SHA-256 digest, and dataset equivalence). Remote contexts are refused:
  canon never performs network access.
- `agent_payload` — the signing-preimage namespace (mirroring canon-rs
  `agent_payload` and Ruby `Canon::AgentPayload`): `jcs_preimage(payload)`
  / `jcs_preimage_bytes(payload)` (strict RFC 8785 JCS preimage),
  `digest(payload)` (SHA-256 hex of the preimage), `cbor_canonical_form(
  input)` / `cbor_digest(input)` (deterministic CBOR claims),
  `jws_signing_input(header, payload)` / `jws_signing_input_bytes(header,
  payload)` (RFC 7515 Section 5.1 signing input; the header must be a
  JSON object; `_bytes` takes raw payload octets),
  `jwk_thumbprint_preimage(jwk)` / `jwk_thumbprint(jwk)` (RFC 7638
  SHA-256 thumbprint and its canonical JSON preimage; required members
  for `RSA`, `EC`, `OKP` and `oct`), and `base64url(input)` (RFC 7515
  Section 2 without padding). Every helper is also a flat top-level
  export under its canon-rs name (`canon.jcs_preimage`,
  `canon.digest`, `canon.cbor_canonical_form`, `canon.cbor_digest`,
  `canon.jws_signing_input`, `canon.jws_signing_input_bytes`,
  `canon.jwk_thumbprint_preimage`, `canon.jwk_thumbprint`,
  `canon.base64url`). JSON arguments accept `str` or UTF-8 `bytes`; byte
  arguments accept `bytes` or `bytearray`.
- **Wave-2 signing preimages (canon-py#23)** — flat top-level exports
  mirroring the canon-rs wasm face under the exact canon-rs names. The
  create/verify helpers take `backend=""` (or `"test"`), the pluggable
  non-cryptographic test backend for structural round-trips and tamper
  tests (canon performs no key management or cryptography); verification
  functions return JSON text, e.g. `{"valid": true, "reason": null}`.
  Text arguments accept `str` or UTF-8 `bytes`; binary arguments accept
  `bytes` or `bytearray`; JSON-text option arguments accept a JSON string,
  a `dict`/`list`, or `None`; hex path arguments are a sequence of strings.
  - **COSE_Sign1** (`cose_*`): `cose_sig_structure(payload,
    protected_header_bytes, external_aad=None)`,
    `cose_protected_header_encode(header_cbor)`,
    `cose_sign1_create(payload, protected_header_cbor, private_key,
    unprotected_header_cbor=None, external_aad=None, detached=False,
    tagged=False, backend="")`, `cose_sign1_verify(message, public_key,
    external_aad=None, backend="")`, `cose_sign1_verify_detached(message,
    public_key, payload, external_aad=None, backend="")`.
  - **C2PA 2.2 claims** (`c2pa_*`): `c2pa_claim_cbor(claim_cbor)`,
    `c2pa_claim_digest(claim_cbor)`, `c2pa_sig_structure(claim_cbor,
    protected_header_cbor=None)`, `c2pa_sign_claim(claim_cbor,
    protected_header_cbor, private_key, unprotected_header_cbor=None,
    backend="")`, `c2pa_verify_claim(claim_cbor, signature, public_key,
    backend="")`.
  - **SCITT signed statements and RFC 9162 receipts** (`scitt_*`):
    `scitt_inclusion_proof_content(tree_size, leaf_index,
    inclusion_path_hex)`, `scitt_consistency_proof_content(tree_size_1,
    tree_size_2, consistency_path_hex)`,
    `scitt_signed_statement_sig_structure(payload, issuer, subject,
    protected_header_cbor, cwt_claims_cbor=None, external_aad=None)`,
    `scitt_signed_statement(payload, issuer, subject,
    protected_header_cbor, private_key, cwt_claims_cbor=None,
    detached=False, external_aad=None, backend="")`,
    `scitt_verify_signed_statement(message, public_key,
    external_aad=None, backend="")`,
    `scitt_verify_signed_statement_detached(message, public_key, payload,
    external_aad=None, backend="")`,
    `scitt_inclusion_receipt_sig_structure(root, issuer, subject,
    protected_header_cbor, tree_size, leaf_index, inclusion_path_hex,
    cwt_claims_cbor=None, external_aad=None)`,
    `scitt_consistency_receipt_sig_structure(newer_root, issuer, subject,
    protected_header_cbor, tree_size_1, tree_size_2,
    consistency_path_hex, cwt_claims_cbor=None, external_aad=None)`,
    `scitt_inclusion_receipt(root, issuer, subject, protected_header_cbor,
    private_key, tree_size, leaf_index, inclusion_path_hex,
    cwt_claims_cbor=None, detached=False, external_aad=None, backend="")`,
    `scitt_consistency_receipt(newer_root, issuer, subject,
    protected_header_cbor, private_key, tree_size_1, tree_size_2,
    consistency_path_hex, cwt_claims_cbor=None, detached=False,
    external_aad=None, backend="")`, `scitt_verify_receipt(receipt,
    public_key, external_aad=None, backend="")`,
    `scitt_verify_receipt_detached(receipt, public_key, root,
    external_aad=None, backend="")`.
  - **W3C Data Integrity 1.1 proofs** (`data_integrity_*`):
    `data_integrity_proof_configuration(document, proof_options,
    cryptosuite="", contexts_json=None)`,
    `data_integrity_transformed_document(document, cryptosuite,
    contexts_json=None)`, `data_integrity_hash_data(document,
    proof_options, cryptosuite="", contexts_json=None)`,
    `data_integrity_hash_data_hex(document, proof_options, cryptosuite="",
    contexts_json=None)`, `data_integrity_create_proof(document,
    proof_options, private_key, cryptosuite="", contexts_json=None,
    backend="")` (returns the proof JSON text),
    `data_integrity_verify_proof(document, public_key, contexts_json=None,
    backend="")` (returns JSON with `verified`, `cryptosuite`, `reason`,
    `proof_configuration`, `transformed_document`, `hash_data_hex`,
    `proof_bytes_hex` and `verified_document`). `contexts_json` is the
    static offline context map (URL to context document) and accepts a
    dict.
  - **JWS, A2A Agent Cards, signed receipts and PQ delegation**:
    `jws_encode_protected_header(header_json)`,
    `jws_decode_protected_header(encoded)`, `jws_sign(header_json,
    payload_json, private_key, backend="", alg="")`,
    `jws_sign_bytes(header_json, payload, private_key, backend="",
    alg="")`, `jws_verify(protected_header, payload_json, signature,
    public_key, backend="")`, `jws_verify_bytes(protected_header, payload,
    signature, public_key, backend="")`,
    `agent_card_canonical_payload(card_json)`, `agent_card_sign(card_json,
    protected_header_json, private_key, unprotected_header_json="",
    backend="", alg="")`, `agent_card_verify(card_json, signature_json,
    public_key, backend="")`, `signed_receipt_content_id(receipt_json)`,
    `signed_receipt_signature_preimage(receipt_json)`,
    `signed_receipt_sign(receipt_json, private_key, kid,
    signer_public_key="", alg="", backend="")`,
    `signed_receipt_verify(receipt_json, did_documents_json=None,
    trusted_public_keys_json=None, backend="")` (returns JSON `code`,
    `result`, `reason`), `pq_delegation_canonical_bytes(envelope_json)`,
    `pq_delegation_preimage(envelope_json)`,
    `pq_delegation_preimage_hex(envelope_json)`,
    `pq_delegation_composite_kid(ed25519_public_key_hex,
    ml_dsa_65_public_key_hex)`, `pq_delegation_sign(envelope_json,
    ed25519_private_key, ml_dsa_65_private_key, backend="")`,
    `pq_delegation_verify(envelope_json, ed25519_public_key_hex,
    ml_dsa_65_public_key_hex, verification_time, backend="")` (returns
    `VALID`, `MALFORMED`, `KID_MISMATCH`, `SIGNATURE_INVALID` or
    `EXPIRED`; `verification_time` is an integer Unix timestamp).
- **CBOR-LD 1.0** — `cborld_encode(document, options_json=None)` returns
  the tag-51997 CBOR-LD payload bytes and `cborld_decode(payload,
  options_json=None)` returns the JSON-LD document as compact JSON text.
  `options_json` is the options object (`registry_entry`,
  `registry_entry_id`, `registry`, `contexts`, `type_tables`) as a JSON
  string or dict, or `None` for the defaults (published registry entry 1,
  no remote contexts). Remote contexts are refused: supply them in
  `contexts` (a static offline loader; canon performs no network access).

`content`, `first`, `second` and the patch/merge arguments accept `str`
or UTF-8 `bytes` (CBOR and `agent_payload` byte inputs accept `bytes` or
`bytearray`; RDFC and JSON-LD inputs accept `str` or UTF-8 `bytes`).
Every canon-rs refusal (malformed XML/JSON/YAML/TOML/JSON-LD input,
unsupported format, unknown profile, a failed patch operation, an
unrepresentable patch or merge patch, a profile the format rejects,
malformed CBOR or duplicate map keys, malformed N-Quads, an RDFC
work-budget exhaustion, a JSON Lines line error, a size limit, a reader
returning text) is raised as `ValueError` (or `TypeError` for a wrong
argument type / a text-mode reader). Streaming reader, writer and
file-open failures surface the Python exception they raised (`OSError`,
`FileNotFoundError`, ...).

The wheel ships `py.typed` and `_native.pyi` type stubs for the compiled
module, so type checkers see the full API.

### Per-dimension match options and custom profiles

`canon.diff` and `canon.equivalent` accept the canon-rs `CompareOptions`
surface: a preset `profile` name or a `canon.ProfileDefinition`, plus a
`match` mapping of per-dimension options merged over the resolved profile
(Ruby Canon's `match:` hash; explicit `match` entries win over the
profile, which wins over the format defaults). The option names mirror
canon-rs `XmlMatchOptions`, `JsonMatchOptions` / `YamlMatchOptions` and
`TomlMatchOptions`:

- XML and HTML: `text_content` (`strict` / `normalize`), `attribute_values`
  (`strict` / `normalize`), `attribute_order` (`strict` / `ignore`),
  `element_position` (`strict` / `ignore`), `comments` (`strict` /
  `ignore`), `namespace_prefix` (`significant` / `ignore`) and
  `canonicalize_first` (bool). An override starts from the format's
  profile defaults — HTML's default profile normalizes text and ignores
  element position and comments, XML's default profile does not.
- JSON, YAML and TOML: `key_order` (`strict` / `ignore`).
- `string`: no match options (refused).

`ProfileDefinition(name, *, format="xml", match=None)` names a custom
profile: the `match` options resolved over the format's default profile.
Use it with `canon.diff(..., profile=definition)` /
`canon.equivalent(..., profile=definition)` or the definition's own
`diff(format, first, second)` / `equivalent(format, first, second)`
methods; the result carries `profile_definition == name`. A definition
must be used with the format it was built for.

The Ruby-only dimensions canon-rs does not model (`structural_whitespace`,
`attribute_presence`, `preprocessing`) are not accepted in `match`; the
seven named profiles cover the Ruby gem's preset profiles.

## Conformance

`tests/test_canon.py` drives every row of the canon-rs conformance corpus
through the bindings — XML C14N vectors (with and without comments),
JSON JCS vectors and refusals, Ruby's JSON formatter vectors, YAML
canonical forms and refusals, digest stability pins, equivalence across
every profile, structured diffs, and the HTML canonical forms and
equivalence rows. `tests/test_diff_options.py` pins the per-dimension
diff options and custom profile definitions: every canon-rs
`XmlMatchOptions` dimension on XML/HTML (over the format's own profile
defaults), `key_order` on JSON/YAML/TOML, the merge precedence over the
preset profiles, `diff`/`equivalent` agreement and symmetry, and the
refusals.
`tests/test_semantic.py` drives every row of the corpus `semantic_diff`
section (canon-rs 0.1.9: 40 rows across XML, JSON, YAML and HTML,
including the custom-match `comments: ignore` rows) and pins the
semantic API: profiles, `match` options, keyed `match_by` matching,
move/rename detection, thresholds, node limits and the error surface.
`tests/test_identity.py` drives the cross-runtime
`digests`, `patch` and `streaming_digests` sections of the same corpus
(`patch_generate`, `patch_apply`, `merge_apply`, `merge_generate`, plus
the digest stability and digest rows through the streaming lane);
`tests/test_streaming.py` covers the streaming API surface (chunked
reads, chunk-size independence, file paths, writers, error paths);
`tests/test_merge.py` ports the structural merge semantics and conflict
shapes from canon-rs `tests/merge.rs` and `tests/xml_merge.rs` —
including XML/HTML identity alignment, the `identity_attribute` option,
HTML selector paths and TOML merge (canon-rs has no shared corpus section
for the structural merge yet). `tests/test_cbor.py` drives every
row of the corpus `cbor_canonical` section (canon-rs 0.1.11: 24 rows,
hex-encoded CBOR inputs, canonical encodings and digests) and pins the
RFC 8949 Appendix A vectors, Section 4.2.1 map-key ordering, float
shortest forms, NaN equivalence, malformed/duplicate refusals, hazard
limits and the structured diff shapes. `tests/test_rdfc.py` drives
every row of the corpus `rdfc_canonical` section (canon-rs 0.1.11: 12
canonical rows plus the `test074` poison-clique refusal) and pins the
W3C RDFC-1.0 spec examples, canonical N-Quads escaping, blank node
relabeling invariance, N-Quads parse refusals, diff shapes and the
work-budget error. `tests/test_exclusive_c14n.py` drives every row of the
corpus `xml_excl_c14n` (71 rows) and `xml_c14n_subset` (47 rows)
sections and pins the PrefixList, comment, XPath-error and argument
handling. `tests/test_multidoc.py` ports the canon-rs `tests/multidoc.rs`
suite for YAML multi-document streams and JSON Lines (including the
sorted-set mode and line-numbered refusals). `tests/test_toml.py` drives
every row of the corpus `toml_canonical` section (12 rows, three
refusals) and ports the canon-rs `tests/toml.rs` surface (surface-form
equivalence, structured diffs, strict key order, patch/merge round-trips
and hazard limits). `tests/test_jsonld.py` ports the canon-rs
`tests/jsonld.rs` examples (fixed N-Quads digests, blank-node
equivalence, `@json` literals, remote-context refusal and error
mapping); `tests/test_agent_payload.py` pins the RFC 8785 worked
example, the RFC 7638 Section 3.1 RSA thumbprint, deterministic CBOR
claims, the RFC 7515 JWS signing inputs and the base64url RFC 4648
vectors. The corpus is generated from the Ruby gem; the
legacy views under `tests/data/` (`conformance.json`,
`html_conformance.json`) are derived from the pinned
`moxml/conformance` corpus at `CONFORMANCE_REF` by
`scripts/fetch-conformance.sh` (`tools/export_legacy_views.py`) and are
never committed. The `corpus-views` CI job derives them from the pinned
corpus and verifies their SHA-256 pins so a canonical-form change lands
as a red run.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install maturin pytest
.venv/bin/python -m maturin develop      # builds canon._native into the venv
.venv/bin/python -m pytest
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

The engines are compiled from the bundled sources of the `leptris`,
`yeptris` and `teptris` crates (canon-rs's `vendored` feature): a C
compiler is the only requirement — no cmake, no system libraries, no
library paths.

## Cross-runtime identity

The shared canon-rs conformance corpus (`tests/data/`) carries the
cross-runtime `digests`, `patch`, `streaming_digests`, `cbor_canonical`,
`rdfc_canonical`, `xml_c14n`, `xml_excl_c14n`, `xml_c14n_subset` and
`toml_canonical` sections; `tests/test_identity.py` asserts the first
three through the bindings, `tests/test_cbor.py`,
`tests/test_rdfc.py`, `tests/test_exclusive_c14n.py` and
`tests/test_toml.py` assert the remaining sections, and CI calls
the reusable `moxml/canon-rs` identity workflow (Ruby gem, Rust crate
and these Python bindings against the same corpus).

## Conformance report

`scripts/conformance_adapter.py` is the Python adapter for the moxml
conformance runner (moxml/conformance#2). It speaks
`moxml-conformance-adapter/1` over newline-delimited JSON-RPC 2.0 on
stdin/stdout, imports the built `canon` package (build and install the
wheel first) and declares only the capabilities the shipped canon-py
surface implements: canonicalize (JSON JCS and Ruby formatter lanes, XML,
HTML, YAML, CBOR, N-Quads), digest (in-memory and the streaming lane),
equivalence profiles, structured and semantic diff, RFC 6902/7396/5261
patch and merge-patch, CBOR and RDFC-1.0 (including the RDFC-1.0 issued
identifiers map), plus the signing preimages (JCS preimage, JWK thumbprint
and JWS signing input) composed from the runtime's JCS/SHA-256 primitives.
JSON-LD, TOML, packages, Exclusive/Subset C14N, `profile/spec-bytes` and
the hazard classes the runtime does not bound (XML/HTML/JSON/YAML depth and
node count, entity expansion, file size, streaming buffer) are not
declared, so those cases are reported as capability skips rather than
false passes or failures.

The corpus is pinned by `scripts/fetch-conformance-corpus.sh`
(`CONFORMANCE_REF=17fbe6c21a99274dc9d63e5f22c338ff2393e849`, corpus 0.1.0,
digest `sha256:5d802a81a0cf26956d6036c81c46abfafc75cc6b635346721df3f32b20556a11`,
954 cases and 36 hazard cases), which extracts to `vendor/conformance` and records the pin in
`vendor/.pin-conformance-corpus.json`. Run the report locally with:

```bash
python3 -m venv .venv && .venv/bin/pip install maturin
.venv/bin/maturin build --release --locked --out dist
.venv/bin/pip install dist/*.whl
bash scripts/fetch-conformance-corpus.sh
.venv/bin/python vendor/conformance/tools/conformance_runner.py \
  --corpus vendor/conformance run \
  --adapter ".venv/bin/python scripts/conformance_adapter.py" \
  --corpus-commit "$(git rev-parse HEAD)" \
  --out conformance-report.json
.venv/bin/python vendor/conformance/tools/verify_report.py \
  conformance-report.json --corpus vendor/conformance
```

`.github/workflows/conformance-report.yml` runs the same pinned report on
pushes to `main`, pull requests and `workflow_dispatch`, verifies it and
uploads `conformance-report.json` as the `conformance-report` artifact.
`release.yml` runs a `conformance-report` job (on `workflow_dispatch`,
published `release` events and its PR rehearsal) and gates publishing on
it (`publish` `needs: [build, sdist, conformance-report]`); `publish`
itself stays dispatch-only.

## Version pinning

The conformance artifacts and dependency pins are driven by the
`moxml/conformance` version registry (`registry/versions.json` and
`registry/parity-matrix.json`; moxml/conformance#3):

- `scripts/fetch-conformance.sh` pins `CONFORMANCE_REF` and the
  `PARITY_MATRIX_SHA256` checksum of `dist/parity-matrix.json`; the
  parity test (`tests/test_parity_surface.py`) asserts the manifest's
  runtime version is this package's `pyproject.toml` version and every
  Python `shipped` operation is exported.
- `scripts/fetch-conformance-corpus.sh` pins `CONFORMANCE_REF` plus
  `CORPUS_DIGEST` for the conformance report gate.
- `Cargo.toml` and `Cargo.lock` pin the `canon-rs` release the bindings
  wrap.

Bump procedure: land the registry change in moxml/conformance first
(the package source version and the parity rows), then update
`CONFORMANCE_REF` and the checksum constants here to that merge commit,
bump the package version in `pyproject.toml` and `Cargo.toml`, and let
`release.yml` publish; after publish the registry's `released_version`
is synced to the new version.

## Release

`release.yml` builds the 14-platform wheel matrix (the semalume matrix) and
publishes to PyPI through Trusted Publishing on a dispatch; the PyPI
project registers this repository, `release.yml` and no environment as its
trusted publisher. Versions are bumped in `pyproject.toml` and `Cargo.toml`
together before dispatching.
