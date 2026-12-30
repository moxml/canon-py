# canon-py

The Python runtime of [canon](https://github.com/moxml/canon) — canonical
forms, canonical SHA-256 digests and canonical-equivalence comparison
with structured differences for XML, JSON, YAML and HTML, bound through
**PyO3**.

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

# Ruby Canon.format / Canon.digest parity (JSON differs: Ruby's sorted
# pretty formatter, not JCS)
canon.ruby_canonical_form("json", '{"b": 2, "a": 1}')  # {\n  "a": 1,\n  "b": 2\n}
canon.ruby_canonical_digest("yaml", "a: 1\n")

# RFC 8785 alone
canon.jcs_canonicalize('{ "a": 1 }')                    # {"a":1}

# Equivalence and structured differences
canon.equivalent("xml", "<r><a/></r>", "<r><a></a></r>")      # True
canon.equivalent("json", '{"a":1,"b":2}', '{"b":2,"a":1}', profile="strict")  # False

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
```

## Surface

- `canonical_form(format, content, *, with_comments=False)` — Inclusive
  C14N 1.1 for XML (comments dropped unless `with_comments`), RFC 8785 JCS
  for JSON, the key-sorted YAML form, the HTML canonical form. `format` is
  `"xml"`, `"json"`, `"yaml"`, `"html"`, `"html4"`, `"html5"` (or
  `"string"`, comparison-only — refused here).
- `canonical_bytes(format, content)` — the canonical form as UTF-8 bytes.
- `canonical_digest(format, content)` — lowercase SHA-256 hex of the
  canonical form (matches `Canon.digest_xml` / `Canon.digest_yaml`; for
  JSON, the digest of the JCS form).
- `ruby_canonical_form(format, content)` / `ruby_canonical_digest(format,
  content)` — exact `Canon.format` / `Canon.digest` parity for every format
  (JSON: Ruby's sorted pretty formatter).
- `jcs_canonicalize(content)` — RFC 8785 alone; refuses duplicate keys,
  lone surrogates, integers beyond 2^53 and non-finite numbers.
- `equivalent(format, first, second, *, profile="default")` — canonical
  equivalence under a profile: `default`, `strict`, `rendered` (XML/HTML
  only), `spec_friendly`, `content_only`, `html4` / `html5` (HTML only).
- `diff(format, first, second, *, profile="default")` — a
  `ComparisonResult`: `format`, `profile`, `profile_definition`,
  `equivalent`, `differences`, `summary`, with `is_equivalent()`,
  `normative_differences()`, `informative_differences()`, `to_dict()` and
  `len()`.
- `Difference` — `path`, `dimension`, `code` (Ruby Canon's snake_case
  diff codes), `reason`, `value_a`, `value_b`, `normative`, `to_dict()`.

`content`, `first` and `second` accept `str` or UTF-8 `bytes`. Every
refusal (malformed input, unsupported format, unknown profile, a profile
the format rejects) is raised as `ValueError`; a wrong argument type is a
`TypeError`.

The per-dimension custom match options of the Rust crate
(`XmlMatchOptions`, `ProfileDefinition`) are not bound yet; the seven
profiles above cover the Ruby gem's named profiles.

## Conformance

`tests/test_canon.py` drives every row of the canon-rs conformance corpus
through the bindings — XML C14N vectors (with and without comments),
JSON JCS vectors and refusals, Ruby's JSON formatter vectors, YAML
canonical forms and refusals, digest stability pins, equivalence across
every profile, structured diffs, and the HTML canonical forms and
equivalence rows. The corpus is generated from the Ruby gem; the dataset
under `tests/data/` is a snapshot of `moxml/canon-rs`
`tests/fixtures/{conformance,html_conformance}.json`, and the
`corpus-drift` CI job compares the snapshot against canon-rs main so a
canonical-form change on any side lands as a red run.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install maturin pytest
.venv/bin/python -m maturin develop      # builds canon._native into the venv
.venv/bin/python -m pytest
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

The engines are compiled from the bundled sources of the `leptris` and
`yeptris` crates (canon-rs's `vendored` feature): a C compiler is the only
requirement — no cmake, no system libraries, no library paths.

## Cross-runtime identity

The shared canon-rs conformance corpus (`tests/data/`) carries the
cross-runtime `digests` section; `tests/test_identity.py` asserts it through
the bindings, and CI calls the reusable `moxml/canon-rs` identity workflow
(Ruby gem, Rust crate and these Python bindings against the same corpus).

## Release

`release.yml` builds the 14-platform wheel matrix (the semalume matrix) and
publishes to PyPI through Trusted Publishing on a dispatch; the PyPI
project registers this repository, `release.yml` and no environment as its
trusted publisher. Versions are bumped in `pyproject.toml` and `Cargo.toml`
together before dispatching.
