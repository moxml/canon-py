"""canon — the Python runtime of the canon contract.

Canonical forms, canonical SHA-256 digests (in-memory and streaming),
canonical-equivalence comparison with structured differences, the
semantic tree diff (signature-based matching producing INSERT / DELETE /
UPDATE / MOVE operations), the standard patch formats (RFC 6902 JSON
Patch, RFC 7396 JSON Merge Patch, RFC 5261 XML Patch) and the structural
three-way merge for XML, JSON, YAML and HTML, byte-identical to the Ruby
``canon`` gem through PyO3 bindings over canon-rs (the one Rust
implementation of the contract).
"""

from ._native import (
    DEFAULT_CHUNK_SIZE,
    ComparisonResult,
    Difference,
    SemanticDifference,
    SemanticDiffResult,
    apply_patch,
    canonical_bytes,
    canonical_digest,
    canonical_form,
    canonicalize_file,
    canonicalize_io,
    diff,
    digest_file,
    digest_io,
    equivalent,
    jcs_canonicalize,
    merge,
    merge_generate,
    merge_patch,
    patch,
    ruby_canonical_digest,
    ruby_canonical_form,
    semantic_diff,
    semantic_diff_json,
    semantic_equivalent,
    version,
)

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "ComparisonResult",
    "Difference",
    "SemanticDifference",
    "SemanticDiffResult",
    "apply_patch",
    "canonical_bytes",
    "canonical_digest",
    "canonical_form",
    "canonicalize_file",
    "canonicalize_io",
    "diff",
    "digest_file",
    "digest_io",
    "equivalent",
    "jcs_canonicalize",
    "merge",
    "merge_generate",
    "merge_patch",
    "patch",
    "ruby_canonical_digest",
    "ruby_canonical_form",
    "semantic_diff",
    "semantic_diff_json",
    "semantic_equivalent",
    "version",
]

__version__ = version()
