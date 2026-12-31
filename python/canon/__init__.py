"""canon — the Python runtime of the canon contract.

Canonical forms, canonical SHA-256 digests (in-memory and streaming),
canonical-equivalence comparison with structured differences, the
semantic tree diff (signature-based matching producing INSERT / DELETE /
UPDATE / MOVE operations), the standard patch formats (RFC 6902 JSON
Patch, RFC 7396 JSON Merge Patch, RFC 5261 XML Patch), the structural
three-way merge, deterministic CBOR (RFC 8949 Section 4.2.1) and RDF
Dataset Canonicalization 1.0 (RDFC-1.0 for N-Quads) for XML, JSON, YAML
and HTML, byte-identical to the Ruby ``canon`` gem through PyO3 bindings
over canon-rs (the one Rust implementation of the contract).
"""

from ._native import (
    DEFAULT_CHUNK_SIZE,
    ComparisonResult,
    Difference,
    ProfileDefinition,
    SemanticDifference,
    SemanticDiffResult,
    apply_patch,
    canonical_bytes,
    canonical_digest,
    canonical_form,
    canonicalize_file,
    canonicalize_io,
    cbor_canonical_digest,
    cbor_canonical_form,
    cbor_diff,
    cbor_equivalent,
    diff,
    digest_file,
    digest_io,
    equivalent,
    jcs_canonicalize,
    merge,
    merge_generate,
    merge_patch,
    patch,
    rdfc_canonical_digest,
    rdfc_canonicalize,
    rdfc_diff,
    rdfc_equivalent,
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
    "ProfileDefinition",
    "SemanticDifference",
    "SemanticDiffResult",
    "apply_patch",
    "canonical_bytes",
    "canonical_digest",
    "canonical_form",
    "canonicalize_file",
    "canonicalize_io",
    "cbor_canonical_digest",
    "cbor_canonical_form",
    "cbor_diff",
    "cbor_equivalent",
    "diff",
    "digest_file",
    "digest_io",
    "equivalent",
    "jcs_canonicalize",
    "merge",
    "merge_generate",
    "merge_patch",
    "patch",
    "rdfc_canonical_digest",
    "rdfc_canonicalize",
    "rdfc_diff",
    "rdfc_equivalent",
    "ruby_canonical_digest",
    "ruby_canonical_form",
    "semantic_diff",
    "semantic_diff_json",
    "semantic_equivalent",
    "version",
]

__version__ = version()
