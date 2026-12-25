"""canon — the Python runtime of the canon contract.

Canonical forms, canonical SHA-256 digests and canonical-equivalence
comparison with structured differences for XML, JSON, YAML and HTML,
byte-identical to the Ruby ``canon`` gem through PyO3 bindings over
canon-rs (the one Rust implementation of the contract).
"""

from ._native import (
    ComparisonResult,
    Difference,
    canonical_bytes,
    canonical_digest,
    canonical_form,
    diff,
    equivalent,
    jcs_canonicalize,
    ruby_canonical_digest,
    ruby_canonical_form,
    version,
)

__all__ = [
    "ComparisonResult",
    "Difference",
    "canonical_bytes",
    "canonical_digest",
    "canonical_form",
    "diff",
    "equivalent",
    "jcs_canonicalize",
    "ruby_canonical_digest",
    "ruby_canonical_form",
    "version",
]

__version__ = version()
