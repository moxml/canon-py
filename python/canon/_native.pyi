"""Type stubs for canon._native, the compiled PyO3 module."""

from typing import Any, BinaryIO
import os

DEFAULT_CHUNK_SIZE: int

class Difference:
    """One structured difference between two documents."""

    @property
    def path(self) -> str: ...
    @property
    def dimension(self) -> str: ...
    @property
    def code(self) -> str: ...
    @property
    def reason(self) -> str: ...
    @property
    def value_a(self) -> Any: ...
    @property
    def value_b(self) -> Any: ...
    @property
    def normative(self) -> bool: ...
    def to_dict(self) -> dict[str, Any]: ...

class ComparisonResult:
    """The structured comparison of two documents under a profile."""

    @property
    def format(self) -> str: ...
    @property
    def profile(self) -> str: ...
    @property
    def profile_definition(self) -> str | None: ...
    @property
    def equivalent(self) -> bool: ...
    @property
    def differences(self) -> list[Difference]: ...
    @property
    def summary(self) -> str: ...
    def is_equivalent(self) -> bool: ...
    def normative_differences(self) -> list[Difference]: ...
    def informative_differences(self) -> list[Difference]: ...
    def to_dict(self) -> dict[str, Any]: ...
    def __len__(self) -> int: ...

class SemanticDifference:
    """One difference in a semantic tree diff (Ruby Canon's semantic DiffNode)."""

    @property
    def path(self) -> str | None: ...
    @property
    def dimension(self) -> str: ...
    @property
    def reason(self) -> str: ...
    @property
    def normative(self) -> bool: ...
    @property
    def serialized_before(self) -> str | None: ...
    @property
    def serialized_after(self) -> str | None: ...
    @property
    def attributes_before(self) -> dict[str, str] | None: ...
    @property
    def attributes_after(self) -> dict[str, str] | None: ...
    def to_dict(self) -> dict[str, Any]: ...

class SemanticDiffResult:
    """The semantic tree diff of two documents under a profile."""

    @property
    def format(self) -> str: ...
    @property
    def profile(self) -> str: ...
    @property
    def profile_definition(self) -> str | None: ...
    @property
    def equivalent(self) -> bool: ...
    @property
    def summary(self) -> str: ...
    @property
    def differences(self) -> list[SemanticDifference]: ...
    @property
    def operations(self) -> list[dict[str, Any]]: ...
    @property
    def statistics(self) -> dict[str, Any]: ...
    @property
    def matches(self) -> list[dict[str, Any]]: ...
    @property
    def matcher(self) -> dict[str, Any]: ...
    def is_equivalent(self) -> bool: ...
    def normative_differences(self) -> list[SemanticDifference]: ...
    def informative_differences(self) -> list[SemanticDifference]: ...
    def operations_of(self, kind: str) -> list[dict[str, Any]]: ...
    def to_dict(self) -> dict[str, Any]: ...
    def __len__(self) -> int: ...

def version() -> str:
    """The canon-py package version."""
def canonical_form(
    format: str,
    content: str | bytes,
    *,
    with_comments: bool = False,
) -> str:
    """The canonical form of `content` in `format`.

    Inclusive C14N 1.1 for XML (comments dropped unless `with_comments`),
    RFC 8785 JCS for JSON, the key-sorted YAML form, the HTML canonical
    form.
    """
def canonical_bytes(format: str, content: str | bytes) -> bytes:
    """The canonical form as UTF-8 bytes."""
def canonical_digest(format: str, content: str | bytes) -> str:
    """Lowercase SHA-256 hex of the canonical form."""
def ruby_canonical_form(format: str, content: str | bytes) -> str:
    """Ruby `Canon.format` parity (JSON: Ruby's sorted pretty formatter)."""
def ruby_canonical_digest(format: str, content: str | bytes) -> str:
    """Ruby `Canon.digest` parity: lowercase SHA-256 hex of `ruby_canonical_form`."""
def jcs_canonicalize(content: str | bytes) -> str:
    """RFC 8785 JCS canonicalization of JSON text."""
def equivalent(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str = "default",
) -> bool:
    """True when `first` and `second` are canonically equivalent under `profile`."""
def diff(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str = "default",
) -> ComparisonResult:
    """The structured comparison of `first` and `second` under `profile`."""
def semantic_diff(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str = "default",
    similarity_threshold: float = 0.95,
    hash_matching: bool = True,
    similarity_matching: bool = True,
    propagation: bool = True,
    match_by: str | None = None,
    rename_detection: bool = False,
    rename_threshold: float = 0.9,
    move_matching: bool = False,
    max_node_count: int = 100000,
    match: dict[str, str] | None = None,
) -> SemanticDiffResult:
    """The semantic tree diff of `first` and `second` in `format`.

    Signature and subtree-hash matching reports INSERT / DELETE / UPDATE /
    MOVE operations and Ruby Canon's semantic DiffNodes. `match_by` is an
    XML attribute name or JSON/YAML field path; `match` carries XML/HTML
    per-dimension options (`comments`, `attribute_order`,
    `attribute_values`, `text_content`, `element_position`).
    """
def semantic_diff_json(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str = "default",
    similarity_threshold: float = 0.95,
    hash_matching: bool = True,
    similarity_matching: bool = True,
    propagation: bool = True,
    match_by: str | None = None,
    rename_detection: bool = False,
    rename_threshold: float = 0.9,
    move_matching: bool = False,
    max_node_count: int = 100000,
    match: dict[str, str] | None = None,
) -> str:
    """The semantic tree diff as compact JSON text (the Ruby semantic result shape)."""
def semantic_equivalent(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str = "default",
    similarity_threshold: float = 0.95,
    hash_matching: bool = True,
    similarity_matching: bool = True,
    propagation: bool = True,
    match_by: str | None = None,
    rename_detection: bool = False,
    rename_threshold: float = 0.9,
    move_matching: bool = False,
    max_node_count: int = 100000,
    match: dict[str, str] | None = None,
) -> bool:
    """True when `first` and `second` are semantically equivalent in `format`."""
def patch(a: str | bytes, b: str | bytes, *, format: str = "json") -> str:
    """Generate a patch document taking `a` to `b` in `format`.

    RFC 6902 JSON Patch operations as compact JSON text for JSON and YAML,
    an RFC 5261 `<diff>` document for XML.
    """
def apply_patch(
    doc: str | bytes,
    patch: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Apply a patch document to `doc` and return the patched canonical form.

    `patch` is a JSON operations document for JSON/YAML, or an RFC 5261
    `<diff>` document for XML.
    """
def merge_patch(
    target: str | bytes,
    patch: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Apply an RFC 7396 JSON Merge Patch and return the patched canonical form."""
def merge_generate(
    source: str | bytes,
    target: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Generate the RFC 7396 merge patch taking `source` to `target`, as compact JSON text."""
def merge(
    base: str | bytes,
    ours: str | bytes,
    theirs: str | bytes,
    *,
    format: str = "json",
) -> dict[str, Any]:
    """Structurally merge `base`, `ours` and `theirs` in `format` (JSON or YAML).

    Returns a dict with `merged` (canonical form), `clean` (True when there
    are no conflicts), and `conflicts` (a list of dicts with `path`,
    `reason`, `base`, `ours`, `theirs`; absent values are None).
    """

_Path = str | bytes | os.PathLike[str] | os.PathLike[bytes]

def digest_io(
    file_like: BinaryIO | bytes | bytearray | str,
    format: str,
    *,
    chunk_size: int = ...,
) -> str:
    """Streaming canonical digest: hash the canonical form in `format` while reading chunks.

    `file_like` is a binary file-like object whose `read(chunk_size)` returns
    `bytes`, or the document content as `bytes`, `bytearray` or `str`
    (UTF-8). Reads are `chunk_size` bytes at a time (default
    `DEFAULT_CHUNK_SIZE`, 64 KiB). The digest equals
    `canonical_digest(format, whole)` for XML, YAML and HTML (JCS for JSON).
    """
def digest_file(
    path: _Path,
    format: str,
    *,
    chunk_size: int = ...,
) -> str:
    """Streaming canonical digest of a file path (see `digest_io`)."""
def canonicalize_io(
    reader: BinaryIO | bytes | bytearray | str,
    writer: BinaryIO | bytearray,
    format: str,
    *,
    chunk_size: int = ...,
    with_comments: bool = False,
) -> None:
    """Streaming canonical writer: canonical bytes from `reader` into `writer`.

    `reader` is a binary file-like object (`read(n)` returning `bytes`) or
    the document content as `bytes`, `bytearray` or `str`; `writer` is a
    binary file-like object (`write(bytes)`) or a `bytearray` to extend.
    The bytes written equal `canonical_form(format, whole)`.
    """
def canonicalize_file(
    src_path: _Path,
    dst_path: _Path,
    format: str,
    *,
    chunk_size: int = ...,
    with_comments: bool = False,
) -> None:
    """Streaming canonical writer from a source file path to a destination path."""
