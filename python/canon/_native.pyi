"""Type stubs for canon._native, the compiled PyO3 module."""

from typing import Any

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
