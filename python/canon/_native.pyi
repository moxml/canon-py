"""Type stubs for canon._native, the compiled PyO3 module."""

from typing import Any, BinaryIO
import os

DEFAULT_CHUNK_SIZE: int

class ProfileDefinition:
    """A named custom match profile: per-dimension options over the format defaults."""

    def __init__(
        self,
        name: str,
        *,
        format: str = "xml",
        match: dict[str, str | bool] | None = None,
    ) -> None: ...
    @property
    def name(self) -> str: ...
    @property
    def format(self) -> str: ...
    @property
    def options(self) -> dict[str, str | bool]: ...
    def diff(
        self,
        format: str,
        first: str | bytes,
        second: str | bytes,
    ) -> ComparisonResult: ...
    def equivalent(
        self,
        format: str,
        first: str | bytes,
        second: str | bytes,
    ) -> bool: ...
    def to_dict(self) -> dict[str, Any]: ...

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
    RFC 8785 JCS for JSON, the key-sorted YAML form, the canonical TOML
    form, the HTML canonical form.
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
    profile: str | ProfileDefinition | None = None,
    match: dict[str, str | bool] | None = None,
) -> bool:
    """True when `first` and `second` are canonically equivalent under `profile`.

    `profile` is a preset profile name or a `ProfileDefinition` (the
    `default` profile when omitted). `match` carries per-dimension
    options merged over the profile: XML/HTML `text_content`,
    `attribute_values`, `attribute_order`, `element_position`,
    `comments`, `namespace_prefix`, `canonicalize_first`; JSON/YAML/TOML
    `key_order`.
    """
def diff(
    format: str,
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str | ProfileDefinition | None = None,
    match: dict[str, str | bool] | None = None,
) -> ComparisonResult:
    """The structured comparison of `first` and `second` under `profile`.

    `profile` is a preset profile name or a `ProfileDefinition` (the
    `default` profile when omitted). `match` carries per-dimension
    options merged over the profile: XML/HTML `text_content`,
    `attribute_values`, `attribute_order`, `element_position`,
    `comments`, `namespace_prefix`, `canonicalize_first`; JSON/YAML/TOML
    `key_order`.
    """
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
    match: dict[str, str | bool] | None = None,
) -> SemanticDiffResult:
    """The semantic tree diff of `first` and `second` in `format`.

    Signature and subtree-hash matching reports INSERT / DELETE / UPDATE /
    MOVE operations and Ruby Canon's semantic DiffNodes. `match_by` is an
    XML attribute name or JSON/YAML field path; `match` carries XML/HTML
    per-dimension options (`comments`, `attribute_order`,
    `attribute_values`, `text_content`, `element_position`,
    `namespace_prefix`, `canonicalize_first`).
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
    match: dict[str, str | bool] | None = None,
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
    match: dict[str, str | bool] | None = None,
) -> bool:
    """True when `first` and `second` are semantically equivalent in `format`."""
def patch(a: str | bytes, b: str | bytes, *, format: str = "json") -> str:
    """Generate a patch document taking `a` to `b` in `format`.

    RFC 6902 JSON Patch operations as compact JSON text for JSON, YAML and
    TOML, an RFC 5261 `<diff>` document for XML.
    """
def apply_patch(
    doc: str | bytes,
    patch: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Apply a patch document to `doc` and return the patched canonical form.

    `patch` is a JSON operations document for JSON/YAML/TOML, or an RFC
    5261 `<diff>` document for XML.
    """
def merge_patch(
    target: str | bytes,
    patch: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Apply an RFC 7396 JSON Merge Patch and return the patched canonical form.

    Accepts the tree formats JSON, YAML and TOML.
    """
def merge_generate(
    source: str | bytes,
    target: str | bytes,
    *,
    format: str = "json",
) -> str:
    """Generate the RFC 7396 merge patch taking `source` to `target`, as compact JSON text.

    Accepts the tree formats JSON, YAML and TOML; refuses a target carrying
    a `null` member.
    """
def merge(
    base: str | bytes,
    ours: str | bytes,
    theirs: str | bytes,
    *,
    format: str = "json",
    identity_attribute: str | None = None,
) -> dict[str, Any]:
    """Structurally merge `base`, `ours` and `theirs` in `format`.

    `format` is `json`, `yaml`, `toml`, `xml`, `html`, `html4` or `html5`.
    Returns a dict with `merged` (canonical form), `clean` (True when there
    are no conflicts), and `conflicts` (a list of dicts with `path`,
    `reason`, `base`, `ours`, `theirs`; absent values are None).

    XML and HTML align elements by `xml:id` (XML) or `id` (HTML);
    `identity_attribute` selects another identity attribute (bare local
    name, `prefix:name` or Clark `{urn:...}name`) and `""` disables
    identity alignment. It is ignored by the JSON/YAML/TOML merge.
    """
def cbor_canonical_form(input: bytes | bytearray) -> bytes:
    """The RFC 8949 Section 4.2.1 deterministic encoding of any well-formed CBOR input.

    Accepts definite or indefinite length and preferred or non-preferred
    serialization; re-encodes with shortest-form arguments, map keys in
    bytewise lexicographic order of their deterministic encodings, floats
    in their shortest binary16/32/64 form (every NaN canonical `f97e00`)
    and definite lengths only. Refuses malformed CBOR, duplicate map keys
    and input past the nesting depth (128) or node count (1,000,000)
    limits.
    """
def cbor_canonical_digest(input: bytes | bytearray) -> str:
    """Lowercase SHA-256 hex of the deterministic CBOR encoding of `input`."""
def cbor_equivalent(
    first: bytes | bytearray,
    second: bytes | bytearray,
) -> bool:
    """True when two CBOR documents share one canonical form.

    Maps compare key-order-insensitively, all NaNs are equal, `-0.0` and
    `+0.0` are distinct, and integers and floats are different types.
    """
def cbor_diff(
    first: bytes | bytearray,
    second: bytes | bytearray,
) -> dict[str, Any]:
    """Structured comparison of two CBOR documents over the data model.

    Returns a dict with `equivalent` and `differences` (each a dict with
    `path`, `kind` — `missing_node`, `extra_node`, `type_mismatch` or
    `value_mismatch` — `message`, `value_a`, `value_b`; absent items are
    None).
    """
def rdfc_canonicalize(input: str | bytes) -> str:
    """The W3C RDF Dataset Canonicalization 1.0 canonical N-Quads form of `input`.

    Canonical blank node labels (`_:c14n0`, `_:c14n1`, ...), canonical
    N-Quads escaping and statements sorted into code point order, one per
    line ending ` .\\n`. Refuses malformed N-Quads, datasets that exhaust
    the Hash N-Degree Quads work budget and input past the quad count
    (1,000,000) or recursion depth (512) limits.
    """
def rdfc_canonical_digest(input: str | bytes) -> str:
    """Lowercase SHA-256 hex of the canonical N-Quads form of `input`."""
def rdfc_equivalent(first: str | bytes, second: str | bytes) -> bool:
    """True when two N-Quads documents describe equivalent RDF datasets."""
def rdfc_diff(first: str | bytes, second: str | bytes) -> dict[str, Any]:
    """Structured comparison of two N-Quads documents over their canonical forms.

    Returns a dict with `equivalent` and `differences` (each a dict with
    `graph` — `""` for the default graph, otherwise the canonical graph
    term — `kind` — `missing_quad` or `extra_quad` — `message` and
    `statement`).
    """
def xml_excl_c14n(
    xml: str | bytes,
    *,
    with_comments: bool = False,
    inclusive_ns_prefixes: list[str] | tuple[str, ...] | None = None,
    xpath: str | bytes | None = None,
) -> str:
    """W3C Exclusive XML Canonicalization (REC xml-exc-c14n) of `xml`.

    `with_comments` retains comments; `inclusive_ns_prefixes` is the
    InclusiveNamespaces PrefixList (`"#default"` for the default namespace,
    otherwise bare prefixes); `xpath` is the C14N node-set selection
    expression (`None` canonicalizes the whole document).
    """
def xml_c14n_subset(
    xml: str | bytes,
    xpath: str | bytes,
    *,
    with_comments: bool = False,
) -> str:
    """Canonical XML 1.1 node-set (subset) canonicalization selected by `xpath`."""
def yaml_multidoc_canonical_form(input: str | bytes) -> str:
    """The canonical form of a YAML multi-document stream (every document canonicalized and concatenated)."""
def yaml_multidoc_canonical_digest(input: str | bytes) -> str:
    """Lowercase SHA-256 hex digest of the canonical YAML multi-document stream."""
def yaml_multidoc_digests(input: str | bytes) -> list[str]:
    """Per-document lowercase SHA-256 hex digests of a YAML multi-document stream, in stream order."""
def yaml_multidoc_equivalent(first: str | bytes, second: str | bytes) -> bool:
    """Document-count-aware YAML multi-document stream equivalence."""
def jsonl_canonical_form(input: str | bytes, *, sorted: bool = False) -> str:
    """The canonical JSON Lines form: one RFC 8785 JCS record per line, each ending in `\\n`.

    `sorted=True` selects the sorted-set dataset mode (records sorted
    bytewise, a sorted multiset); `False` is order-sensitive.
    """
def jsonl_canonical_digest(input: str | bytes, *, sorted: bool = False) -> str:
    """Lowercase SHA-256 hex digest of the canonical JSON Lines stream."""
def jsonl_digests(input: str | bytes, *, sorted: bool = False) -> list[str]:
    """Per-record lowercase SHA-256 hex digests of the canonical JSON Lines records."""
def jsonl_equivalent(
    first: str | bytes,
    second: str | bytes,
    *,
    sorted: bool = False,
) -> bool:
    """JSON Lines equivalence: order-sensitive by default, sorted multiset with `sorted=True`."""
def toml_canonical_form(content: str | bytes) -> str:
    """The canonical TOML form of `content`."""
def toml_canonical_digest(content: str | bytes) -> str:
    """Lowercase SHA-256 hex digest of the canonical TOML form."""
def toml_equivalent(
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str | ProfileDefinition | None = None,
    match: dict[str, str | bool] | None = None,
) -> bool:
    """True when two TOML documents share one canonical form.

    Takes the same `profile` and `match` (`key_order`) options as
    `canon.equivalent`.
    """
def toml_diff(
    first: str | bytes,
    second: str | bytes,
    *,
    profile: str | ProfileDefinition | None = None,
    match: dict[str, str | bool] | None = None,
) -> ComparisonResult:
    """Structured data-model diff of two TOML documents as a `ComparisonResult`."""
def jsonld_canonical_rdf(input: str | bytes) -> str:
    """The canonical N-Quads form of the RDF dataset a JSON-LD 1.1 document expands to.

    Remote contexts are refused: canon never performs network access.
    """
def jsonld_canonical_digest(input: str | bytes) -> str:
    """Lowercase SHA-256 hex digest of the canonical N-Quads form of a JSON-LD document's RDF dataset."""
def jsonld_equivalent(first: str | bytes, second: str | bytes) -> bool:
    """True when two JSON-LD documents describe the same RDF dataset."""
def jcs_preimage(payload: str | bytes) -> str:
    """The strict RFC 8785 JCS canonical preimage of an agent payload."""
def jcs_preimage_bytes(payload: bytes | bytearray) -> str:
    """The strict RFC 8785 JCS canonical preimage of a UTF-8 JSON byte payload."""
def digest(payload: str | bytes) -> str:
    """Lowercase SHA-256 hex digest of the JCS preimage of an agent payload."""
def cbor_digest(input: bytes | bytearray) -> str:
    """Lowercase SHA-256 hex digest of the deterministic CBOR encoding (agent-payload alias)."""
def jws_signing_input(header: str | bytes, payload: str | bytes) -> str:
    """The RFC 7515 Section 5.1 JWS signing input over a JSON header and JSON payload."""
def jws_signing_input_bytes(
    header: str | bytes, payload: bytes | bytearray
) -> str:
    """The RFC 7515 Section 5.1 JWS signing input over a JSON header and raw payload octets."""
def jwk_thumbprint_preimage(jwk: str | bytes) -> str:
    """The RFC 7638 Section 3 step-1 canonical JSON preimage of a JWK thumbprint."""
def jwk_thumbprint(jwk: str | bytes) -> str:
    """The RFC 7638 SHA-256 JWK thumbprint (unpadded base64url)."""
def base64url(input: bytes | bytearray) -> str:
    """RFC 7515 Section 2 base64url without padding."""

class _AgentPayload:
    @staticmethod
    def jcs_preimage(payload: str | bytes) -> str: ...
    @staticmethod
    def jcs_preimage_bytes(payload: bytes | bytearray) -> str: ...
    @staticmethod
    def digest(payload: str | bytes) -> str: ...
    @staticmethod
    def cbor_canonical_form(input: bytes | bytearray) -> bytes: ...
    @staticmethod
    def cbor_digest(input: bytes | bytearray) -> str: ...
    @staticmethod
    def jws_signing_input(header: str | bytes, payload: str | bytes) -> str: ...
    @staticmethod
    def jws_signing_input_bytes(
        header: str | bytes, payload: bytes | bytearray
    ) -> str: ...
    @staticmethod
    def jwk_thumbprint_preimage(jwk: str | bytes) -> str: ...
    @staticmethod
    def jwk_thumbprint(jwk: str | bytes) -> str: ...
    @staticmethod
    def base64url(input: bytes | bytearray) -> str: ...

agent_payload: _AgentPayload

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
    `canonical_digest(format, whole)` for XML, YAML, TOML and HTML (JCS for JSON).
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

# -- wave-2 signing preimages and CBOR-LD (moxml/canon-py#23) ---------------

_JsonOption = str | bytes | dict[str, Any] | list[Any] | None

def cborld_encode(document: str | bytes, options_json: _JsonOption = None) -> bytes:
    """Encode a JSON-LD document as a CBOR-LD 1.0 payload (tag 51997).

    `options_json` is the options object (`registry_entry`,
    `registry_entry_id`, `registry`, `contexts`, `type_tables`) as a JSON
    string or dict, or None for the defaults (published registry entry 1,
    no remote contexts).
    """
def cborld_decode(payload: bytes | bytearray, options_json: _JsonOption = None) -> str:
    """Decode a CBOR-LD 1.0 payload to its JSON-LD document as compact JSON text."""
def cose_sig_structure(
    payload: bytes | bytearray,
    protected_header_bytes: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
) -> bytes:
    """RFC 9052 Section 4.4 Sig_structure bytes (deterministic CBOR)."""
def cose_protected_header_encode(header_cbor: bytes | bytearray) -> bytes:
    """Serialize a CBOR header map deterministically for a COSE protected header."""
def cose_sign1_create(
    payload: bytes | bytearray,
    protected_header_cbor: bytes | bytearray,
    private_key: bytes | bytearray,
    unprotected_header_cbor: bytes | bytearray | None = None,
    external_aad: bytes | bytearray | None = None,
    detached: bool = False,
    tagged: bool = False,
    backend: str = "",
) -> bytes:
    """Build and sign a COSE_Sign1 message through the pluggable test backend."""
def cose_sign1_verify(
    message: bytes | bytearray,
    public_key: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a COSE_Sign1 message (attached payload); returns JSON `{"valid", "reason"}`."""
def cose_sign1_verify_detached(
    message: bytes | bytearray,
    public_key: bytes | bytearray,
    payload: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a detached COSE_Sign1 message with the supplied payload; returns JSON `{"valid", "reason"}`."""
def c2pa_claim_cbor(claim_cbor: bytes | bytearray) -> bytes:
    """Deterministic CBOR of a C2PA claim map (RFC 8949 Section 4.2.1)."""
def c2pa_claim_digest(claim_cbor: bytes | bytearray) -> str:
    """Lowercase SHA-256 hex digest of the deterministic C2PA claim CBOR."""
def c2pa_sig_structure(
    claim_cbor: bytes | bytearray,
    protected_header_cbor: bytes | bytearray | None = None,
) -> bytes:
    """The C2PA Sig_structure preimage bytes."""
def c2pa_sign_claim(
    claim_cbor: bytes | bytearray,
    protected_header_cbor: bytes | bytearray,
    private_key: bytes | bytearray,
    unprotected_header_cbor: bytes | bytearray | None = None,
    backend: str = "",
) -> bytes:
    """Sign a C2PA claim as a detached COSE_Sign1_Tagged through the test backend."""
def c2pa_verify_claim(
    claim_cbor: bytes | bytearray,
    signature: bytes | bytearray,
    public_key: bytes | bytearray,
    backend: str = "",
) -> str:
    """Verify a C2PA claim signature; returns JSON `{"valid", "reason"}`."""
def scitt_inclusion_proof_content(
    tree_size: int, leaf_index: int, inclusion_path_hex: list[str] | tuple[str, ...]
) -> bytes:
    """RFC 9162 inclusion proof content CBOR `[tree_size, leaf_index, [hash, ...]]`."""
def scitt_consistency_proof_content(
    tree_size_1: int, tree_size_2: int, consistency_path_hex: list[str] | tuple[str, ...]
) -> bytes:
    """RFC 9162 consistency proof content CBOR `[tree_size_1, tree_size_2, [hash, ...]]`."""
def scitt_signed_statement_sig_structure(
    payload: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    cwt_claims_cbor: bytes | bytearray | None = None,
    external_aad: bytes | bytearray | None = None,
) -> bytes:
    """The deterministic Sig_structure preimage bytes of a SCITT Signed Statement."""
def scitt_signed_statement(
    payload: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    private_key: bytes | bytearray,
    cwt_claims_cbor: bytes | bytearray | None = None,
    detached: bool = False,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> bytes:
    """Build and sign a SCITT Signed Statement (COSE_Sign1_Tagged) through the test backend."""
def scitt_verify_signed_statement(
    message: bytes | bytearray,
    public_key: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a SCITT Signed Statement (attached payload); returns JSON `{"valid", "reason"}`."""
def scitt_verify_signed_statement_detached(
    message: bytes | bytearray,
    public_key: bytes | bytearray,
    payload: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a detached SCITT Signed Statement with the supplied payload."""
def scitt_inclusion_receipt_sig_structure(
    root: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    tree_size: int,
    leaf_index: int,
    inclusion_path_hex: list[str] | tuple[str, ...],
    cwt_claims_cbor: bytes | bytearray | None = None,
    external_aad: bytes | bytearray | None = None,
) -> bytes:
    """The deterministic Sig_structure preimage bytes of an RFC 9162 inclusion receipt."""
def scitt_consistency_receipt_sig_structure(
    newer_root: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    tree_size_1: int,
    tree_size_2: int,
    consistency_path_hex: list[str] | tuple[str, ...],
    cwt_claims_cbor: bytes | bytearray | None = None,
    external_aad: bytes | bytearray | None = None,
) -> bytes:
    """The deterministic Sig_structure preimage bytes of an RFC 9162 consistency receipt."""
def scitt_inclusion_receipt(
    root: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    private_key: bytes | bytearray,
    tree_size: int,
    leaf_index: int,
    inclusion_path_hex: list[str] | tuple[str, ...],
    cwt_claims_cbor: bytes | bytearray | None = None,
    detached: bool = False,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> bytes:
    """Build and sign an RFC 9162 inclusion receipt through the test backend."""
def scitt_consistency_receipt(
    newer_root: bytes | bytearray,
    issuer: str | bytes,
    subject: str | bytes,
    protected_header_cbor: bytes | bytearray,
    private_key: bytes | bytearray,
    tree_size_1: int,
    tree_size_2: int,
    consistency_path_hex: list[str] | tuple[str, ...],
    cwt_claims_cbor: bytes | bytearray | None = None,
    detached: bool = False,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> bytes:
    """Build and sign an RFC 9162 consistency receipt through the test backend."""
def scitt_verify_receipt(
    receipt: bytes | bytearray,
    public_key: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a SCITT or COSE receipt (attached payload); returns JSON `{"valid", "reason"}`."""
def scitt_verify_receipt_detached(
    receipt: bytes | bytearray,
    public_key: bytes | bytearray,
    root: bytes | bytearray,
    external_aad: bytes | bytearray | None = None,
    backend: str = "",
) -> str:
    """Verify a detached SCITT or COSE receipt against the Merkle root."""
def data_integrity_proof_configuration(
    document: str | bytes,
    proof_options: str | bytes,
    cryptosuite: str = "",
    contexts_json: _JsonOption = None,
) -> str:
    """Canonical W3C Data Integrity proof configuration (JCS text or canonical N-Quads)."""
def data_integrity_transformed_document(
    document: str | bytes,
    cryptosuite: str,
    contexts_json: _JsonOption = None,
) -> str:
    """Canonical transformed unsecured document (JCS text or canonical N-Quads)."""
def data_integrity_hash_data(
    document: str | bytes,
    proof_options: str | bytes,
    cryptosuite: str = "",
    contexts_json: _JsonOption = None,
) -> bytes:
    """The binary Data Integrity signing preimage (`proofConfigHash || transformedDocumentHash`)."""
def data_integrity_hash_data_hex(
    document: str | bytes,
    proof_options: str | bytes,
    cryptosuite: str = "",
    contexts_json: _JsonOption = None,
) -> str:
    """Lowercase hex of the Data Integrity signing preimage."""
def data_integrity_create_proof(
    document: str | bytes,
    proof_options: str | bytes,
    private_key: bytes | bytearray,
    cryptosuite: str = "",
    contexts_json: _JsonOption = None,
    backend: str = "",
) -> str:
    """Create a Data Integrity proof through the test backend; returns the proof JSON text."""
def data_integrity_verify_proof(
    document: str | bytes,
    public_key: bytes | bytearray,
    contexts_json: _JsonOption = None,
    backend: str = "",
) -> str:
    """Verify a Data Integrity proof; returns JSON with `verified`, `cryptosuite`, `reason`, preimage hex values and canonical artifacts."""
def jws_encode_protected_header(header_json: str | bytes) -> str:
    """Encode a JWS protected header JSON object as `base64url(JCS(header))`."""
def jws_decode_protected_header(encoded: str | bytes) -> str:
    """Decode a base64url protected header into its canonical JSON text."""
def jws_sign(
    header_json: str | bytes,
    payload_json: str | bytes,
    private_key: bytes | bytearray,
    backend: str = "",
    alg: str = "",
) -> str:
    """Sign a JWS over a JSON payload through the test backend; returns `{"protected", "signature"}` JSON text."""
def jws_sign_bytes(
    header_json: str | bytes,
    payload: bytes | bytearray,
    private_key: bytes | bytearray,
    backend: str = "",
    alg: str = "",
) -> str:
    """Sign a JWS over raw payload octets through the test backend."""
def jws_verify(
    protected_header: str | bytes,
    payload_json: str | bytes,
    signature: str | bytes,
    public_key: bytes | bytearray,
    backend: str = "",
) -> bool:
    """Verify a JWS signature over a JSON payload."""
def jws_verify_bytes(
    protected_header: str | bytes,
    payload: bytes | bytearray,
    signature: str | bytes,
    public_key: bytes | bytearray,
    backend: str = "",
) -> bool:
    """Verify a JWS signature over raw payload octets."""
def agent_card_canonical_payload(card_json: str | bytes) -> str:
    """The canonical A2A Agent Card payload (JCS of the card without `signatures`)."""
def agent_card_sign(
    card_json: str | bytes,
    protected_header_json: str | bytes,
    private_key: bytes | bytearray,
    unprotected_header_json: str = "",
    backend: str = "",
    alg: str = "",
) -> str:
    """Create an A2A AgentCardSignature JSON object through the test backend."""
def agent_card_verify(
    card_json: str | bytes,
    signature_json: str | bytes,
    public_key: bytes | bytearray,
    backend: str = "",
) -> bool:
    """Verify an A2A AgentCardSignature JSON object against an Agent Card."""
def signed_receipt_content_id(receipt_json: str | bytes) -> str:
    """Lowercase hex SHA-256 `content_id` of an A2A signed receipt."""
def signed_receipt_signature_preimage(receipt_json: str | bytes) -> str:
    """The JCS signature preimage of an A2A signed receipt."""
def signed_receipt_sign(
    receipt_json: str | bytes,
    private_key: bytes | bytearray,
    kid: str,
    signer_public_key: str = "",
    alg: str = "",
    backend: str = "",
) -> str:
    """Sign an A2A signed receipt through the test backend; returns the sealed receipt JSON."""
def signed_receipt_verify(
    receipt_json: str | bytes,
    did_documents_json: _JsonOption = None,
    trusted_public_keys_json: _JsonOption = None,
    backend: str = "",
) -> str:
    """Verify an A2A signed receipt; returns JSON `{"code", "result", "reason"}`."""
def pq_delegation_canonical_bytes(envelope_json: str | bytes) -> str:
    """The JCS bytes of a PQ hybrid delegation envelope without `signatures`."""
def pq_delegation_preimage(envelope_json: str | bytes) -> bytes:
    """The binary PQ hybrid delegation signing preimage."""
def pq_delegation_preimage_hex(envelope_json: str | bytes) -> str:
    """The lowercase hex form of the PQ hybrid delegation signing preimage."""
def pq_delegation_composite_kid(
    ed25519_public_key_hex: str,
    ml_dsa_65_public_key_hex: str,
) -> str:
    """The composite `shake256:` key identifier from hex-encoded Ed25519 and ML-DSA-65 public keys."""
def pq_delegation_sign(
    envelope_json: str | bytes,
    ed25519_private_key: bytes | bytearray,
    ml_dsa_65_private_key: bytes | bytearray,
    backend: str = "",
) -> str:
    """Sign a PQ hybrid delegation envelope through the test backend."""
def pq_delegation_verify(
    envelope_json: str | bytes,
    ed25519_public_key_hex: str,
    ml_dsa_65_public_key_hex: str,
    verification_time: float,
    backend: str = "",
) -> str:
    """Verify a PQ hybrid delegation envelope; returns `VALID`, `MALFORMED`, `KID_MISMATCH`, `SIGNATURE_INVALID` or `EXPIRED`."""
