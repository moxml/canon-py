#!/usr/bin/env python3
"""Conformance adapter for the moxml conformance runner, wrapping canon-py.

Speaks moxml-conformance-adapter/1 over newline-delimited JSON-RPC 2.0 on
stdin/stdout. Requests and responses are one JSON object per line (UTF-8);
diagnostics go to stderr only.

Usage:
    python3 scripts/conformance_adapter.py

Install the canon-py package first (``pip install moxml-canon`` or a wheel
built from this repository with ``maturin build``).
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path

try:
    import canon
except ImportError as exc:  # pragma: no cover - startup failure
    print(
        f"canon package is not installed ({exc}); "
        "install moxml-canon or build the wheel with maturin",
        file=sys.stderr,
    )
    sys.exit(1)

PROTOCOL = "moxml-conformance-adapter/1"

# Canonical canon-rs limit kind -> corpus limit code (moxml/conformance#5).
LIMIT_CODES = {
    "file_size": "CANON_MAX_FILE_SIZE",
    "node_count": "CANON_MAX_NODE_COUNT",
    "document_depth": "CANON_MAX_DEPTH",
    "entity_expansion": "CANON_MAX_ENTITY_EXPANSION",
    "diff_lines": "CANON_MAX_DIFF_LINES",
    "cbor_depth": "CANON_MAX_CBOR_DEPTH",
    "cbor_nodes": "CANON_MAX_CBOR_NODES",
    "toml_depth": "CANON_MAX_TOML_DEPTH",
    "toml_nodes": "CANON_MAX_TOML_NODES",
    "rdfc_quads": "CANON_MAX_RDFC_QUADS",
    "rdfc_depth": "CANON_MAX_RDFC_DEPTH",
    "rdfc_work_budget": "CANON_MAX_RDFC_ITERATIONS",
    "jsonld_depth": "CANON_MAX_JSONLD_DEPTH",
    "jsonld_nodes": "CANON_MAX_JSONLD_NODES",
    "jsonld_quads": "CANON_MAX_JSONLD_QUADS",
    "jsonld_context_depth": "CANON_MAX_JSONLD_CONTEXT_DEPTH",
    "multidoc_documents": "CANON_MAX_MULTIDOC_DOCUMENTS",
    "jsonl_lines": "CANON_MAX_JSONL_LINES",
    "jsonl_record_bytes": "CANON_MAX_JSONL_RECORD_BYTES",
    "package_part_count": "CANON_MAX_PACKAGE_PART_COUNT",
    "package_uncompressed_size": "CANON_MAX_PACKAGE_UNCOMPRESSED_SIZE",
    "package_compression_ratio": "CANON_MAX_PACKAGE_COMPRESSION_RATIO",
    "stream_buffer": "MOXML_MAX_BUFFER_BYTES",
}


class AdapterError(Exception):
    """A refusal the adapter raises itself with an explicit corpus code."""

    def __init__(self, code: str, message: str, limit_type: str | None = None):
        super().__init__(message)
        self.code = code
        self.limit_type = limit_type
        self.message = message


# ---------------------------------------------------------------------------
# Base64 helpers
# ---------------------------------------------------------------------------


def b64_decode(text: str) -> bytes:
    return base64.b64decode(text)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Implementation metadata and capabilities
# ---------------------------------------------------------------------------


def implementation_digest() -> str:
    """SHA-256 over the sorted installed canon package files.

    Binds a conformance report to the exact installed artifact (source
    files, type stubs and compiled extension); bytecode caches are
    excluded so the digest is stable across imports.
    """
    try:
        package_dir = Path(canon.__file__).resolve().parent
        entries = []
        for path in sorted(package_dir.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            rel = path.relative_to(package_dir).as_posix()
            entries.append(f"{rel}\0{sha256_hex(path.read_bytes())}\n")
        return "sha256:" + sha256_hex("".join(entries).encode("utf-8"))
    except Exception:
        return "sha256:" + sha256_hex(f"canon-py-{canon.__version__}".encode())


# Capabilities declared by this adapter. Only operations, formats, specs,
# lanes and hazard classes the shipped canon-py surface actually implements
# are listed: the runner reports every case requiring an undeclared
# capability as a capability skip instead of a failure.
OPERATIONS = [
    "canonicalize",
    "digest",
    "preimage",
    "verify",
    "diff",
    "merge",
    "patch",
    "parse",
]

FORMATS = [
    "json",
    "xml",
    "html",
    "yaml",
    "cbor",
    "nquads",
    "jwk",
    "jws",
]

SPECS = [
    "rfc8785",
    "oster-ts-1000",
    "c14n-1.1",
    "canon-c14n-w1.1",
    "rdfc-1.0",
    "rfc8949",
    "rfc7515",
    "rfc7638",
    "rfc9052",
    "c2pa-2.2",
    "a2a-1.0",
    "scitt",
    "canon-json-formatter",
    "canon-yaml-canonical",
    "canon-html-canonical",
    "canon-equivalence",
    "rfc6902",
    "rfc7396",
    "rfc5261",
]

LANE_FEATURES = ["lane/streaming"]

# Hazard classes this adapter enforces and reports as structured limit
# errors. Classes the canon-py surface does not bound (XML/HTML/YAML/JSON
# depth and node-count bombs, YAML alias/multidoc bombs, XML entity
# expansion/file size, stream-buffer) are not declared so those vectors
# become capability skips rather than false passes or spurious failures.
HAZARD_CLASSES = [
    "duplicate-keys",
    "non-finite",
    "integer-range",
    "utf8",
    "cbor",
    "external-entities",
    "rdfc-poison",
    "rdfc-depth",
    "rdfc-work-budget",
]

CAPABILITIES = (
    [f"operation/{op}" for op in OPERATIONS]
    + [f"format/{fmt}" for fmt in FORMATS]
    + [f"spec/{spec}" for spec in SPECS]
    + LANE_FEATURES
    + [f"hazard/{klass}" for klass in HAZARD_CLASSES]
)


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------


def _limit_error(message: str) -> dict | None:
    # SizeLimitExceeded: "<kind> (<actual>) exceeds limit (<limit>)"
    match = re.search(r"([A-Za-z_]+) \(\d+\) exceeds limit \(\d+\)", message)
    if match:
        kind = match.group(1)
        code = LIMIT_CODES.get(kind, f"CANON_LIMIT_{kind.upper()}")
        return {
            "status": "error",
            "error": {"code": code, "limit_type": kind, "message": message},
        }
    if "Tree node count (" in message and "exceeds limit" in message:
        return {
            "status": "error",
            "error": {
                "code": "CANON_MAX_NODE_COUNT",
                "limit_type": "node_count",
                "message": message,
            },
        }
    return None


def error_payload(exc: BaseException, operation: str | None = None) -> dict:
    """Map a canon-py exception (canon-rs Display message) to a corpus error."""
    message = str(exc)
    limit = _limit_error(message)
    if limit is not None:
        return limit

    if "Relative namespace URI not allowed" in message:
        return _error("invalid_namespace_uri", message)

    if message.startswith("RDFC-1.0 error:"):
        return {
            "status": "error",
            "error": {
                "code": "CANON_MAX_RDFC_ITERATIONS",
                "limit_type": "rdfc_work_budget",
                "message": message,
            },
        }

    if message.startswith("N-Quads parse error:"):
        return _error("malformed_nquads", message)

    if (
        message.startswith("CBOR parse error:")
        or message.startswith("CBOR encode error:")
        or message.startswith("CBOR not deterministically encoded:")
    ):
        if re.search(r"utf-?8", message, re.IGNORECASE):
            return _error("invalid_utf8", message)
        return _error("malformed_cbor", message)

    if message.startswith("CBOR duplicate map key:"):
        return _error("duplicate_key", message)

    if message.startswith("YAML parse error:") or message.startswith(
        "unsupported YAML construct:"
    ):
        return _error("malformed_yaml", message)

    if message.startswith("TOML parse error:"):
        if "duplicate key" in message:
            return _error("duplicate_key", message)
        return _error("malformed_toml", message)

    if message.startswith("JSON-LD error:") or message.startswith(
        "JSON-LD remote context error:"
    ):
        return _error("jsonld_error", message)

    if message.startswith("XML parse error:") or message.startswith(
        "XML canonicalization error:"
    ):
        return _error("malformed_xml", message)

    if message.startswith("HTML parse error:"):
        return _error("malformed_html", message)

    if message.startswith("JSON parse error:"):
        if "surrogate" in message.lower():
            return _error("lone_surrogate", message)
        return _error("malformed_json", message)

    if message.startswith('duplicate key "'):
        return _error("duplicate_key", message)

    if "JCS input must be finite numbers" in message:
        return _error("non_finite", message)

    if (
        "exceeds the IEEE 754 double range" in message
        or "JSON number out of supported range" in message
        or "JCS input must be I-JSON" in message
    ):
        return _error("integer_out_of_range", message)

    if "lone surrogates" in message or "invalid UTF-16" in message:
        return _error("lone_surrogate", message)

    if re.search(r"not valid UTF-?8|invalid utf-?8|UTF-8", message, re.IGNORECASE):
        return _error("invalid_utf8", message)

    if (
        "RFC 7396 cannot represent a null value" in message
        or "pointer spelling" in message
    ):
        return _error("unrepresentable", message)

    if isinstance(exc, AdapterError):
        return {
            "status": "error",
            "error": {"code": exc.code, "message": exc.message},
        }

    if isinstance(exc, ValueError):
        # canon-rs PatchError carries no Display prefix; a ValueError from
        # a patch/merge operation that was not classified above is the
        # contract's patch refusal.
        if operation in ("patch", "merge"):
            return _error("patch_error", message)
        return {
            "status": "error",
            "error": {
                "code": "implementation_error",
                "message": f"{type(exc).__name__}: {message}",
            },
        }

    return {
        "status": "error",
        "error": {
            "code": "implementation_error",
            "message": f"{type(exc).__name__}: {message}",
        },
    }


def _error(code: str, message: str, limit_type: str | None = None) -> dict:
    error = {"code": code, "message": message}
    if limit_type is not None:
        error["limit_type"] = limit_type
    return {"status": "error", "error": error}


def ok_output(data: bytes, media_type: str | None = None) -> dict:
    result = {
        "status": "ok",
        "output_b64": base64.b64encode(data).decode("ascii"),
    }
    if media_type:
        result["media_type"] = media_type
    return result


def unsupported(reason: str) -> dict:
    return {"status": "unsupported", "reason": reason}


# ---------------------------------------------------------------------------
# Strict JSON / JWK helpers
# ---------------------------------------------------------------------------


def _reject_duplicate_pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise AdapterError("duplicate_key", f'duplicate key "{key}"')
        seen[key] = value
    return seen


def _reject_constant(token: str):
    raise AdapterError("non_finite", "JCS input must be finite numbers")


def _check_surrogates(value) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise AdapterError(
                "lone_surrogate", "JCS keys must be valid UTF-16 (no lone surrogates)"
            )
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_surrogates(key)
            _check_surrogates(item)
    elif isinstance(value, list):
        for item in value:
            _check_surrogates(item)


def parse_json_text(data: bytes):
    """Strict UTF-8 JSON parse (duplicate keys and non-finite refused)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdapterError("invalid_utf8", f"invalid UTF-8: {exc}") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except AdapterError:
        raise
    except json.JSONDecodeError as exc:
        if "surrogate" in str(exc).lower():
            raise AdapterError("lone_surrogate", str(exc)) from exc
        raise AdapterError("malformed_json", f"JSON parse error: {exc}") from exc
    _check_surrogates(parsed)
    return parsed


JWK_REQUIRED_MEMBERS = {
    "RSA": ("e", "kty", "n"),
    "EC": ("crv", "kty", "x", "y"),
    "OKP": ("crv", "kty", "x"),
    "oct": ("k", "kty"),
}


def jwk_thumbprint_preimage_bytes(data: bytes) -> bytes:
    """RFC 7638 Section 3 step-1 canonical JSON preimage of a JWK."""
    jwk = parse_json_text(data)
    if not isinstance(jwk, dict):
        raise AdapterError("malformed_json", "JWK must be a JSON object")
    kty = jwk.get("kty")
    if not isinstance(kty, str):
        raise AdapterError("malformed_json", 'JWK member "kty" is required')
    required = JWK_REQUIRED_MEMBERS.get(kty)
    if required is None:
        raise AdapterError("malformed_json", f'Unsupported JWK kty: "{kty}"')
    members = {}
    for name in required:  # already RFC 7638 lexicographic order
        value = jwk.get(name)
        if not isinstance(value, str) or value == "":
            raise AdapterError(
                "malformed_json",
                f'JWK {kty} member "{name}" must be a non-empty string',
            )
        members[name] = value
    serialized = json.dumps(members, ensure_ascii=False, separators=(",", ":"))
    return canon.jcs_canonicalize(serialized).encode("utf-8")


def jwk_thumbprint_bytes(data: bytes) -> bytes:
    preimage = jwk_thumbprint_preimage_bytes(data)
    return b64url_encode(hashlib.sha256(preimage).digest()).encode("ascii")


def jcs_preimage(data: bytes) -> bytes:
    return canon.jcs_canonicalize(data).encode("utf-8")


# ---------------------------------------------------------------------------
# N-Quads isomorphism mapping (issued identifiers map)
# ---------------------------------------------------------------------------


def _decode_uchar(text: str) -> str:
    """Decode the N-Quads UCHAR escapes (``\\uXXXX`` / ``\\UXXXXXXXX``)."""
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "u":
                out.append(chr(int(text[i + 2 : i + 6], 16)))
                i += 6
                continue
            if nxt == "U":
                out.append(chr(int(text[i + 2 : i + 10], 16)))
                i += 10
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _tokenize_nquads_line(line: str) -> list[str]:
    tokens = []
    i = 0
    n = len(line)
    while i < n:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n or line[i] == ".":
            break
        start = i
        if line[i] == "<":
            i += 1
            while i < n and line[i] != ">":
                i += 2 if line[i] == "\\" else 1
            i += 1
        elif line[i] == '"':
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                elif line[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            while i < n and line[i] not in " \t.":
                i += 1
        else:
            while i < n and line[i] not in " \t":
                i += 1
        tokens.append(line[start:i])
    return tokens


def _parse_nquads_term(token: str):
    token = token.strip()
    if token.startswith("_:"):
        return ("b", token[2:])
    if token.startswith("<"):
        return ("i", _decode_uchar(token[1:-1]))
    if token.startswith('"'):
        i = 1
        out = []
        while i < len(token):
            ch = token[i]
            if ch == "\\":
                nxt = token[i + 1]
                if nxt == "u":
                    out.append(chr(int(token[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                if nxt == "U":
                    out.append(chr(int(token[i + 2 : i + 10], 16)))
                    i += 10
                    continue
                escapes = {
                    "t": "\t",
                    "n": "\n",
                    "r": "\r",
                    "b": "\b",
                    "f": "\f",
                    '"': '"',
                    "'": "'",
                    "\\": "\\",
                }
                out.append(escapes.get(nxt, nxt))
                i += 2
                continue
            if ch == '"':
                i += 1
                break
            out.append(ch)
            i += 1
        rest = token[i:].strip()
        if rest.startswith("^^<") and rest.endswith(">"):
            suffix = ("dt", _decode_uchar(rest[3:-1]))
        elif rest.startswith("@"):
            suffix = ("lang", rest)
        else:
            suffix = ("", rest)
        return ("l", "".join(out), suffix)
    raise AdapterError("malformed_nquads", f"unexpected N-Quads term {token!r}")


def _parse_nquads(text: str) -> list[tuple]:
    quads = []
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _tokenize_nquads_line(line)
        terms = [_parse_nquads_term(token) for token in tokens]
        while len(terms) < 4:
            terms.append(None)
        quads.append(tuple(terms))
    return quads


def _nquads_bnodes(quads: list[tuple]) -> set[str]:
    return {
        term[1]
        for quad in quads
        for term in quad
        if term is not None and term[0] == "b"
    }


def _refine_colors(quads: list[tuple], bnodes: set[str]) -> dict:
    color = {label: 0 for label in bnodes}
    for _ in range(len(bnodes) + 2):
        signature = {}
        for label in bnodes:
            features = []
            for quad in quads:
                if any(
                    term is not None and term[0] == "b" and term[1] == label
                    for term in quad
                ):
                    pattern = []
                    for term in quad:
                        if term is None:
                            pattern.append(None)
                        elif term[0] == "b":
                            if term[1] == label:
                                pattern.append("SELF")
                            else:
                                pattern.append(("N", color[term[1]]))
                        else:
                            pattern.append(term)
                    features.append(tuple(pattern))
            signature[label] = (color[label], tuple(sorted(map(str, features))))
        unique = sorted(set(signature.values()))
        index = {value: i for i, value in enumerate(unique)}
        new_color = {label: index[signature[label]] for label in bnodes}
        if new_color == color:
            break
        color = new_color
    return color


def rdfc_identifiers_map(data: bytes) -> bytes:
    """The RDFC-1.0 issued identifiers map (input label -> c14nN).

    canon-py exposes ``rdfc_canonicalize``; the issued identifiers map is
    the unique isomorphism from the input dataset's blank nodes to the
    canonical output's blank nodes. The canonical dataset is computed by
    canon; the mapping is recovered generically by matching the two
    datasets (no case-specific data).
    """
    canonical_text = canon.rdfc_canonicalize(data)
    text = data.decode("utf-8")
    dataset = _parse_nquads(text)
    canonical = _parse_nquads(canonical_text)
    input_bnodes = _nquads_bnodes(dataset)
    canonical_bnodes = _nquads_bnodes(canonical)
    if not input_bnodes:
        return json.dumps({}, sort_keys=True, separators=(",", ":")).encode("utf-8")

    input_colors = _refine_colors(dataset, input_bnodes)
    canonical_colors = _refine_colors(canonical, canonical_bnodes)
    order = sorted(input_bnodes, key=lambda label: (input_colors[label], label))
    candidates = {
        label: sorted(
            (
                other
                for other in canonical_bnodes
                if canonical_colors[other] == input_colors[label]
            ),
            key=lambda other: (len(other), other),
        )
        for label in input_bnodes
    }
    target = collections.Counter(
        tuple(
            ("b", term[1]) if term is not None and term[0] == "b" else term
            for term in quad
        )
        for quad in canonical
    )
    mapping: dict[str, str] = {}
    used: set[str] = set()

    def emit(candidate: dict[str, str]) -> bytes:
        return json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    def search(position: int):
        if position == len(order):
            mapped = collections.Counter(
                tuple(
                    ("b", mapping[term[1]])
                    if term is not None and term[0] == "b"
                    else term
                    for term in quad
                )
                for quad in dataset
            )
            if mapped == target:
                return dict(mapping)
            return None
        label = order[position]
        for other in candidates[label]:
            if other in used:
                continue
            mapping[label] = other
            used.add(other)
            found = search(position + 1)
            if found is not None:
                return found
            used.remove(other)
            del mapping[label]
        return None

    solution = search(0)
    if solution is None:
        raise AdapterError(
            "malformed_nquads",
            "could not map input blank nodes to the canonical dataset",
        )
    return emit(solution)


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------


def _input_bytes(case: dict, name: str) -> bytes:
    return b64_decode(case["inputs"][name]["data_b64"])


def op_canonicalize(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    data = b64_decode(inputs["input"]["data_b64"])
    fmt = options.get("format")
    if fmt == "json":
        lane = options.get("lane")
        if lane == "jcs":
            if options.get("input_kind") == "ieee754-double-bits":
                value = struct.unpack(">d", data)[0]
                if not math.isfinite(value):
                    raise AdapterError(
                        "non_finite", "JCS input must be finite numbers"
                    )
                # Serialize the decoded double in any valid JSON number
                # spelling; JCS re-serializes it per ECMA-262.
                return ok_output(
                    canon.jcs_canonicalize(repr(value)).encode("utf-8"),
                    "application/json",
                )
            return ok_output(jcs_preimage(data), "application/json")
        if lane == "formatter":
            return ok_output(
                canon.ruby_canonical_form("json", data).encode("utf-8"),
                "application/json",
            )
        return ok_output(
            canon.canonical_form("json", data).encode("utf-8"),
            "application/json",
        )
    if fmt == "xml":
        mode = options.get("mode")
        if mode not in (None, "c14n"):
            return unsupported(f"xml canonicalize mode {mode!r}")
        with_comments = bool(options.get("with_comments"))
        output = canon.canonical_form("xml", data, with_comments=with_comments)
        return ok_output(output.encode("utf-8"), "application/xml")
    if fmt == "html":
        return ok_output(
            canon.canonical_form("html", data).encode("utf-8"), "text/html"
        )
    if fmt == "yaml":
        if options.get("lane") == "multidoc":
            return unsupported("yaml canonicalize lane 'multidoc'")
        return ok_output(
            canon.canonical_form("yaml", data).encode("utf-8"), "application/yaml"
        )
    if fmt == "cbor":
        return ok_output(canon.cbor_canonical_form(data), "application/cbor")
    if fmt == "nquads":
        if options.get("output") == "identifiers-map":
            return ok_output(rdfc_identifiers_map(data), "application/json")
        return ok_output(
            canon.rdfc_canonicalize(data).encode("utf-8"), "application/n-quads"
        )
    if fmt in ("jsonld", "toml"):
        return unsupported(f"canonicalize format {fmt!r}")
    return unsupported(f"canonicalize format {fmt!r}")


def op_digest(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    data = b64_decode(inputs["input"]["data_b64"])
    kind = options.get("kind")
    if kind == "jwk_thumbprint":
        return ok_output(jwk_thumbprint_bytes(data), "text/plain")
    if kind == "jcs_digest":
        digest = sha256_hex(jcs_preimage(data)).encode("ascii")
        return ok_output(digest, "text/plain")
    fmt = options.get("format")
    if options.get("streaming"):
        if fmt == "json" and options.get("lane") == "jcs":
            digest = sha256_hex(jcs_preimage(data)).encode("ascii")
            return ok_output(digest, "text/plain")
        if fmt in ("json", "xml", "yaml", "html"):
            return ok_output(
                canon.digest_io(data, fmt).encode("ascii"), "text/plain"
            )
        return unsupported(f"streaming digest format {fmt!r}")
    if fmt == "json":
        if options.get("lane") == "jcs":
            digest = sha256_hex(jcs_preimage(data)).encode("ascii")
            return ok_output(digest, "text/plain")
        return ok_output(
            canon.ruby_canonical_digest("json", data).encode("ascii"),
            "text/plain",
        )
    if fmt == "xml":
        return ok_output(
            canon.canonical_digest("xml", data).encode("ascii"), "text/plain"
        )
    if fmt == "yaml":
        return ok_output(
            canon.canonical_digest("yaml", data).encode("ascii"), "text/plain"
        )
    if fmt == "html":
        return ok_output(
            canon.canonical_digest("html", data).encode("ascii"), "text/plain"
        )
    if fmt == "cbor":
        return ok_output(
            canon.cbor_canonical_digest(data).encode("ascii"), "text/plain"
        )
    if fmt == "nquads":
        return ok_output(
            canon.rdfc_canonical_digest(data).encode("ascii"), "text/plain"
        )
    return unsupported(f"digest format {fmt!r}")


def op_preimage(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    kind = options.get("kind")
    if kind == "jcs":
        return ok_output(jcs_preimage(_input_bytes(case, "input")), "application/json")
    if kind == "jwk_thumbprint_preimage":
        return ok_output(
            jwk_thumbprint_preimage_bytes(_input_bytes(case, "input")),
            "application/json",
        )
    if kind == "jws_signing_input":
        header_bytes = _input_bytes(case, "header")
        header = parse_json_text(header_bytes)
        if not isinstance(header, dict):
            raise AdapterError("malformed_json", "JWS header must be a JSON object")
        header_preimage = jcs_preimage(header_bytes)
        payload_bytes = _input_bytes(case, "payload")
        if options.get("payload_kind") == "raw":
            payload = payload_bytes
        else:
            payload = jcs_preimage(payload_bytes)
        signing_input = (
            f"{b64url_encode(header_preimage)}.{b64url_encode(payload)}"
        ).encode("ascii")
        return ok_output(signing_input, "text/plain")
    if kind == "cbor":
        return ok_output(
            canon.cbor_canonical_form(_input_bytes(case, "input")), "application/cbor"
        )
    return unsupported(f"preimage kind {kind!r}")


def op_verify(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    fmt = options["format"]
    first = b64_decode(inputs["a"]["data_b64"])
    second = b64_decode(inputs["b"]["data_b64"])
    result = {}
    for name in options.get("profiles") or []:
        kwargs = {}
        if name != "default":
            kwargs["profile"] = name
        result[name] = bool(canon.equivalent(fmt, first, second, **kwargs))
    payload = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    return ok_output(payload.encode("utf-8"), "application/json")


def _semantic_difference_payload(difference) -> dict:
    return {
        "path": difference.path,
        "dimension": difference.dimension,
        "reason": difference.reason,
        "normative": bool(difference.normative),
        "serialized_before": difference.serialized_before,
        "serialized_after": difference.serialized_after,
        "attributes_before": difference.attributes_before,
        "attributes_after": difference.attributes_after,
    }


def op_diff(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    fmt = options["format"]
    first = b64_decode(inputs["a"]["data_b64"])
    second = b64_decode(inputs["b"]["data_b64"])
    profile = options.get("profile", "default")
    kwargs = {}
    if profile != "default":
        kwargs["profile"] = profile
    if options.get("match"):
        kwargs["match"] = options["match"]
    if options.get("algorithm") == "semantic":
        result = canon.semantic_diff(fmt, first, second, **kwargs)
        matches = [
            {
                "a": item.get("a"),
                "b": item.get("b"),
                "a_label": item.get("a_label"),
                "b_label": item.get("b_label"),
            }
            for item in (result.matches or [])
        ]
        matches.sort(key=lambda item: (str(item["a"]), str(item["b"])))
        payload = {
            "equivalent": bool(result.equivalent),
            "operations": result.operations,
            "differences": [
                _semantic_difference_payload(difference)
                for difference in result.differences
            ],
            "statistics": result.statistics,
            "matches": matches,
        }
    else:
        result = canon.diff(fmt, first, second, **kwargs)
        payload = {
            "equivalent": bool(result.equivalent),
            "differences": [
                {
                    "path": difference.path,
                    "code": difference.code,
                    # Ruby's structured-diff hash carries no dimension;
                    # canon-rs reports its Dimension enum here.
                    "dimension": None,
                }
                for difference in result.differences
            ],
        }
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return ok_output(data.encode("utf-8"), "application/json")


def _media_for_format(fmt: str) -> str:
    return {
        "json": "application/json",
        "yaml": "application/yaml",
        "xml": "application/xml",
    }.get(fmt, "application/octet-stream")


def op_patch(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    fmt = options["format"]
    kind = options.get("kind")
    if kind == "generate":
        source = b64_decode(inputs["from"]["data_b64"])
        target = b64_decode(inputs["to"]["data_b64"])
        result = canon.patch(source, target, format=fmt)
        if fmt == "xml":
            return ok_output(result.encode("utf-8"), "application/xml")
        return ok_output(result.encode("utf-8"), "application/json")
    if kind == "apply":
        document = b64_decode(inputs["document"]["data_b64"])
        patch_text = b64_decode(inputs["patch"]["data_b64"])
        result = canon.apply_patch(document, patch_text, format=fmt)
        return ok_output(result.encode("utf-8"), _media_for_format(fmt))
    return unsupported(f"patch kind {kind!r}")


def op_merge(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    fmt = options["format"]
    kind = options.get("kind")
    if kind == "merge_patch_apply":
        target = b64_decode(inputs["target"]["data_b64"])
        patch_text = b64_decode(inputs["patch"]["data_b64"])
        result = canon.merge_patch(target, patch_text, format=fmt)
        return ok_output(result.encode("utf-8"), _media_for_format(fmt))
    if kind == "merge_patch_generate":
        source = b64_decode(inputs["from"]["data_b64"])
        target = b64_decode(inputs["to"]["data_b64"])
        result = canon.merge_generate(source, target, format=fmt)
        return ok_output(result.encode("utf-8"), "application/json")
    return unsupported(f"merge kind {kind!r}")


def op_parse(case: dict) -> dict:
    options = case.get("options") or {}
    inputs = case.get("inputs") or {}
    fmt = options.get("format")
    data = b64_decode(inputs["input"]["data_b64"])
    if fmt == "xml":
        canon.canonical_form("xml", data)
        return ok_output(b"", "application/xml")
    if fmt == "html":
        canon.canonical_form("html", data)
        return ok_output(b"", "text/plain")
    return unsupported(f"parse format {fmt!r}")


def execute(case: dict) -> dict:
    operation = case.get("operation")
    try:
        if operation == "canonicalize":
            return op_canonicalize(case)
        if operation == "digest":
            return op_digest(case)
        if operation == "preimage":
            return op_preimage(case)
        if operation == "verify":
            return op_verify(case)
        if operation == "diff":
            return op_diff(case)
        if operation == "patch":
            return op_patch(case)
        if operation == "merge":
            return op_merge(case)
        if operation == "parse":
            return op_parse(case)
        return unsupported(f"operation {operation!r}")
    except AdapterError as exc:
        return {
            "status": "error",
            "error": {"code": exc.code, "message": exc.message},
        }
    except Exception as exc:  # noqa: BLE001 - every failure is mapped
        return error_payload(exc, operation)


# ---------------------------------------------------------------------------
# JSON-RPC loop
# ---------------------------------------------------------------------------


def _scrub(value):
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, dict):
        return {key: _scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    return value


def respond(request_id, result) -> None:
    payload = {"jsonrpc": "2.0", "id": request_id, "result": _scrub(result)}
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def respond_error(request_id, code: int, message: str) -> None:
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": _scrub(message)},
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def initialize_result() -> dict:
    return {
        "protocol": PROTOCOL,
        "implementation": {
            "name": "canon-py",
            "version": canon.__version__,
            "language": "python",
            "homepage": "https://github.com/moxml/canon-py",
            "digest": implementation_digest(),
        },
        "capabilities": CAPABILITIES,
    }


def main() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            respond_error(None, -32700, f"parse error: {exc}")
            continue
        request_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if method == "initialize":
            respond(request_id, initialize_result())
        elif method == "execute":
            respond(request_id, execute(params.get("case") or {}))
        elif method == "shutdown":
            respond(request_id, None)
            break
        else:
            respond_error(request_id, -32601, f"unknown method {method!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
