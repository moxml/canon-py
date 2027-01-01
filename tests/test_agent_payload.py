"""Tests for the agent payload signing-preimage helpers (moxml/canon-py#22).

``canon.agent_payload`` mirrors the canon-rs ``agent_payload`` module and
the Ruby ``Canon::AgentPayload`` namespace: strict RFC 8785 JCS
preimages, deterministic CBOR claims, the RFC 7515 Section 5.1 JWS
signing input, the RFC 7638 JWK thumbprint and unpadded base64url.

The vectors are the shared ``agent_payload/vectors.json`` conformance
vectors (the RFC 8785 worked example, RFC 7638 Section 3.1 RSA JWK and
the raw-octet JWS signing input); the remaining cases pin the refusals,
argument handling and the base64url RFC 4648 vectors.
"""

import hashlib
import json

import pytest

import canon


JCS_INPUT = (
    '{\n'
    '  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n'
    '  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
    '  "literals": [null, true, false]\n'
    '}\n'
)
JCS_CANONICAL = (
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
)
JCS_SHA256 = "2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb"

RSA_JWK = (
    '{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt'
    "VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4"
    "Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZg"
    "nYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4"
    'lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",'
    '"e":"AQAB","alg":"RS256","kid":"2011-04-29"}'
)
RSA_JWK_PREIMAGE = (
    '{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78'
    "LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_"
    "2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqz"
    "s8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu"
    "0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\"}"
)
RSA_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

RAW_HEADER = '{"alg":"ES256","kid":"https://issuer.example/keys/2027-01"}'
RAW_PAYLOAD = b"sha256:6c01792fee239ce11f1bbb95289d4dbf964941f03e60e1f4daf0b4aaf1ba81e3"
RAW_SIGNING_INPUT = (
    "eyJhbGciOiJFUzI1NiIsImtpZCI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUva2V5cy8yMDI3LTAx"
    "In0.c2hhMjU2OjZjMDE3OTJmZWUyMzljZTExZjFiYmI5NTI4OWQ0ZGJmOTY0OTQxZjAzZTYwZTFm"
    "NGRhZjBiNGFhZjFiYTgxZTM"
)

COSE_INPUT = bytes.fromhex(
    "a2180378106170706c69636174696f6e2f6a736f6e18013806"
)
COSE_CANONICAL = bytes.fromhex("a2012603706170706c69636174696f6e2f6a736f6e")
COSE_SHA256 = "82955dea474780c97b18f8eab698d483f9ee75d7a4ed88f2c5865297c8b11d36"


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


# -- namespace / exports -------------------------------------------------


def test_agent_payload_namespace_and_module_path():
    import canon.agent_payload as agent_payload

    assert canon.agent_payload is agent_payload
    for name in (
        "jcs_preimage",
        "jcs_preimage_bytes",
        "digest",
        "cbor_canonical_form",
        "cbor_digest",
        "jws_signing_input",
        "jws_signing_input_bytes",
        "jwk_thumbprint_preimage",
        "jwk_thumbprint",
        "base64url",
    ):
        assert hasattr(canon.agent_payload, name), name
        assert callable(getattr(canon.agent_payload, name)), name


def test_agent_payload_flat_top_level_exports():
    # The helpers are also exported at the top level under their
    # canon-rs names (`canon.cbor_canonical_form` is the existing binding).
    assert canon.jcs_preimage(JCS_INPUT) == JCS_CANONICAL
    assert canon.jcs_preimage(JCS_INPUT.encode("utf-8")) == JCS_CANONICAL
    assert canon.jcs_preimage_bytes(JCS_INPUT.encode("utf-8")) == JCS_CANONICAL
    assert canon.digest(JCS_INPUT) == JCS_SHA256
    assert canon.cbor_digest(COSE_INPUT) == COSE_SHA256
    assert canon.cbor_canonical_form(COSE_INPUT) == COSE_CANONICAL
    assert canon.jws_signing_input_bytes(RAW_HEADER, RAW_PAYLOAD) == RAW_SIGNING_INPUT
    assert canon.jws_signing_input('{"b":2}', '{"a":1}').count(".") == 1
    assert canon.jwk_thumbprint_preimage(RSA_JWK) == RSA_JWK_PREIMAGE
    assert canon.jwk_thumbprint(RSA_JWK) == RSA_THUMBPRINT
    assert canon.base64url(b"foo") == "Zm9v"


# -- JCS preimage --------------------------------------------------------


def test_jcs_preimage_worked_example_and_digest():
    snapshot = canon.agent_payload
    assert snapshot.jcs_preimage(JCS_INPUT) == JCS_CANONICAL
    assert snapshot.jcs_preimage(JCS_INPUT.encode("utf-8")) == JCS_CANONICAL
    assert (
        snapshot.jcs_preimage_bytes(JCS_INPUT.encode("utf-8")) == JCS_CANONICAL
    )
    assert snapshot.digest(JCS_INPUT) == JCS_SHA256
    assert snapshot.digest(JCS_INPUT) == sha256_hex(JCS_CANONICAL)
    assert snapshot.digest(JCS_INPUT.encode("utf-8")) == JCS_SHA256
    # jcs_preimage agrees with the strict JCS canonicalizer.
    assert snapshot.jcs_preimage(JCS_INPUT) == canon.jcs_canonicalize(JCS_INPUT)


def test_jcs_preimage_refusals():
    snapshot = canon.agent_payload
    for input in (
        '{"a":1,"a":2}',
        '{"a":1,"\\u0061":2}',
        '{"k":"\\ud800"}',
        "[9007199254740993]",
        "[1e999]",
        "{not json",
    ):
        with pytest.raises(ValueError):
            snapshot.jcs_preimage(input)
    with pytest.raises(ValueError, match="duplicate key"):
        snapshot.jcs_preimage('{"a":1,"a":2}')
    with pytest.raises(ValueError, match="UTF-8"):
        snapshot.jcs_preimage_bytes(b'{"k":"\xff"}')
    with pytest.raises(ValueError, match="UTF-8"):
        snapshot.jcs_preimage(b'{"k":"\xff"}')
    with pytest.raises(TypeError):
        snapshot.jcs_preimage(42)
    with pytest.raises(TypeError):
        snapshot.jcs_preimage_bytes("text is not bytes")


# -- JWK thumbprint ------------------------------------------------------


def test_jwk_thumbprint_vectors_and_preimage():
    snapshot = canon.agent_payload
    assert snapshot.jwk_thumbprint_preimage(RSA_JWK) == RSA_JWK_PREIMAGE
    assert snapshot.jwk_thumbprint_preimage(RSA_JWK.encode("utf-8")) == RSA_JWK_PREIMAGE
    assert snapshot.jwk_thumbprint(RSA_JWK) == RSA_THUMBPRINT
    assert snapshot.jwk_thumbprint(RSA_JWK.encode("utf-8")) == RSA_THUMBPRINT
    assert sha256_hex(RSA_JWK_PREIMAGE) == (
        "3736cbb1787cb8309c77ee8c3705c5e16ffb9e859715901f1e4c59b11182f57b"
    )


def test_jwk_thumbprint_refusals_and_kty_shapes():
    snapshot = canon.agent_payload
    # Every required kty family computes its RFC 7638 preimage.
    ec = json.dumps({"kty": "EC", "crv": "P-256", "x": "xcoord", "y": "ycoord", "d": "secret"})
    assert snapshot.jwk_thumbprint_preimage(ec) == (
        '{"crv":"P-256","kty":"EC","x":"xcoord","y":"ycoord"}'
    )
    okp = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": "xcoord"})
    assert snapshot.jwk_thumbprint_preimage(okp) == (
        '{"crv":"Ed25519","kty":"OKP","x":"xcoord"}'
    )
    oct_jwk = json.dumps({"kty": "oct", "k": "secret", "alg": "HS256"})
    assert snapshot.jwk_thumbprint_preimage(oct_jwk) == (
        '{"k":"secret","kty":"oct"}'
    )

    for jwk in (
        '{"kty":"RSA","n":"AQAB"}',
        '{"kty":"WEIRD","x":"AQAB"}',
        '{"n":"AQAB"}',
        '["not","an","object"]',
        '{"kty":"RSA","n":"AQAB","e":1}',
    ):
        with pytest.raises(ValueError):
            snapshot.jwk_thumbprint(jwk)
        with pytest.raises(ValueError):
            snapshot.jwk_thumbprint_preimage(jwk)
    with pytest.raises(ValueError, match="Unsupported JWK kty"):
        snapshot.jwk_thumbprint('{"kty":"WEIRD","x":"AQAB"}')


# -- deterministic CBOR claims -------------------------------------------


def test_cbor_claim_vectors_and_refusals():
    snapshot = canon.agent_payload
    assert snapshot.cbor_canonical_form(COSE_INPUT) == COSE_CANONICAL
    assert snapshot.cbor_canonical_form(bytearray(COSE_INPUT)) == COSE_CANONICAL
    assert snapshot.cbor_digest(COSE_INPUT) == COSE_SHA256
    assert snapshot.cbor_digest(COSE_INPUT) == sha256_hex(COSE_CANONICAL)
    assert snapshot.cbor_canonical_form(COSE_INPUT) == canon.cbor_canonical_form(
        COSE_INPUT
    )
    assert snapshot.cbor_digest(COSE_INPUT) == canon.cbor_canonical_digest(COSE_INPUT)

    with pytest.raises(ValueError, match="duplicate"):
        snapshot.cbor_canonical_form(bytes.fromhex("a201010102"))
    with pytest.raises(ValueError, match="CBOR parse error"):
        snapshot.cbor_canonical_form(bytes.fromhex("636162"))
    with pytest.raises(ValueError, match="UTF-8"):
        snapshot.cbor_canonical_form(bytes.fromhex("62c328"))
    with pytest.raises(TypeError):
        snapshot.cbor_canonical_form("not bytes")


# -- JWS signing input ---------------------------------------------------


def test_jws_signing_input_json_and_raw_payloads():
    snapshot = canon.agent_payload
    header = '{"typ":"JOSE","alg":"ES256"}'
    payload = '{"b":2,"a":1}'
    header_b64 = snapshot.base64url(b'{"alg":"ES256","typ":"JOSE"}')
    payload_b64 = snapshot.base64url(b'{"a":1,"b":2}')
    signing_input = snapshot.jws_signing_input(header, payload)
    assert signing_input == f"{header_b64}.{payload_b64}"
    assert snapshot.jws_signing_input(
        header.encode("utf-8"), payload.encode("utf-8")
    ) == signing_input

    # Raw-octet payload vector (the SHA-256 binding line is not JSON).
    assert snapshot.jws_signing_input_bytes(RAW_HEADER, RAW_PAYLOAD) == (
        RAW_SIGNING_INPUT
    )
    assert snapshot.jws_signing_input_bytes(
        RAW_HEADER.encode("utf-8"), bytearray(RAW_PAYLOAD)
    ) == RAW_SIGNING_INPUT

    with pytest.raises(ValueError, match="JSON object"):
        snapshot.jws_signing_input('["not","an","object"]', '{"a":1}')
    with pytest.raises(ValueError, match="JSON object"):
        snapshot.jws_signing_input_bytes('["not","an","object"]', b"x")
    with pytest.raises(TypeError):
        snapshot.jws_signing_input_bytes(RAW_HEADER, "raw text is not bytes")


# -- base64url -----------------------------------------------------------


def test_base64url_rfc4648_vectors_without_padding():
    snapshot = canon.agent_payload
    cases = [
        (b"", ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (bytes.fromhex("fbff"), "-_8"),
    ]
    for data, expected in cases:
        assert snapshot.base64url(data) == expected
    assert snapshot.base64url(bytearray(b"foo")) == "Zm9v"
    with pytest.raises(TypeError):
        snapshot.base64url("foo")
