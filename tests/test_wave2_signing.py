"""Tests for the wave-2 signing-preimage wrappers (moxml/canon-py#23).

The Python surface mirrors the canon-rs wasm face: COSE_Sign1, C2PA 2.2
claim preimages, SCITT signed statements and RFC 9162 receipts, W3C Data
Integrity proofs (eddsa-jcs-2022), JWS, A2A Agent Cards and signed
receipts, and the PQ hybrid delegation envelope.

The deterministic vectors are the canon-rs wasm smoke rows
(``scripts/wasm-smoke.mjs``), the COSE WG EdDSA-01 vector and the W3C
Data Integrity eddsa-jcs-2022 published sample. The create/verify
round-trips use the pluggable non-cryptographic ``test`` backend, whose
public keys are derived from the private keys exactly as canon-rs's
``TestBackend`` does (mirrored here with SHA-512).
"""

import hashlib
import json

import pytest

import canon


def derived_public_key(algorithm, private_key, length):
    """Mirror crate/rs ``signing.rs`` ``TestBackend::derived_public_key``."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        hasher = hashlib.sha512()
        hasher.update(b"canon-test-backend-v1")
        hasher.update(algorithm.encode())
        hasher.update(counter.to_bytes(8, "little"))
        marker = b"private"
        hasher.update(len(marker).to_bytes(8, "little"))
        hasher.update(marker)
        hasher.update(len(private_key).to_bytes(8, "little"))
        hasher.update(private_key)
        out.extend(hasher.digest())
        counter += 1
    return bytes(out[:length])


SMOKE_KEY = b"smoke-cose-key"
PQ_ML_KEY = b"smoke-pq-key"
ED_PUBLIC = derived_public_key("ed25519", SMOKE_KEY, 32)
ML_PUBLIC = derived_public_key("mldsa65", PQ_ML_KEY, 1952)
ED_HEX = ED_PUBLIC.hex()
ML_HEX = ML_PUBLIC.hex()

PROTECTED_ED = bytes.fromhex("a10127")
PROTECTED_WG = bytes.fromhex("a201270300")
COSE_PAYLOAD = b"This is the content."

C2PA_CLAIM = bytes.fromhex("a1616101")
C2PA_ALTERED_CLAIM = bytes.fromhex("a1616201")

HASH1 = "02" * 32
HASH2 = "03" * 32

SCITT_PROTECTED = bytes(
    [0xA2, 0x01, 0x27, 0x04, 0x45, 0x6B, 0x65, 0x79, 0x2D, 0x31]
)
ISSUER = "https://issuer.example"
SUBJECT = "https://subject.example"
STATEMENT_PAYLOAD = b"statement payload"

DI_DOCUMENT = (
    '{"@context":{"@vocab":"https://example.org/"},"id":"urn:example:doc",'
    '"description":"hello"}'
)
DI_OPTIONS = (
    '{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022",'
    '"created":"2023-02-24T23:38:38Z",'
    '"verificationMethod":"did:example:1#key-1",'
    '"proofPurpose":"assertionMethod"}'
)

DI_UNSIGNED = json.dumps(
    {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2",
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples",
        },
    }
)
DI_PROOF_OPTIONS = json.dumps(
    {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2023-02-24T23:36:38Z",
        "verificationMethod": (
            "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
            "#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        ),
        "proofPurpose": "assertionMethod",
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2",
        ],
    }
)
DI_PROOF_CANON = (
    '{"@context":["https://www.w3.org/ns/credentials/v2",'
    '"https://www.w3.org/ns/credentials/examples/v2"],'
    '"created":"2023-02-24T23:36:38Z","cryptosuite":"eddsa-jcs-2022",'
    '"proofPurpose":"assertionMethod","type":"DataIntegrityProof",'
    '"verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2'
    '#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"}'
)
DI_DOC_CANON = (
    '{"@context":["https://www.w3.org/ns/credentials/v2",'
    '"https://www.w3.org/ns/credentials/examples/v2"],'
    '"credentialSubject":{"alumniOf":"The School of Examples",'
    '"id":"did:example:abcdefgh"},'
    '"description":"A minimum viable example of an Alumni Credential.",'
    '"id":"urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",'
    '"issuer":"https://vc.example/issuers/5678","name":"Alumni Credential",'
    '"type":["VerifiableCredential","AlumniCredential"],'
    '"validFrom":"2023-01-01T00:00:00Z"}'
)
DI_COMBINED_HASH = (
    "66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db"
    "59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19"
)

JWS_HEADER = '{"alg":"EdDSA","kid":"key-1"}'
JWS_PAYLOAD = '{"b":1,"a":[true,null]}'
JWS_HEADER_ENCODED = "eyJhbGciOiJFZERTQSIsImtpZCI6ImtleS0xIn0"

AGENT_CARD = '{"name":"Agent","description":"Planner","version":"1.0"}'
AGENT_CARD_HEADER = (
    '{"alg":"EdDSA","typ":"JOSE","kid":"did:web:issuer.example#key-1"}'
)

RECEIPT_BODY = (
    '{"schema":"a2a.signed-receipt/0.1",'
    '"issuer":"did:web:issuer.example","task_id":"task-1","claims":[],'
    '"issued_at":"2026-09-28T00:00:00Z"}'
)
RECEIPT_KID = "did:web:issuer.example#key-1"


# -- input shapes --------------------------------------------------------


def test_text_arguments_accept_str_and_utf8_bytes():
    assert canon.jws_encode_protected_header(JWS_HEADER) == JWS_HEADER_ENCODED
    assert canon.jws_encode_protected_header(JWS_HEADER.encode("utf-8")) == JWS_HEADER_ENCODED
    assert canon.agent_card_canonical_payload(AGENT_CARD.encode("utf-8")) == (
        '{"description":"Planner","name":"Agent","version":"1.0"}'
    )


def test_binary_arguments_accept_bytes_and_bytearray():
    expected = "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e"
    assert canon.cose_sig_structure(COSE_PAYLOAD, PROTECTED_WG).hex() == expected
    assert (
        canon.cose_sig_structure(bytearray(COSE_PAYLOAD), bytearray(PROTECTED_WG)).hex()
        == expected
    )


def test_test_backend_public_key_matches_canon_rs():
    assert ED_HEX == "71cb7794ea13ab2b6ac6aceb20766f06c82999526862a80c3d049684ef07e209"
    assert len(ML_PUBLIC) == 1952


# -- COSE_Sign1 ----------------------------------------------------------


def test_cose_protected_header_encode():
    assert canon.cose_protected_header_encode(PROTECTED_ED) == bytes.fromhex("a10127")
    assert canon.cose_protected_header_encode(b"") == b""


def test_cose_sig_structure_cose_wg_eddsa_vector():
    preimage = canon.cose_sig_structure(COSE_PAYLOAD, PROTECTED_WG, b"")
    assert preimage.hex() == (
        "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e"
    )


def test_cose_sign1_round_trip_and_tamper():
    message = canon.cose_sign1_create(
        COSE_PAYLOAD, PROTECTED_WG, SMOKE_KEY, tagged=True, backend="test"
    )
    result = json.loads(canon.cose_sign1_verify(message, ED_PUBLIC, backend="test"))
    assert result == {"valid": True, "reason": None}
    tampered = bytearray(message)
    tampered[-1] ^= 0x01
    result = json.loads(canon.cose_sign1_verify(bytes(tampered), ED_PUBLIC))
    assert result["valid"] is False
    assert result["reason"] == "invalid_signature"


def test_cose_sign1_detached():
    detached = canon.cose_sign1_create(
        COSE_PAYLOAD,
        PROTECTED_WG,
        SMOKE_KEY,
        detached=True,
        tagged=True,
        backend="test",
    )
    result = json.loads(canon.cose_sign1_verify(detached, ED_PUBLIC))
    assert result["reason"] == "missing_payload"
    result = json.loads(
        canon.cose_sign1_verify_detached(detached, ED_PUBLIC, COSE_PAYLOAD)
    )
    assert result == {"valid": True, "reason": None}


def test_cose_refusals():
    with pytest.raises(ValueError, match="protected header must be a CBOR map"):
        canon.cose_protected_header_encode(b"\x01")
    with pytest.raises(ValueError, match="unsupported signature backend 'nope'"):
        canon.cose_sign1_create(
            COSE_PAYLOAD, PROTECTED_WG, SMOKE_KEY, backend="nope"
        )
    with pytest.raises(ValueError, match="invalid path hex"):
        canon.scitt_inclusion_proof_content(8, 7, ["zz"])


# -- C2PA claims ---------------------------------------------------------


def test_c2pa_claim_deterministic_vectors():
    assert canon.c2pa_claim_cbor(C2PA_CLAIM).hex() == "a1616101"
    assert canon.c2pa_claim_digest(C2PA_CLAIM) == (
        "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926"
    )
    assert canon.c2pa_sig_structure(C2PA_CLAIM, PROTECTED_ED).hex() == (
        "846a5369676e61747572653143a101274044a1616101"
    )


def test_c2pa_sign_and_verify():
    signature = canon.c2pa_sign_claim(
        C2PA_CLAIM, PROTECTED_ED, SMOKE_KEY, backend="test"
    )
    result = json.loads(canon.c2pa_verify_claim(C2PA_CLAIM, signature, ED_PUBLIC))
    assert result == {"valid": True, "reason": None}
    result = json.loads(
        canon.c2pa_verify_claim(C2PA_ALTERED_CLAIM, signature, ED_PUBLIC)
    )
    assert result["valid"] is False
    assert result["reason"] == "invalid_signature"


def test_c2pa_refuses_non_map_claim():
    with pytest.raises(ValueError, match="claim must be a CBOR map"):
        canon.c2pa_claim_cbor(b"\x01")
    with pytest.raises(ValueError, match="claim must be a CBOR map"):
        canon.c2pa_claim_cbor(b"")


# -- SCITT ---------------------------------------------------------------


def test_scitt_proof_content_vectors():
    assert canon.scitt_inclusion_proof_content(8, 7, [HASH1, HASH2]).hex() == (
        f"830807825820{HASH1}5820{HASH2}"
    )
    assert canon.scitt_inclusion_proof_content(8, 7, (HASH1, HASH2)).hex() == (
        f"830807825820{HASH1}5820{HASH2}"
    )
    assert canon.scitt_consistency_proof_content(4, 8, [HASH1]).hex() == (
        f"830408815820{HASH1}"
    )
    with pytest.raises(TypeError, match="not a single string"):
        canon.scitt_inclusion_proof_content(8, 7, HASH1)
    with pytest.raises(ValueError, match="invalid path hex"):
        canon.scitt_consistency_proof_content(4, 8, ["not-hex"])


def test_scitt_signed_statement_round_trip_and_detached():
    preimage = canon.scitt_signed_statement_sig_structure(
        STATEMENT_PAYLOAD, ISSUER, SUBJECT, SCITT_PROTECTED
    )
    assert preimage.hex().startswith("846a5369676e617475726531")
    statement = canon.scitt_signed_statement(
        STATEMENT_PAYLOAD,
        ISSUER,
        SUBJECT,
        SCITT_PROTECTED,
        SMOKE_KEY,
        backend="test",
    )
    result = json.loads(
        canon.scitt_verify_signed_statement(statement, ED_PUBLIC)
    )
    assert result == {"valid": True, "reason": None}
    detached = canon.scitt_signed_statement(
        STATEMENT_PAYLOAD,
        ISSUER,
        SUBJECT,
        SCITT_PROTECTED,
        SMOKE_KEY,
        detached=True,
        backend="test",
    )
    result = json.loads(
        canon.scitt_verify_signed_statement_detached(
            detached, ED_PUBLIC, STATEMENT_PAYLOAD
        )
    )
    assert result == {"valid": True, "reason": None}


def test_scitt_inclusion_receipt_round_trip_and_wrong_root():
    root = bytes([7]) * 32
    wrong_root = bytes([9]) * 32
    receipt = canon.scitt_inclusion_receipt(
        root,
        ISSUER,
        SUBJECT,
        SCITT_PROTECTED,
        SMOKE_KEY,
        8,
        7,
        [HASH1, HASH2],
        detached=True,
        backend="test",
    )
    result = json.loads(
        canon.scitt_verify_receipt_detached(receipt, ED_PUBLIC, root)
    )
    assert result == {"valid": True, "reason": None}
    result = json.loads(
        canon.scitt_verify_receipt_detached(receipt, ED_PUBLIC, wrong_root)
    )
    assert result["valid"] is False
    assert result["reason"] == "invalid_signature"
    preimage = canon.scitt_inclusion_receipt_sig_structure(
        root, ISSUER, SUBJECT, SCITT_PROTECTED, 8, 7, [HASH1, HASH2]
    )
    assert preimage.hex().startswith("846a5369676e617475726531")


def test_scitt_consistency_receipt_round_trip():
    root = bytes([1]) * 32
    receipt = canon.scitt_consistency_receipt(
        root,
        ISSUER,
        SUBJECT,
        SCITT_PROTECTED,
        SMOKE_KEY,
        4,
        8,
        [HASH1],
        backend="test",
    )
    result = json.loads(canon.scitt_verify_receipt(receipt, ED_PUBLIC))
    assert result == {"valid": True, "reason": None}
    preimage = canon.scitt_consistency_receipt_sig_structure(
        root, ISSUER, SUBJECT, SCITT_PROTECTED, 4, 8, [HASH1]
    )
    assert preimage.hex().startswith("846a5369676e617475726531")


# -- W3C Data Integrity --------------------------------------------------


def test_data_integrity_published_jcs_vectors():
    config = canon.data_integrity_proof_configuration(
        DI_UNSIGNED, DI_PROOF_OPTIONS, "eddsa-jcs-2022"
    )
    assert config == DI_PROOF_CANON
    transformed = canon.data_integrity_transformed_document(
        DI_UNSIGNED, "eddsa-jcs-2022"
    )
    assert transformed == DI_DOC_CANON
    hash_data = canon.data_integrity_hash_data(DI_UNSIGNED, DI_PROOF_OPTIONS)
    assert hash_data.hex() == DI_COMBINED_HASH
    assert canon.data_integrity_hash_data_hex(DI_UNSIGNED, DI_PROOF_OPTIONS) == (
        DI_COMBINED_HASH
    )


def test_data_integrity_create_and_verify_round_trip():
    config = canon.data_integrity_proof_configuration(
        DI_DOCUMENT, DI_OPTIONS, "", "{}"
    )
    assert '"cryptosuite":"eddsa-jcs-2022"' in config
    assert canon.data_integrity_transformed_document(
        DI_DOCUMENT, "eddsa-jcs-2022", "{}"
    ).startswith('{"@context":')
    assert len(canon.data_integrity_hash_data_hex(DI_DOCUMENT, DI_OPTIONS, "", "{}")) == 128
    proof = json.loads(
        canon.data_integrity_create_proof(
            DI_DOCUMENT, DI_OPTIONS, SMOKE_KEY, "", "{}", "test"
        )
    )
    assert proof["proofValue"].startswith("z")
    signed = {**json.loads(DI_DOCUMENT), "proof": proof}
    result = json.loads(
        canon.data_integrity_verify_proof(
            json.dumps(signed), ED_PUBLIC, "{}", "test"
        )
    )
    assert result["verified"] is True
    assert result["cryptosuite"] == "eddsa-jcs-2022"
    assert result["verified_document"]["id"] == "urn:example:doc"
    tampered = {**signed, "description": "goodbye"}
    result = json.loads(
        canon.data_integrity_verify_proof(
            json.dumps(tampered), ED_PUBLIC, "{}", "test"
        )
    )
    assert result["verified"] is False
    assert result["reason"] == "verification_failed"


def test_data_integrity_accepts_contexts_as_dict_and_refuses_bad_json():
    # An empty context map as a dict is equivalent to "{}".
    assert canon.data_integrity_hash_data_hex(
        DI_DOCUMENT, DI_OPTIONS, "", {}
    ) == canon.data_integrity_hash_data_hex(DI_DOCUMENT, DI_OPTIONS, "", "{}")
    with pytest.raises(ValueError, match="invalid contexts JSON"):
        canon.data_integrity_proof_configuration(
            DI_DOCUMENT, DI_OPTIONS, "", "{not json"
        )
    with pytest.raises(ValueError, match="contexts must be a JSON object"):
        canon.data_integrity_proof_configuration(DI_DOCUMENT, DI_OPTIONS, "", "[]")


# -- JWS / A2A -----------------------------------------------------------


def test_jws_protected_header_and_signing_input():
    assert canon.jws_encode_protected_header(JWS_HEADER) == JWS_HEADER_ENCODED
    assert canon.jws_decode_protected_header(JWS_HEADER_ENCODED) == JWS_HEADER
    expected = f"{JWS_HEADER_ENCODED}.eyJhIjpbdHJ1ZSxudWxsXSwiYiI6MX0"
    assert canon.jws_signing_input(JWS_HEADER, JWS_PAYLOAD) == expected
    assert canon.jws_signing_input_bytes(JWS_HEADER, b"raw") == (
        f"{JWS_HEADER_ENCODED}.cmF3"
    )


def test_jws_sign_and_verify():
    signed = json.loads(canon.jws_sign(JWS_HEADER, JWS_PAYLOAD, SMOKE_KEY, "test", ""))
    assert signed["protected"] == JWS_HEADER_ENCODED
    assert canon.jws_verify(
        signed["protected"], JWS_PAYLOAD, signed["signature"], ED_PUBLIC, "test"
    ) is True
    assert canon.jws_verify(
        signed["protected"],
        '{"a":[false],"b":1}',
        signed["signature"],
        ED_PUBLIC,
        "test",
    ) is False
    assert canon.jws_verify(
        signed["protected"], JWS_PAYLOAD, signed["signature"], bytes([1]) * 32, "test"
    ) is False
    raw_signed = json.loads(
        canon.jws_sign_bytes(JWS_HEADER, b"raw", SMOKE_KEY, "test", "")
    )
    assert canon.jws_verify_bytes(
        raw_signed["protected"], b"raw", raw_signed["signature"], ED_PUBLIC, "test"
    ) is True
    assert canon.jws_verify_bytes(
        raw_signed["protected"], b"rax", raw_signed["signature"], ED_PUBLIC, "test"
    ) is False


def test_jws_refuses_mismatched_expected_alg():
    with pytest.raises(ValueError):
        canon.jws_sign(JWS_HEADER, JWS_PAYLOAD, SMOKE_KEY, "test", "ES256")


def test_agent_card_sign_and_verify():
    assert canon.agent_card_canonical_payload(AGENT_CARD) == (
        '{"description":"Planner","name":"Agent","version":"1.0"}'
    )
    signature = canon.agent_card_sign(
        AGENT_CARD, AGENT_CARD_HEADER, SMOKE_KEY, "", "test", ""
    )
    assert canon.agent_card_verify(AGENT_CARD, signature, ED_PUBLIC, "test") is True
    assert (
        canon.agent_card_verify(
            '{"name":"Other","description":"Planner","version":"1.0"}',
            signature,
            ED_PUBLIC,
            "test",
        )
        is False
    )


def test_signed_receipt_sign_and_verify():
    sealed = canon.signed_receipt_sign(
        RECEIPT_BODY, SMOKE_KEY, RECEIPT_KID, "", "Ed25519", "test"
    )
    sealed_json = json.loads(sealed)
    assert canon.signed_receipt_content_id(sealed) == sealed_json["content_id"]
    assert canon.signed_receipt_signature_preimage(sealed).startswith("{")
    did_documents = {
        "did:web:issuer.example": {
            "id": "did:web:issuer.example",
            "verificationMethod": [
                {
                    "id": RECEIPT_KID,
                    "type": "JsonWebKey2020",
                    "publicKeyHex": ED_HEX,
                }
            ],
        }
    }
    result = json.loads(
        canon.signed_receipt_verify(
            sealed, json.dumps(did_documents), "[]", "test"
        )
    )
    assert result["code"] == "VALID"
    assert result["reason"] == "key_resolved"
    # Python dict/list arguments are serialized like their JSON text.
    result_dict = json.loads(
        canon.signed_receipt_verify(sealed, did_documents, [], "test")
    )
    assert result_dict == result


def test_signed_receipt_verify_refusals():
    with pytest.raises(ValueError, match="invalid did_documents JSON"):
        canon.signed_receipt_verify(RECEIPT_BODY, "{bad", "[]", "test")
    with pytest.raises(ValueError, match="did_documents must be a JSON object"):
        canon.signed_receipt_verify(RECEIPT_BODY, "[]", "[]", "test")
    with pytest.raises(ValueError, match="invalid trusted_public_keys JSON"):
        canon.signed_receipt_verify(RECEIPT_BODY, {}, "{bad", "test")
    with pytest.raises(ValueError, match="trusted_public_keys must be a JSON array"):
        canon.signed_receipt_verify(RECEIPT_BODY, {}, "{}", "test")
    with pytest.raises(ValueError, match="trusted_public_keys entries must be strings"):
        canon.signed_receipt_verify(RECEIPT_BODY, {}, [1], "test")


# -- PQ hybrid delegation ------------------------------------------------


def pq_envelope(composite):
    return json.dumps(
        {
            "pq_profile": "durga-pquip-agentic-v1",
            "suite_id": "HYBRID-ED25519-MLDSA65-SHAKE256",
            "policy_epoch": 1,
            "policy_manifest_sha256": "00",
            "invoker_pq_kid": composite,
            "hop_chain_digests": [],
            "effective_scope": [],
            "clean_context_root": "sha256:00",
            "iat": 100,
            "exp": 200,
            "nonce": "n1",
        }
    )


def test_pq_delegation_vectors_and_round_trip():
    composite = canon.pq_delegation_composite_kid(ED_HEX, ML_HEX)
    assert composite.startswith("shake256:")
    envelope = pq_envelope(composite)
    assert canon.pq_delegation_canonical_bytes(envelope).startswith("{")
    preimage = canon.pq_delegation_preimage(envelope)
    assert preimage[: len(b"PQ-AGENTIC-DELEGATION-V1\x00")] == (
        b"PQ-AGENTIC-DELEGATION-V1\x00"
    )
    assert canon.pq_delegation_preimage_hex(envelope) == preimage.hex()
    signed = canon.pq_delegation_sign(envelope, SMOKE_KEY, PQ_ML_KEY, "test")
    assert canon.pq_delegation_verify(signed, ED_HEX, ML_HEX, 150, "test") == "VALID"
    assert canon.pq_delegation_verify(signed, ED_HEX, ML_HEX, 300, "test") == "EXPIRED"


def test_pq_delegation_refusals():
    composite = canon.pq_delegation_composite_kid(ED_HEX, ML_HEX)
    envelope = pq_envelope(composite)
    signed = canon.pq_delegation_sign(envelope, SMOKE_KEY, PQ_ML_KEY, "test")
    with pytest.raises(ValueError, match="verification_time must be an integer Unix timestamp"):
        canon.pq_delegation_verify(signed, ED_HEX, ML_HEX, 150.5, "test")
    with pytest.raises(ValueError, match="verification_time must be an integer Unix timestamp"):
        canon.pq_delegation_verify(signed, ED_HEX, ML_HEX, float("nan"), "test")
    with pytest.raises(ValueError, match="invalid ed25519 public key hex"):
        canon.pq_delegation_verify(signed, "zz", ML_HEX, 150, "test")
    with pytest.raises(ValueError, match="invalid ml_dsa_65 public key hex"):
        canon.pq_delegation_verify(signed, ED_HEX, "zz", 150, "test")
    with pytest.raises(ValueError, match="unsupported signature backend"):
        canon.pq_delegation_sign(envelope, SMOKE_KEY, PQ_ML_KEY, "other")
