"""Tests for the CBOR-LD 1.0 wrappers (moxml/canon-py#23).

CBOR-LD 1.0 encoding and decoding of JSON-LD documents: the tag-51997
wire structure (`[registry_entry_id, document]`), the default published
registry entry 1, an explicit registry entry or ID, and the static
offline context loader. The deterministic vectors are the canon-rs
cborld test cases (``tests/cborld.rs``).
"""

import json

import pytest

import canon


def test_empty_document_default_and_uncompressed_entries():
    assert canon.cborld_encode("{}").hex() == "d9cb1d8201a0"
    assert canon.cborld_encode("{}", '{"registry_entry_id": 0}').hex() == (
        "d9cb1d8200a0"
    )
    assert canon.cborld_encode("{}", {"registry_entry_id": 0}).hex() == (
        "d9cb1d8200a0"
    )


def test_explicit_registry_entry_ids():
    assert canon.cborld_encode("{}", {"registry_entry": {"id": 16}}).hex() == (
        "d9cb1d8210a0"
    )
    assert canon.cborld_encode("{}", {"registry_entry": {"id": 128}}).hex() == (
        "d9cb1d821880a0"
    )


def test_document_round_trip_is_deterministic():
    payload = canon.cborld_encode('{"@context":{"foo":"ex:foo"},"foo":"bar"}')
    assert payload.hex().startswith("d9cb1d8201")
    assert canon.cborld_decode(payload) == '{"@context":{"foo":"ex:foo"},"foo":"bar"}'
    # Input key order does not affect the deterministic encoding.
    reordered = canon.cborld_encode('{"foo":"bar","@context":{"foo":"ex:foo"}}')
    assert reordered == payload
    # bytes and bytearray payload inputs are accepted alike.
    assert canon.cborld_decode(bytearray(payload)) == canon.cborld_decode(payload)


def test_array_values_round_trip():
    document = '{"@context": {"foo": "ex:foo"}, "foo": ["a", 1, true, null, 1.5]}'
    payload = canon.cborld_encode(document.encode("utf-8"))
    assert canon.cborld_decode(payload) == (
        '{"@context":{"foo":"ex:foo"},"foo":["a",1,true,null,1.5]}'
    )


def test_static_offline_context_loader_as_dict_and_json_text():
    options = {
        "contexts": {
            "https://example.org/ctx": {
                "@context": {"name": "https://example.org/name"}
            }
        }
    }
    document = '{"@context":"https://example.org/ctx","name":"x"}'
    payload = canon.cborld_encode(document, options)
    assert canon.cborld_decode(payload, options) == document
    options_text = json.dumps(options)
    assert canon.cborld_encode(document, options_text) == payload


def test_remote_context_is_refused_without_offline_contexts():
    with pytest.raises(ValueError, match="remote context refused"):
        canon.cborld_encode('{"@context":"https://example.org/ctx","name":"x"}')


def test_options_and_payload_refusals():
    with pytest.raises(ValueError, match="invalid CBOR-LD options JSON"):
        canon.cborld_encode("{}", "{not json")
    with pytest.raises(ValueError, match="CBOR-LD options must be a JSON object"):
        canon.cborld_encode("{}", "[]")
    with pytest.raises(ValueError, match="malformed CBOR-LD payload"):
        canon.cborld_decode(b"\xff")
    payload = canon.cborld_encode('{"@context":{"foo":"ex:foo"},"foo":"bar"}')
    with pytest.raises(ValueError, match="registry entry 1"):
        canon.cborld_decode(payload, {"registry_entry_id": 0})
    with pytest.raises(TypeError, match="options_json must be str, dict, list or None"):
        canon.cborld_encode("{}", 5)
