"""Tests for deterministic CBOR (moxml/canon-py#11, moxml/canon#445).

``canon.cbor_canonical_form`` / ``cbor_canonical_digest`` /
``cbor_equivalent`` / ``cbor_diff`` bind canon-rs's RFC 8949 Section
4.2.1 (core deterministic encoding) surface.

Vector provenance:

* ``test_cbor_corpus`` drives every row of the canon-rs conformance
  corpus ``cbor_canonical`` section (hex-encoded ``input_hex``,
  ``canonical_hex`` and ``digest``).
* ``appendix_a_*`` transcribe RFC 8949 Appendix A ("Examples of Encoded
  CBOR Data Items", Table 6) and Section 4.2.1 (deterministic encoding
  requirements): non-preferred floats normalize to the shortest form,
  indefinite-length items become definite, map keys sort bytewise by
  their deterministic encodings.
* The remaining tests pin NaN equivalence, the ``-0.0`` / ``+0.0``
  distinction, malformed and duplicate-key refusals, the nesting depth
  and node count hazard limits, the structured diff shapes and the
  Python argument/error mapping.
"""

import hashlib
import json
from pathlib import Path

import pytest

import canon


DATA = Path(__file__).parent / "data"
CORPUS = json.loads((DATA / "conformance.json").read_text(encoding="utf-8"))


def hex_bytes(text):
    return bytes.fromhex(text)


def to_hex(data):
    return data.hex()


def canonical_hex(text):
    return to_hex(canon.cbor_canonical_form(hex_bytes(text)))


# -- conformance corpus --------------------------------------------------


def test_corpus_carries_the_cbor_canonical_section():
    assert len(CORPUS.get("cbor_canonical", {})) >= 24


@pytest.mark.parametrize("name", sorted(CORPUS.get("cbor_canonical", {})))
def test_cbor_corpus(name):
    case = CORPUS["cbor_canonical"][name]
    data = hex_bytes(case["input_hex"])
    expected = hex_bytes(case["canonical_hex"])
    canonical = canon.cbor_canonical_form(data)
    assert isinstance(canonical, bytes), name
    assert canonical == expected, name
    assert to_hex(canonical) == case["canonical_hex"], name
    assert canon.cbor_canonical_form(bytearray(data)) == expected, name
    digest = case["digest"]
    assert hashlib.sha256(canonical).hexdigest() == digest, name
    assert canon.cbor_canonical_digest(data) == digest, name
    assert canon.cbor_canonical_digest(bytearray(data)) == digest, name
    # Idempotence: the canonical form is a fixed point.
    assert canon.cbor_canonical_form(canonical) == canonical, name
    assert canon.cbor_canonical_digest(canonical) == digest, name
    # Equivalence and diff agree with the canonical form.
    assert canon.cbor_equivalent(data, expected) is True, name
    assert canon.cbor_equivalent(expected, data) is True, name
    diff = canon.cbor_diff(data, expected)
    assert diff == {"equivalent": True, "differences": []}, name


# -- RFC 8949 Appendix A vectors -----------------------------------------


APPENDIX_A_DETERMINISTIC = [
    "00",
    "01",
    "0a",
    "17",
    "1818",
    "1819",
    "1864",
    "1903e8",
    "1a000f4240",
    "1b000000e8d4a51000",
    "1bffffffffffffffff",
    "c249010000000000000000",
    "3bffffffffffffffff",
    "c349010000000000000000",
    "20",
    "29",
    "3863",
    "3903e7",
    "f90000",
    "f98000",
    "f93c00",
    "fb3ff199999999999a",
    "f93e00",
    "f97bff",
    "fa47c35000",
    "fa7f7fffff",
    "fb7e37e43c8800759c",
    "f90001",
    "f90400",
    "f9c400",
    "fbc010666666666666",
    "f97c00",
    "f97e00",
    "f9fc00",
    "f4",
    "f5",
    "f6",
    "f7",
    "f0",
    "f8ff",
    "c074323031332d30332d32315432303a30343a30305a",
    "c11a514b67b0",
    "c1fb41d452d9ec200000",
    "d74401020304",
    "d818456449455446",
    "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
    "40",
    "4401020304",
    "60",
    "6161",
    "6449455446",
    "62225c",
    "62c3bc",
    "63e6b0b4",
    "64f0908591",
    "80",
    "83010203",
    "8301820203820405",
    "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
    "a0",
    "a201020304",
    "a26161016162820203",
    "826161a161626163",
    "a56161614161626142616361436164614461656145",
]


@pytest.mark.parametrize("vector", APPENDIX_A_DETERMINISTIC)
def test_appendix_a_deterministic_vectors_are_fixed_points(vector):
    data = hex_bytes(vector)
    assert canon.cbor_canonical_form(data) == data, vector
    assert canon.cbor_canonical_digest(data) == hashlib.sha256(data).hexdigest(), vector


@pytest.mark.parametrize(
    ("encoded", "expected"),
    [
        ("fa7f800000", "f97c00"),
        ("fa7fc00000", "f97e00"),
        ("faff800000", "f9fc00"),
        ("fb7ff0000000000000", "f97c00"),
        ("fb7ff8000000000000", "f97e00"),
        ("fbfff0000000000000", "f9fc00"),
        ("fbfff8000000000000", "f97e00"),
    ],
)
def test_appendix_a_nonpreferred_floats_normalize(encoded, expected):
    assert canonical_hex(encoded) == expected


@pytest.mark.parametrize(
    ("encoded", "expected"),
    [
        ("5f42010243030405ff", "450102030405"),
        ("7f657374726561646d696e67ff", "6973747265616d696e67"),
        ("9fff", "80"),
        ("9f018202039f0405ffff", "8301820203820405"),
        ("9f01820203820405ff", "8301820203820405"),
        ("83018202039f0405ff", "8301820203820405"),
        ("83019f0203ff820405", "8301820203820405"),
        (
            "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        ),
        ("bf61610161629f0203ffff", "a26161016162820203"),
        ("826161bf61626163ff", "826161a161626163"),
        ("bf6346756ef563416d7421ff", "a263416d74216346756ef5"),
    ],
)
def test_appendix_a_indefinite_vectors_normalize(encoded, expected):
    assert canonical_hex(encoded) == expected
    # Every normalized output is deterministic and a fixed point.
    canonical = hex_bytes(expected)
    assert canon.cbor_canonical_form(canonical) == canonical
    assert canon.cbor_canonical_digest(hex_bytes(encoded)) == hashlib.sha256(
        canonical
    ).hexdigest()


def test_rfc_4_2_1_map_key_order():
    # {10: 0, 100: 0, -1: 0, "z": 0, "aa": 0, [100]: 0, [-1]: 0,
    #  false: 0, "☃": 0, true: 0, null: 0}, reversed in the input.
    sorted_hex = [
        "0a",
        "1864",
        "20",
        "617a",
        "626161",
        "63e29883",
        "811864",
        "8120",
        "f4",
        "f5",
        "f6",
    ]
    entries = "".join(key + "00" for key in sorted_hex)
    # Build the input deterministically: map header + entries in reverse order.
    reversed_entries = "".join(key + "00" for key in reversed(sorted_hex))
    input_hex = "ab" + reversed_entries
    expected = "ab" + entries
    assert canonical_hex(input_hex) == expected
    assert canon.cbor_canonical_form(hex_bytes(expected)) == hex_bytes(expected)
    assert canon.cbor_equivalent(hex_bytes(input_hex), hex_bytes(expected)) is True


def test_map_key_order_is_bytewise_not_length_first():
    # { -1: 1, 100: 2 } -> keys sorted: 100 (0x1864), -1 (0x20)
    assert canonical_hex("a22001186402") == "a21864022001"


def test_negative_zero_and_positive_zero_are_distinct():
    assert canonical_hex("f90000") != canonical_hex("f98000")
    assert canon.cbor_equivalent(hex_bytes("f90000"), hex_bytes("f98000")) is False
    diff = canon.cbor_diff(hex_bytes("f90000"), hex_bytes("f98000"))
    assert diff["equivalent"] is False
    assert len(diff["differences"]) == 1
    assert diff["differences"][0]["kind"] == "value_mismatch"
    assert diff["differences"][0]["path"] == ""
    # Both zeros are distinct map keys and sort 0.0 (f90000) before -0.0 (f98000).
    assert canonical_hex("a2f9800002f9000001") == "a2f9000001f9800002"


def test_nan_values_are_all_equivalent():
    variants = [
        "f97e00",
        "f97e01",
        "f9fe00",
        "fa7fc00000",
        "faffc00001",
        "fb7ff8000000000000",
        "fbfff8000000000000",
    ]
    for variant in variants:
        assert canonical_hex(variant) == "f97e00", variant
    for left in variants:
        for right in variants:
            assert canon.cbor_equivalent(hex_bytes(left), hex_bytes(right)), (
                left,
                right,
            )
            assert (
                canon.cbor_canonical_digest(hex_bytes(left))
                == canon.cbor_canonical_digest(hex_bytes(right))
            )
    # Two NaN keys with different original encodings are one key.
    duplicate = "a2f97e0001fa7fc0000002"
    with pytest.raises(ValueError, match="duplicate map key"):
        canon.cbor_canonical_form(hex_bytes(duplicate))


def test_integer_extremes_and_nonpreferred_collapse():
    assert canonical_hex("3bffffffffffffffff") == "3bffffffffffffffff"
    assert canonical_hex("1bffffffffffffffff") == "1bffffffffffffffff"
    assert canonical_hex("1a00000017") == "17"
    assert canonical_hex("1b00000000000000ff") == "18ff"
    assert canonical_hex("1900ff") == "18ff"
    assert canonical_hex("3a00000017") == "37"
    assert canonical_hex("1a00000000") == "00"


def test_tags_are_preserved_with_shortest_tag_number():
    assert canonical_hex("d90018456449455446") == "d818456449455446"
    text = "d82076687474703a2f2f7777772e6578616d706c652e636f6d"
    assert canonical_hex(text) == text
    assert canonical_hex("c1c000") == "c1c000"
    assert canonical_hex("c100") != canonical_hex("c200")
    assert canon.cbor_equivalent(hex_bytes("c100"), hex_bytes("c200")) is False


def test_simple_values():
    for value in range(20):
        data = bytes([0xE0 | value])
        assert canon.cbor_canonical_form(data) == data
    for value in range(32, 256):
        data = bytes([0xF8, value])
        assert canon.cbor_canonical_form(data) == data
    assert canon.cbor_canonical_form(bytes([0xF4])) == bytes([0xF4])  # false
    assert canon.cbor_canonical_form(bytes([0xF5])) == bytes([0xF5])  # true
    assert canon.cbor_canonical_form(bytes([0xF6])) == bytes([0xF6])  # null
    assert canon.cbor_canonical_form(bytes([0xF7])) == bytes([0xF7])  # undefined
    # Reserved simple values 24..=31 are refused.
    for value in range(24, 32):
        with pytest.raises(ValueError, match="CBOR parse error"):
            canon.cbor_canonical_form(bytes([0xF8, value]))


def test_text_strings_must_be_valid_utf8():
    assert canonical_hex("62c3bc") == "62c3bc"
    for invalid in [
        "6180",  # lone continuation byte 0x80
        "61ff",  # 0xff is never valid UTF-8
        "62c080",  # overlong NUL
        "62c3",  # truncated 2-byte sequence
        "63eda080",  # UTF-8 encoded surrogate U+D800
    ]:
        with pytest.raises(ValueError, match="CBOR parse error"):
            canon.cbor_canonical_form(hex_bytes(invalid))


def test_indefinite_length_validation():
    assert canonical_hex("5fff") == "40"
    assert canonical_hex("7fff") == "60"
    assert canonical_hex("5f40ff") == "40"
    assert canonical_hex("7f60ff") == "60"
    assert canonical_hex("9f80ff") == "8180"
    assert canonical_hex("bf616101ff") == "a1616101"
    for invalid in [
        "5f",
        "7f",
        "9f",
        "bf",
        "bf6161",
        "bf6161ff",
        "5f6161ff",
        "7f4101ff",
        "5f5fffff",
        "7f7fffff",
        "5f4101",
        "ff",
        "81ff",
        "a1ff",
        "a16161ff",
        "7f61c361bcff",  # a character split across text chunks
    ]:
        with pytest.raises(ValueError, match="CBOR parse error"):
            canon.cbor_canonical_form(hex_bytes(invalid))


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "18",
        "1901",
        "1a0001",
        "1b00000000000001",
        "1c",
        "1d",
        "1e",
        "3c",
        "5c",
        "7c",
        "9c",
        "bc",
        "dc",
        "fc",
        "1f",
        "3f",
        "df",
        "436162",
        "63e6b0",
        "6261",
        "8301",
        "a101",
        "c0",
        "fb3ff000",
        "f93c",
        "0000",
        "00ff",
        "5bffffffffffffffff",
        "9a00010000",
    ],
)
def test_malformed_inputs_are_rejected(invalid):
    data = hex_bytes(invalid)
    with pytest.raises(ValueError, match="CBOR parse error"):
        canon.cbor_canonical_form(data)
    with pytest.raises(ValueError, match="CBOR parse error"):
        canon.cbor_canonical_digest(data)
    with pytest.raises(ValueError, match="CBOR parse error"):
        canon.cbor_equivalent(data, b"\x00")
    with pytest.raises(ValueError, match="CBOR parse error"):
        canon.cbor_diff(b"\x00", data)


def test_duplicate_map_keys_are_rejected():
    for duplicate in [
        "a201010102",  # literal duplicate
        "a20101180102",  # same key, non-preferred argument encoding
        "bf616101616102ff",  # indefinite-length map with duplicate keys
        "a2810101810102",  # composite key duplicate: [1] twice
    ]:
        with pytest.raises(ValueError, match="duplicate map key"):
            canon.cbor_canonical_form(hex_bytes(duplicate))
    # Map keys and values are both allowed to repeat across different keys.
    assert canon.cbor_canonical_form(hex_bytes("a201010201")) == hex_bytes(
        "a201010201"
    )


def test_nesting_depth_limit():
    ok = bytes([0x81]) * 128 + b"\x00"
    assert canon.cbor_canonical_form(ok) == ok
    too_deep = bytes([0x81]) * 129 + b"\x00"
    with pytest.raises(ValueError, match="cbor_depth"):
        canon.cbor_canonical_form(too_deep)
    nested_tags = bytes([0xC0]) * 129 + b"\x00"
    with pytest.raises(ValueError, match="cbor_depth"):
        canon.cbor_canonical_form(nested_tags)


def test_node_count_limit():
    count = 1_000_001
    data = b"\x9a" + count.to_bytes(4, "big") + b"\x00" * count
    with pytest.raises(ValueError, match="cbor_nodes"):
        canon.cbor_canonical_form(data)


# -- equivalence and diff ------------------------------------------------


def test_equivalence_is_data_model_equality():
    assert canon.cbor_equivalent(
        hex_bytes("a2616101616202"), hex_bytes("a2616202616101")
    )
    assert canon.cbor_equivalent(
        hex_bytes("a2616101616202"), hex_bytes("bf616101616202ff")
    )
    assert canon.cbor_equivalent(hex_bytes("1864"), hex_bytes("190064"))
    assert canon.cbor_equivalent(hex_bytes("fa3f800000"), hex_bytes("f93c00"))
    assert canon.cbor_equivalent(
        hex_bytes("5f42010243030405ff"), hex_bytes("450102030405")
    )
    assert canon.cbor_equivalent(
        hex_bytes("7f657374726561646d696e67ff"), hex_bytes("6973747265616d696e67")
    )
    # Different types, array order and tags are not equivalent.
    assert not canon.cbor_equivalent(hex_bytes("01"), hex_bytes("f93c00"))
    assert not canon.cbor_equivalent(hex_bytes("01"), hex_bytes("f6"))
    assert not canon.cbor_equivalent(hex_bytes("820102"), hex_bytes("820201"))
    assert not canon.cbor_equivalent(hex_bytes("c100"), hex_bytes("c200"))
    # Malformed input is an error, not False.
    with pytest.raises(ValueError, match="CBOR parse error"):
        canon.cbor_equivalent(hex_bytes("ff"), hex_bytes("00"))


def test_diff_reports_structured_differences():
    # First:  {"a": [1, 2], "b": 3}
    first = hex_bytes("a26161820102616203")
    # Second: {"a": [1, 4, 5], "c": true}
    second = hex_bytes("a26161830104056163f5")
    result = canon.cbor_diff(first, second)
    assert result["equivalent"] is False
    assert [
        (entry["path"], entry["kind"]) for entry in result["differences"]
    ] == [
        ("/a/1", "value_mismatch"),
        ("/a/2", "extra_node"),
        ("/b", "missing_node"),
        ("/c", "extra_node"),
    ]
    for entry in result["differences"]:
        assert set(entry) == {"path", "kind", "message", "value_a", "value_b"}
        assert isinstance(entry["message"], str) and entry["message"]
    assert result["differences"][0]["value_a"] == "2"
    assert result["differences"][0]["value_b"] == "4"
    assert result["differences"][1]["value_a"] is None
    assert result["differences"][1]["value_b"] == "5"
    assert result["differences"][2]["value_a"] == "3"
    assert result["differences"][2]["value_b"] is None
    assert result["differences"][3]["value_a"] is None
    assert result["differences"][3]["value_b"] == "true"


def test_diff_of_equivalent_documents_is_empty():
    reordered = hex_bytes("bf616101616202ff")
    result = canon.cbor_diff(hex_bytes("a2616101616202"), reordered)
    assert result == {"equivalent": True, "differences": []}


def test_diff_type_mismatch_and_paths():
    mismatch = canon.cbor_diff(hex_bytes("01"), hex_bytes("f93c00"))
    assert mismatch["equivalent"] is False
    assert len(mismatch["differences"]) == 1
    entry = mismatch["differences"][0]
    assert entry["path"] == ""
    assert entry["kind"] == "type_mismatch"
    assert "unsigned integer" in entry["message"]
    assert "floating-point number" in entry["message"]

    # Non-text map key path uses diagnostic notation; text keys are
    # RFC 6901 escaped.
    key_diff = canon.cbor_diff(hex_bytes("a1016161"), hex_bytes("a1016162"))
    assert key_diff["differences"][0]["path"] == "/1"
    escaped = canon.cbor_diff(hex_bytes("a163612f6201"), hex_bytes("a163612f6202"))
    assert escaped["differences"][0]["path"] == "/a~1b"

    # Tags with different numbers mismatch; identical tags recurse.
    tag_diff = canon.cbor_diff(hex_bytes("c101"), hex_bytes("c201"))
    assert tag_diff["differences"][0]["kind"] == "value_mismatch"
    assert "tag" in tag_diff["differences"][0]["message"]
    tag_inner = canon.cbor_diff(hex_bytes("c101"), hex_bytes("c102"))
    assert tag_inner["differences"][0]["kind"] == "value_mismatch"
    assert len(tag_inner["differences"]) == 1
    assert canon.cbor_diff(hex_bytes("c101"), hex_bytes("c101")) == {
        "equivalent": True,
        "differences": [],
    }


# -- API surface ---------------------------------------------------------


def test_cbor_functions_are_exported():
    for name in (
        "cbor_canonical_form",
        "cbor_canonical_digest",
        "cbor_equivalent",
        "cbor_diff",
    ):
        assert name in canon.__all__
        assert callable(getattr(canon, name))


def test_cbor_argument_types():
    with pytest.raises(TypeError, match="bytes or bytearray"):
        canon.cbor_canonical_form("00")
    with pytest.raises(TypeError, match="bytes or bytearray"):
        canon.cbor_canonical_digest("00")
    with pytest.raises(TypeError, match="bytes or bytearray"):
        canon.cbor_equivalent("00", b"\x00")
    with pytest.raises(TypeError, match="bytes or bytearray"):
        canon.cbor_diff(b"\x00", 42)
    # bytearray inputs are accepted everywhere bytes are.
    assert canon.cbor_canonical_form(bytearray(b"\x00")) == b"\x00"
    assert canon.cbor_canonical_digest(bytearray(b"\x00")) == (
        hashlib.sha256(b"\x00").hexdigest()
    )
    assert canon.cbor_equivalent(bytearray(b"\x00"), b"\x00") is True
    assert canon.cbor_diff(bytearray(b"\x00"), b"\x00") == {
        "equivalent": True,
        "differences": [],
    }
