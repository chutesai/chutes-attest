import struct
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_ATTEST_SRC = _REPO
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))
_FIXTURE_SRC = _REPO / "tests" / "fixtures"
if str(_FIXTURE_SRC) not in sys.path:
    sys.path.insert(0, str(_FIXTURE_SRC))

from chutes_attest.quote import QuoteParseError, parse_quote  # noqa: E402
from tdx_synthetic import (  # noqa: E402
    EXPECTED,
    SYNTHETIC_TDX_V4_QUOTE,
    build_synthetic_tdx_v4_quote,
)


@pytest.fixture
def synthetic_v4_quote():
    return SYNTHETIC_TDX_V4_QUOTE


def test_standalone_synthetic_v4_fixture_exact_parse(synthetic_v4_quote):
    quote = parse_quote(synthetic_v4_quote)
    assert quote.version == 4
    assert quote.att_key_type == 2
    assert quote.tee_type == 0x81
    for field, expected in EXPECTED.items():
        assert getattr(quote, field) == expected


def test_standalone_rejects_v5_before_using_v4_offsets(synthetic_v4_quote):
    quote = bytearray(synthetic_v4_quote)
    struct.pack_into("<H", quote, 0, 5)
    with pytest.raises(QuoteParseError, match="only TDX quote v4"):
        parse_quote(bytes(quote))


def test_standalone_rejects_malformed_v4_header(synthetic_v4_quote):
    quote = bytearray(synthetic_v4_quote)
    struct.pack_into("<I", quote, 4, 0)
    with pytest.raises(QuoteParseError, match="Not a TDX quote"):
        parse_quote(bytes(quote))


def test_standalone_rejects_truncated_v4_report(synthetic_v4_quote):
    with pytest.raises(QuoteParseError, match="body is truncated"):
        parse_quote(synthetic_v4_quote[:632])


def test_standalone_rejects_truncated_declared_signature(synthetic_v4_quote):
    quote = bytearray(synthetic_v4_quote)
    struct.pack_into("<I", quote, 632, len(quote))
    with pytest.raises(
        QuoteParseError, match="signature body is malformed or truncated"
    ):
        parse_quote(bytes(quote))


def test_standalone_rejects_zero_length_signature_body(synthetic_v4_quote):
    quote = bytearray(synthetic_v4_quote)
    struct.pack_into("<I", quote, 632, 0)
    with pytest.raises(QuoteParseError, match="signature body is malformed"):
        parse_quote(bytes(quote))


# The TD identity is parsed at the TD report offsets and a manifest may pin it;
# MRCONFIGID/MROWNER/MROWNERCONFIG default to all-zero.

_ASSET_QUOTE = _REPO / "tests" / "assets" / "quote.bin"
_REGISTERS = {
    key: EXPECTED[key] for key in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
}


def _expected(td_identity=None):
    from chutes_attest.manifest import ExpectedMeasurements

    document = dict(_REGISTERS)
    if td_identity is not None:
        document["td_identity"] = td_identity
    return ExpectedMeasurements.model_validate(document)


def test_td_identity_fields_parsed_and_zero_default():
    from chutes_attest.verifier import td_identity_check

    quote = parse_quote(SYNTHETIC_TDX_V4_QUOTE)
    for field in ("xfam", "mr_config_id", "mr_owner", "mr_owner_config", "mr_seam"):
        assert getattr(quote, field) == EXPECTED[field]
    # The real quote: XFAM E7020600..., zero MR*.
    real = parse_quote(_ASSET_QUOTE.read_bytes())
    assert real.xfam == "E702060000000000"
    assert real.mr_config_id == real.mr_owner == real.mr_owner_config == "0" * 96
    assert len(real.mr_seam) == 96
    # No pin: zero MR* pass (XFAM recorded, unconstrained); any non-zero MR* fails.
    row = td_identity_check(quote, _expected())
    assert row.passed is True and "XFAM=E702060000000000 recorded" in row.detail
    for field in ("mr_config_id", "mr_owner", "mr_owner_config"):
        tampered = parse_quote(build_synthetic_tdx_v4_quote(**{field: "11" * 48}))
        row = td_identity_check(tampered, _expected())
        assert row.passed is False and f"{field} is non-zero" in row.detail
    other_xfam = parse_quote(build_synthetic_tdx_v4_quote(xfam="E700000000000000"))
    assert td_identity_check(other_xfam, _expected()).passed is True
    # as_upper() stays the five registers the MRTD/RTMR rows compare.
    assert set(_expected({"xfam": "e702060000000000"}).as_upper()) == set(_REGISTERS)


def test_pinned_td_identity_mismatch_fails():
    from chutes_attest.verifier import td_identity_check

    owner = "AB" * 48
    quote = parse_quote(build_synthetic_tdx_v4_quote(mr_owner=owner))
    assert td_identity_check(quote, _expected({"mr_owner": owner.lower()})).passed
    row = td_identity_check(quote, _expected({"mr_owner": "CD" * 48}))
    assert row.passed is False and "mr_owner differs from the pin" in row.detail
    # A pin naming XFAM only still requires the unnamed MR* to be zero.
    row = td_identity_check(quote, _expected({"xfam": "E702060000000000"}))
    assert row.passed is False and "mr_owner is non-zero" in row.detail
    row = td_identity_check(
        parse_quote(SYNTHETIC_TDX_V4_QUOTE), _expected({"xfam": "E700000000000000"})
    )
    assert row.passed is False and "xfam differs from the pin" in row.detail
    for bad in ({}, {"xfam": "E7"}, {"mr_owner": "Z" * 96}, {"mr_seam": "0" * 96}):
        with pytest.raises(ValueError):
            _expected(bad)


def test_dcap_authenticated_identity_must_match_the_parsed_bytes():
    from chutes_attest.verifier import dcap_identity_match

    quote = parse_quote(SYNTHETIC_TDX_V4_QUOTE)
    td10 = {name: EXPECTED[name].lower() for name in ("xfam", "mr_owner", "mr_seam")}
    assert dcap_identity_match(td10, quote) is True
    assert dcap_identity_match({}, quote) is True
    assert dcap_identity_match({**td10, "mr_owner": "11" * 48}, quote) is False


