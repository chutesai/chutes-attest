"""SEV-SNP chain and parser policy.

CRL lookups, the required-model ARK pin on every chain origin, the VCEK productName binding, the
VLEK refusal and the parse-time report-version gate. The synthetic material comes from
tests/fixtures/snp_synthetic.py; vcek.der is a real serial-0 Genoa VCEK.
"""

import asyncio
import sys
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from chutes_attest import snp_policy, snp_verify
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_quote import parse_snp_report
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))

import snp_synthetic  # noqa: E402

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "snp"


@pytest.fixture(autouse=True)
def _clear_crl_cache():
    snp_verify._CRL_CACHE.clear()
    yield
    snp_verify._CRL_CACHE.clear()


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject_key, issuer_key, *, subject, issuer, is_ca):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def _crl(issuer_cert, issuer_key, *, expired=False, revoked=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now - timedelta(hours=2))
        .next_update(
            now - timedelta(minutes=1) if expired else now + timedelta(hours=2)
        )
    )
    if revoked is not None:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked.serial_number)
            .revocation_date(now - timedelta(minutes=1))
            .build()
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _der(crl):
    return crl.public_bytes(serialization.Encoding.DER)


def _three_tier_snp_chain():
    """Self-signed ARK -> ASK (signed by the ARK key) -> VCEK (signed by the ASK key)."""
    ark_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ask_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ark = _certificate(
        ark_key,
        ark_key,
        subject=_name("ARK-Genoa"),
        issuer=_name("ARK-Genoa"),
        is_ca=True,
    )
    ask = _certificate(
        ask_key, ark_key, subject=_name("SEV-Genoa"), issuer=ark.subject, is_ca=True
    )
    vcek = _certificate(
        leaf_key, ask_key, subject=_name("SEV-VCEK"), issuer=ask.subject, is_ca=False
    )
    return ark_key, ark, ask_key, ask, vcek


def _revocation(vcek, ask, ark, fetched=None, **kwargs):
    with patch.object(snp_verify, "_fetch_crl", new_callable=AsyncMock, **kwargs):
        return asyncio.run(
            snp_verify._check_revocation(vcek, ask, ark, "Genoa", timeout=1)
        )


def test_ask_issued_crl_revokes_leaf_on_three_certificate_chain():
    """An ASK-issued CRL governs leaves: the VCEK serial is looked up, the ASK's is not."""
    _ark_key, ark, ask_key, ask, vcek = _three_tier_snp_chain()
    with pytest.raises(QuoteParseError, match="VCEK certificate is revoked"):
        _revocation(vcek, ask, ark, return_value=_der(_crl(ask, ask_key, revoked=vcek)))
    snp_verify._CRL_CACHE.clear()
    assert (
        _revocation(vcek, ask, ark, return_value=_der(_crl(ask, ask_key, revoked=ask)))
        == "good"
    )


def test_ark_issued_crl_listing_ask_serial_revokes_chain():
    """AMD's ARK-issued product CRL lists ASK serials; a listed ASK fails."""
    ark_key, ark, _ask_key, ask, vcek = _three_tier_snp_chain()
    with pytest.raises(QuoteParseError, match="ASK certificate is revoked"):
        _revocation(vcek, ask, ark, return_value=_der(_crl(ark, ark_key, revoked=ask)))
    snp_verify._CRL_CACHE.clear()
    assert _revocation(vcek, ask, ark, return_value=_der(_crl(ark, ark_key))) == "good"


def test_ark_issued_crl_listing_ask_serial_revokes_from_cache_and_outage_grace():
    """The cached and outage-grace paths look up the same serial as the fresh path."""
    ark_key, ark, _ask_key, ask, vcek = _three_tier_snp_chain()
    fresh = _crl(ark, ark_key, revoked=ask)
    snp_verify._CRL_CACHE["Genoa"] = snp_verify._cache_record(_der(fresh), fresh, ark)
    with pytest.raises(QuoteParseError, match="ASK certificate is revoked"):
        _revocation(vcek, ask, ark, side_effect=AssertionError("no fetch"))
    expired = _crl(ark, ark_key, expired=True, revoked=ask)
    snp_verify._CRL_CACHE["Genoa"] = snp_verify._cache_record(
        _der(expired), expired, ark
    )
    with patch.object(
        snp_verify,
        "_fetch_crl",
        new_callable=AsyncMock,
        side_effect=OSError("KDS down"),
    ):
        with pytest.raises(QuoteParseError, match="ASK certificate is revoked"):
            asyncio.run(
                snp_verify._check_revocation(
                    vcek, ask, ark, "Genoa", timeout=1, outage_grace_seconds=120
                )
            )


def _der_length(length):
    if length < 128:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag, content):
    return bytes([tag]) + _der_length(len(content)) + content


def _der_integer(value):
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _der_tlv(0x02, encoded)


def _crl_der_with_serial_zero_entry(issuer_cert, issuer_key):
    """Hand-rolled CRL DER whose only entry is serial 0 (the builder refuses non-positive serials)."""
    sha256_rsa = _der_tlv(0x30, bytes.fromhex("06092a864886f70d01010b") + b"\x05\x00")

    def utc(text):
        return _der_tlv(0x17, text.encode("ascii"))

    entry = _der_tlv(0x30, _der_integer(0) + utc("250601000000Z"))
    tbs = _der_tlv(
        0x30,
        _der_integer(1)
        + sha256_rsa
        + issuer_cert.subject.public_bytes()
        + utc("250101000000Z")
        + utc("450101000000Z")
        + _der_tlv(0x30, entry),
    )
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    return _der_tlv(0x30, tbs + sha256_rsa + _der_tlv(0x03, b"\x00" + signature))


def test_ark_issued_crl_listing_only_serial_zero_is_not_a_vcek_revocation():
    """Serial 0 (every real VCEK) in an ARK-issued CRL is not a VCEK revocation signal."""
    ark_key, ark, _ask_key, ask, _vcek = _three_tier_snp_chain()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        real_vcek = x509.load_der_x509_certificate((ASSETS / "vcek.der").read_bytes())
        assert real_vcek.serial_number == 0
        serial_zero = _crl_der_with_serial_zero_entry(ark, ark_key)
        crl = x509.load_der_x509_crl(serial_zero)
        assert crl.is_signature_valid(ark.public_key())
        assert crl.get_revoked_certificate_by_serial_number(0) is not None
        assert _revocation(real_vcek, ask, ark, return_value=serial_zero) == "good"


def test_degenerate_two_certificate_chain_looks_up_the_leaf():
    """With ``ask is ark`` the CRL signer directly issued the leaf, so the leaf is looked up."""
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        issuer_key,
        issuer_key,
        subject=_name("issuer"),
        issuer=_name("issuer"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_key,
        subject=_name("leaf"),
        issuer=issuer.subject,
        is_ca=False,
    )
    with pytest.raises(QuoteParseError, match="VCEK certificate is revoked"):
        _revocation(
            leaf,
            issuer,
            issuer,
            return_value=_der(_crl(issuer, issuer_key, revoked=leaf)),
        )
    snp_verify._CRL_CACHE.clear()
    assert (
        _revocation(
            leaf,
            issuer,
            issuer,
            return_value=_der(_crl(issuer, issuer_key, revoked=issuer)),
        )
        == "good"
    )


def _trust(monkeypatch, bundle, model):
    """Register the synthetic ARK under ``model`` and seed an authenticated ASK-issued CRL. A
    synthetic model also gets the family-19h TCB layout, the same way it gets a synthetic ARK
    pin."""
    if model not in snp_policy.TCB_LAYOUTS:
        monkeypatch.setitem(
            snp_policy.TCB_LAYOUTS, model, snp_policy.TCB_LAYOUTS["Genoa"]
        )
    monkeypatch.setitem(snp_verify.ARK_PUBKEY_SHA384, model, bundle.ark_spki_sha384)
    _vcek, ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    crl = x509.load_der_x509_crl(bundle.crl_der)
    snp_verify._CRL_CACHE[model] = snp_verify._cache_record(bundle.crl_der, crl, ask)


def _verify(bundle, model):
    return asyncio.run(
        snp_verify.verify_snp_report(
            parse_snp_report(bundle.report),
            model=model,
            cert_chain=bundle.aux,
            timeout=1,
        )
    )


def test_synthetic_inline_chain_verifies_and_exposes_model_and_product_name(
    monkeypatch,
):
    bundle = snp_synthetic.SYNTHETIC_SNP_BUNDLE
    _trust(monkeypatch, bundle, "Synthetic")
    result = _verify(bundle, "Synthetic")
    assert result.valid, result.errors
    assert result.matched_model == "Synthetic"
    assert result.vcek_product_name == "Synthetic"


def test_inline_chain_of_other_model_is_refused(monkeypatch):
    """The inline (prover-supplied) chain is pinned to the caller's model: a chain rooted in
    another family's ARK fails.
    """
    bundle = snp_synthetic.SYNTHETIC_SNP_BUNDLE
    _trust(monkeypatch, bundle, "Synthetic")
    snp_verify._CRL_CACHE["Genoa"] = snp_verify._CRL_CACHE["Synthetic"]
    result = _verify(bundle, "Genoa")
    assert result.valid is False
    assert any("does not match the pinned AMD root" in error for error in result.errors)


@pytest.mark.parametrize(
    ("product_name", "detail"),
    [("Milan-B0", "does not match the pinned"), (None, "no decodable productName")],
)
def test_vcek_product_name_must_match_the_pinned_model(
    monkeypatch, product_name, detail
):
    bundle = snp_synthetic.build_synthetic_snp_bundle(product_name=product_name)
    _trust(monkeypatch, bundle, "Synthetic")
    result = _verify(bundle, "Synthetic")
    assert result.valid is False and any(detail in error for error in result.errors)


@pytest.mark.parametrize(
    "overrides",
    [
        {"report_fields": {"signing_key_word": 1 << 2}},
        {"leaf_common_name": "VLEK-Synthetic"},
    ],
    ids=["signing_key_word", "vlek_common_name"],
)
def test_vlek_is_refused(monkeypatch, overrides):
    bundle = snp_synthetic.build_synthetic_snp_bundle(**overrides)
    _trust(monkeypatch, bundle, "Synthetic")
    result = _verify(bundle, "Synthetic")
    assert result.valid is False
    assert any("VLEK signing keys are not accepted" in error for error in result.errors)


def test_model_is_required():
    """No default processor family; the pin needs the caller's model."""
    report = parse_snp_report(snp_synthetic.SYNTHETIC_SNP_BUNDLE.report)
    with pytest.raises(TypeError):
        asyncio.run(
            snp_verify.verify_snp_report(
                report, cert_chain=snp_synthetic.SYNTHETIC_SNP_BUNDLE.aux
            )
        )
    _vcek, _ask, ark = snp_verify.parse_ghcb_cert_table(
        snp_synthetic.SYNTHETIC_SNP_BUNDLE.aux
    )
    with pytest.raises(QuoteParseError, match="processor model is required"):
        snp_verify._pin_ark(ark, None)


@pytest.mark.parametrize("version", [1, 4, 6])
def test_unsupported_report_versions_are_refused_at_parse(version):
    """Only report versions 2, 3 and 5 are parsed."""
    report = snp_synthetic.build_synthetic_snp_report(version=version)
    with pytest.raises(QuoteParseError, match="Unsupported SNP report version"):
        parse_snp_report(report)


@pytest.mark.parametrize("version", [2, 3, 5])
def test_supported_report_versions_parse_with_policy_fields(version):
    parsed = parse_snp_report(snp_synthetic.build_synthetic_snp_report(version=version))
    assert parsed.version == parsed.fields.version == version
    assert parsed.fields.committed_tcb == parsed.reported_tcb
    assert (parsed.fields.cpuid_fam_id is None) is (version < 3)
