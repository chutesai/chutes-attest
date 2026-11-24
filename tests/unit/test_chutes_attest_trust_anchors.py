"""The pinned trust anchors: the Intel SGX Root CA and the AMD ARKs.

A rotation updates a pin and the expected value here together; any other edit to a pin fails
these assertions.
"""

import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_ATTEST_SRC = Path(__file__).resolve().parents[2]
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

intel_root = pytest.importorskip("chutes_attest.intel_root")
snp_verify = pytest.importorskip("chutes_attest.snp_verify")

# The expected pins.
_INTEL_SGX_ROOT_CA_DER_SHA256 = (
    "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"
)
_ARK_PUBKEY_SHA384 = {
    "Genoa": "32ab53a6ce5ec14926207396e5c475ae768a6a9831b7e860b5acf2e1c1dff222bc5a8bfc43eb5e06393189c1f246d880",
    "Milan": "1249f67f15cf229a4069195e1a9ce537d1765ef706a1f4a123c36be9518786515d25ecc007f366b564d2b3f31c48082e",
    # AMD KDS https://kdsintf.amd.com/vcek/v1/Turin/cert_chain (tests/assets/snp/kds-turin-cert_chain.pem).
    "Turin": "3475f08a9727f8ac9a1deaea5f2a2097aa59d64d05c2a678c229c873e6359d3a6926287a2a22cd5f88a385e333a2fcc5",
    # Siena has no KDS product of its own: its VCEKs are the Genoa product's, under the Genoa root.
    "Siena": "32ab53a6ce5ec14926207396e5c475ae768a6a9831b7e860b5acf2e1c1dff222bc5a8bfc43eb5e06393189c1f246d880",
}


def test_intel_sgx_root_ca_fingerprint_matches_contract():
    """The pinned Intel SGX Root CA must hash to the documented fingerprint."""
    actual = hashlib.sha256(intel_root.INTEL_SGX_ROOT_CA_DER).hexdigest()
    assert actual == _INTEL_SGX_ROOT_CA_DER_SHA256


def test_amd_ark_pins_match_contract():
    """The pinned AMD ARK SubjectPublicKeyInfo SHA-384s must match the expected set exactly."""
    assert snp_verify.ARK_PUBKEY_SHA384 == _ARK_PUBKEY_SHA384


def _self_signed_cert(not_before: datetime, not_after: datetime):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "parity-test")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )


def test_check_cert_time_valid_rejects_expired():
    """An expired chain certificate is rejected."""
    pytest.importorskip("cryptography")
    now = datetime.now(timezone.utc)
    expired = _self_signed_cert(now - timedelta(days=10), now - timedelta(days=1))
    with pytest.raises(snp_verify.QuoteParseError):
        snp_verify._check_cert_time_valid(expired, "test")


def test_check_cert_time_valid_accepts_in_window():
    """A currently valid chain certificate passes the validity-window check."""
    pytest.importorskip("cryptography")
    now = datetime.now(timezone.utc)
    valid = _self_signed_cert(now - timedelta(days=1), now + timedelta(days=1))
    assert snp_verify._check_cert_time_valid(valid, "test") is None


def test_check_tcb_binding_rejects_missing_vcek_extensions():
    """A VCEK lacking the TCB SPL extensions must not pass the reported_tcb binding vacuously:
    every SPL of the model's VCEK structure must be present and equal (four on family 19h, five
    with fmcSPL on Turin). The self-signed certificate here has no TCB OIDs, so binding fails."""
    pytest.importorskip("cryptography")
    from types import SimpleNamespace

    now = datetime.now(timezone.utc)
    vcek = _self_signed_cert(
        now - timedelta(days=1), now + timedelta(days=1)
    )  # no TCB OIDs
    # bootloader 7, tee 0, snp 23, microcode 72 in the family-19h layout.
    report = SimpleNamespace(reported_tcb=0x4817000000000007)
    with pytest.raises(snp_verify.QuoteParseError, match="missing TCB extension"):
        snp_verify._check_tcb_binding(report, vcek, "Genoa")
    with pytest.raises(snp_verify.QuoteParseError, match="missing TCB extension"):
        snp_verify._check_tcb_binding(report, vcek, "Turin")
