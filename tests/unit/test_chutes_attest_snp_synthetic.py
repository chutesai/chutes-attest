"""Synthetic SEV-SNP crypto and manifest-constraint coverage.

The synthetic builder (``tests/fixtures/snp_synthetic.py``) is deterministic; its report bytes are
pinned by digest.
"""

import hashlib
import sys
from pathlib import Path

import pytest
from cryptography import x509

_REPO = Path(__file__).resolve().parents[2]
for source in (
    _REPO,
    _REPO / "tests" / "fixtures",
):
    if str(source) not in sys.path:
        sys.path.insert(0, str(source))

from chutes_attest import snp_policy, snp_verify  # noqa: E402
from chutes_attest.manifest import MeasurementManifest  # noqa: E402
from chutes_attest.snp_quote import parse_snp_report  # noqa: E402
from chutes_attest.verifier import verify_snp_manifest_constraints  # noqa: E402
from snp_synthetic import SYNTHETIC_ID_KEY_DIGEST as ID_KEY_DIGEST  # noqa: E402
from snp_synthetic import SYNTHETIC_MEASUREMENT as MEASUREMENT  # noqa: E402
from snp_synthetic import SYNTHETIC_MODEL as MODEL  # noqa: E402
from snp_synthetic import SYNTHETIC_POLICY as POLICY  # noqa: E402
from snp_synthetic import SYNTHETIC_SNP_BUNDLE  # noqa: E402
from snp_synthetic import SYNTHETIC_TCB as TCB  # noqa: E402
from snp_synthetic import SYNTHETIC_VMPL as VMPL  # noqa: E402

FROZEN_SYNTHETIC_REPORT_SHA256 = (
    "75aa76c0859e48d5e256ebe7c89c64f87f8358a44fdabfc9f009f7cbe596f6ad"
)


def test_frozen_synthetic_report_bytes_are_pinned():
    """COMMITTED = CURRENT = LAUNCH = REPORTED = 0x4817000000000007, CPUID 19/11/01, firmware
    1.55.0, deterministic RFC 6979 ECDSA.
    """
    report = SYNTHETIC_SNP_BUNDLE.report
    assert hashlib.sha256(report).hexdigest() == FROZEN_SYNTHETIC_REPORT_SHA256
    assert parse_snp_report(report).reported_tcb == 0x4817000000000007


def _manifest(*, expected_vmpl=VMPL, id_key_digest=ID_KEY_DIGEST):
    return MeasurementManifest.model_validate(
        {
            "schema_version": 1,
            "image": "synthetic-snp-parser-fixture",
            "image_version": "1.0.0",
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "snp": {
                "measurement": MEASUREMENT,
                "policy": POLICY,
                "processor_model": MODEL,
                "min_tcb": TCB,
                "expected_vmpl": expected_vmpl,
                "id_key_digest": id_key_digest,
            },
        }
    )


@pytest.fixture(autouse=True)
def _synthetic_trust(monkeypatch):
    # The synthetic model gets the family-19h TCB layout and CPUID family the same way it gets a
    # synthetic ARK pin.
    monkeypatch.setitem(snp_policy.TCB_LAYOUTS, MODEL, snp_policy.TCB_LAYOUTS["Genoa"])
    monkeypatch.setitem(snp_policy.PROCESSOR_MODEL_CPUID_FAMILIES, MODEL, 0x19)
    monkeypatch.setitem(
        snp_verify.ARK_PUBKEY_SHA384,
        MODEL,
        SYNTHETIC_SNP_BUNDLE.ark_spki_sha384,
    )
    vcek, ask, ark = snp_verify.parse_ghcb_cert_table(SYNTHETIC_SNP_BUNDLE.aux)
    crl = x509.load_der_x509_crl(SYNTHETIC_SNP_BUNDLE.crl_der)
    snp_verify._CRL_CACHE[MODEL] = snp_verify._cache_record(
        SYNTHETIC_SNP_BUNDLE.crl_der, crl, ask
    )
    yield
    snp_verify._CRL_CACHE.clear()


@pytest.mark.asyncio
async def test_synthetic_snp_chain_report_and_inline_table_verify_cryptographically():
    report = parse_snp_report(SYNTHETIC_SNP_BUNDLE.report)
    result = await snp_verify.verify_snp_report(
        report,
        model=MODEL,
        cert_chain=SYNTHETIC_SNP_BUNDLE.aux,
        timeout=1,
    )
    assert result.valid
    assert report.measurement == MEASUREMENT
    assert report.vmpl == VMPL
    assert report.id_key_digest == ID_KEY_DIGEST


def test_synthetic_snp_vmpl_mismatch_executes_standalone_verifier_check():
    report = parse_snp_report(SYNTHETIC_SNP_BUNDLE.report)
    checks = verify_snp_manifest_constraints(report, _manifest(expected_vmpl=VMPL + 1))
    vmpl = next(check for check in checks if check.name == "vmpl")
    assert vmpl.passed is False
    assert "expected 1" in vmpl.detail


def test_synthetic_snp_id_key_mismatch_executes_standalone_verifier_check():
    report = parse_snp_report(SYNTHETIC_SNP_BUNDLE.report)
    checks = verify_snp_manifest_constraints(report, _manifest(id_key_digest="00" * 48))
    id_key = next(check for check in checks if check.name == "id_key_digest")
    assert id_key.passed is False
    assert "does not match" in id_key.detail


@pytest.mark.asyncio
async def test_synthetic_snp_signed_report_tamper_is_rejected():
    tampered = bytearray(SYNTHETIC_SNP_BUNDLE.report)
    tampered[0x90] ^= 0x01
    result = await snp_verify.verify_snp_report(
        parse_snp_report(bytes(tampered)),
        model=MODEL,
        cert_chain=SYNTHETIC_SNP_BUNDLE.aux,
        timeout=1,
    )
    assert result.valid is False
    assert any("signature invalid" in error for error in result.errors)
