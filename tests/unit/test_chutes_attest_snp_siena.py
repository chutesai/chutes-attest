"""AMD Siena (EPYC 8004, Zen 4c, family 19h models A0h-AFh) SEV-SNP: the Genoa KDS product issues
Siena VCEKs, and only the report's signed CPUID tells a Siena pin from a Genoa pin.

The real assets come from an SNP guest on an EPYC 8224P host (CPUID 19h/A0h stepping 2, SEV
firmware 1.58 build 2): ``siena-report-20261103.bin``, the VCEK AMD KDS serves for it under
``/vcek/v1/Genoa/`` (``siena-vcek-20261103.der``), the Genoa ASK/ARK
(``kds-genoa-cert_chain.pem``) and the ARK-Genoa product CRL (``kds-genoa-crl-20261103.der``,
nextUpdate 2026-12-09, read at the capture time).
"""

import asyncio
import base64
import hashlib
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_attest import snp_verify, verifier
from chutes_attest.manifest import MeasurementManifest
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_policy import (
    SNP_PLATFORM_BASELINES,
    SNP_POLICY_MODULE_VERSION,
    extract_report_fields,
    kds_product_name,
    processor_model_from_cpuid,
    tcb_parts,
)
from chutes_attest.snp_quote import parse_snp_report
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.utils import CryptographyDeprecationWarning

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))

import snp_synthetic  # noqa: E402

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "snp"
LIVE_REPORT = ASSETS / "siena-report-20261103.bin"
LIVE_REPORT_SHA256 = "8e0487ab9cf92145d4a9c4a2dd4ee2d0da9990658e00d4e43268e9b5c39fae1a"
LIVE_VCEK = ASSETS / "siena-vcek-20261103.der"
LIVE_VCEK_SHA256 = "9fe490a62e368fa0d8a0a6c5ee1f98ba398bd999717ef7043c1ee52b0b7a5c4c"
LIVE_CRL = ASSETS / "kds-genoa-crl-20261103.der"
LIVE_CRL_SHA256 = "d803150fadfa9dbd68e84c8306a3865b5fadee88b6020691aac2f6c76bb9b931"
GENOA_CHAIN = ASSETS / "kds-genoa-cert_chain.pem"
GENOA_CHAIN_SHA256 = "e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3"
GENOA_REPORT = ASSETS / "genoa-report-20261102.bin"
LIVE_REPORT_DATA_SEED = b"chutes-api siena-live-20261103"
LIVE_CHIP_ID = (
    "A1F1721C1C9C0D1E7778955AF3E2B3EDA630837DF510D2B500E69729AFC5D4E3"
    "9FCC301207A2F0D99EC1901293D240B040DD14444DE27E71DC46AB2AEF8456B0"
)
LIVE_TCB = {"bootloader": 12, "tee": 0, "snp": 28, "microcode": 28}
KDS = "https://kdsintf.amd.com/vcek/v1"
LIVE_VCEK_URL = (
    f"{KDS}/Genoa/{LIVE_CHIP_ID.lower()}?blSPL=12&teeSPL=00&snpSPL=28&ucodeSPL=28"
)
SIENA_CPUID = (0x19, 0xA0, 0x02)
CAPTURED_AT = datetime(2026, 11, 3, 20, 0, tzinfo=timezone.utc)


class _AtCapture(datetime):
    """``datetime`` whose ``now`` is the capture time (the CRL and certificate checks read it)."""

    @classmethod
    def now(cls, tz=None):
        return CAPTURED_AT if tz is None else CAPTURED_AT.astimezone(tz)


@pytest.fixture(autouse=True)
def _clear_crl_cache():
    snp_verify._CRL_CACHE.clear()
    yield
    snp_verify._CRL_CACHE.clear()


def _live_ders():
    """The real VCEK, ASK and ARK (DER), digests checked; real AMD VCEKs carry serial 0."""
    assert hashlib.sha256(LIVE_VCEK.read_bytes()).hexdigest() == LIVE_VCEK_SHA256
    assert hashlib.sha256(GENOA_CHAIN.read_bytes()).hexdigest() == GENOA_CHAIN_SHA256
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        vcek = x509.load_der_x509_certificate(LIVE_VCEK.read_bytes())
    ask, ark = snp_verify._load_ca_chain(GENOA_CHAIN.read_bytes())
    der = serialization.Encoding.DER
    return vcek.public_bytes(der), ask.public_bytes(der), ark.public_bytes(der)


def _manifest(report_fields, model="Siena", **snp_overrides):
    return MeasurementManifest.model_validate(
        {
            "image": "siena-live-20261103",
            "image_version": "1.0.0",
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "snp": {
                "measurement": report_fields.measurement,
                "policy": report_fields.policy,
                "processor_model": model,
                "min_tcb": {component: 0 for component in LIVE_TCB},
                "expected_vmpl": report_fields.vmpl,
                "policy_module_version": SNP_POLICY_MODULE_VERSION,
                **snp_overrides,
            },
        }
    )


def _serve_kds(monkeypatch, served):
    """``httpx.AsyncClient`` answered from ``served`` (URL -> bytes); returns the GETs."""
    requested = []

    class _Response:
        def __init__(self, content):
            self.content = content

        def raise_for_status(self):
            return None

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url):
            requested.append(url)
            return _Response(served[url])

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(snp_verify, "datetime", _AtCapture)
    return requested


# --- The captured report --------------------------------------------------------------------------


def test_real_siena_report_fields():
    raw = LIVE_REPORT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == LIVE_REPORT_SHA256
    report = parse_snp_report(raw)
    fields = extract_report_fields(raw)
    assert report.version == 5 and report.vmpl == 0 and report.policy == 0x30000
    assert not report.debug_enabled
    assert (fields.cpuid_fam_id, fields.cpuid_mod_id, fields.cpuid_step) == SIENA_CPUID
    assert (
        processor_model_from_cpuid(fields.cpuid_fam_id, fields.cpuid_mod_id) == "Siena"
    )
    for value in (
        fields.reported_tcb,
        fields.committed_tcb,
        fields.current_tcb,
        fields.launch_tcb,
    ):
        assert tcb_parts(value, "Siena") == LIVE_TCB
    assert fields.platform_info == 0x25
    assert fields.launch_mit_vector == fields.current_mit_vector == 0xF
    assert fields.current_firmware == fields.committed_firmware == (1, 58, 2)
    assert fields.chip_id == LIVE_CHIP_ID
    assert (
        fields.report_data == hashlib.sha512(LIVE_REPORT_DATA_SEED).hexdigest().upper()
    )


# --- The Genoa KDS product ------------------------------------------------------------------------


def test_siena_vceks_are_issued_by_the_genoa_kds_product():
    report = parse_snp_report(LIVE_REPORT.read_bytes())
    vcek_der, _ask_der, ark_der = _live_ders()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        vcek = x509.load_der_x509_certificate(vcek_der)
    ark = x509.load_der_x509_certificate(ark_der)
    assert kds_product_name("Siena") == snp_verify._kds_product("Siena") == "Genoa"
    assert snp_verify._build_vcek_url(report, "Siena") == LIVE_VCEK_URL
    assert (
        snp_verify.ARK_PUBKEY_SHA384["Siena"] == snp_verify.ARK_PUBKEY_SHA384["Genoa"]
    )
    assert snp_verify._spki_sha384(ark) == snp_verify.ARK_PUBKEY_SHA384["Siena"]
    assert snp_verify._pin_ark(ark, "Siena") == "Siena"
    assert ark.subject.rfc4514_string().startswith("CN=ARK-Genoa,")
    assert vcek.issuer.rfc4514_string().startswith("CN=SEV-Genoa,")
    assert snp_verify._check_product_name_binding(vcek, "Siena") == "Genoa"
    assert snp_verify._vcek_tcb_parts(vcek, "Siena") == LIVE_TCB
    snp_verify._check_tcb_binding(report, vcek, "Siena")
    snp_verify._verify_report_signature(report, vcek)


def test_a_vcek_naming_siena_is_refused_under_a_siena_pin():
    """KDS issues Siena VCEKs as Genoa: a VCEK that names Siena is not one of them."""
    bundle = snp_synthetic.build_synthetic_snp_bundle(
        model="Siena", product_name="Siena"
    )
    vcek, _ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    with pytest.raises(
        QuoteParseError,
        match=r"pinned processor model 'Siena' \(KDS product 'Genoa'\)",
    ):
        snp_verify._check_product_name_binding(vcek, "Siena")


def test_the_real_siena_report_verifies_through_the_genoa_kds_product(monkeypatch):
    vcek_der, _ask_der, _ark_der = _live_ders()
    served = {
        LIVE_VCEK_URL: vcek_der,
        f"{KDS}/Genoa/cert_chain": GENOA_CHAIN.read_bytes(),
        f"{KDS}/Genoa/crl": LIVE_CRL.read_bytes(),
    }
    requested = _serve_kds(monkeypatch, served)
    raw = LIVE_REPORT.read_bytes()
    report = parse_snp_report(raw)
    result = asyncio.run(snp_verify.verify_snp_report(report, model="Siena", timeout=1))
    assert result.errors == [] and result.valid is True
    assert result.matched_model == "Siena" and result.vcek_product_name == "Genoa"
    assert result.revocation_status == {"amd_vcek": "good"}
    assert requested == list(served)
    crl_der = base64.b64decode(result.collateral["crl"])
    assert hashlib.sha256(crl_der).hexdigest() == LIVE_CRL_SHA256
    fields = extract_report_fields(raw)
    checks = verifier.verify_snp_manifest_constraints(
        report,
        _manifest(
            fields,
            min_tcb=dict(LIVE_TCB),
            platform_baseline=SNP_PLATFORM_BASELINES["Siena"].to_dict(),
        ),
        verification=result,
    )
    assert all(check.passed for check in checks), [
        check for check in checks if not check.passed
    ]


def test_the_genoa_root_alone_does_not_make_a_siena_report_genoa(monkeypatch):
    """Under a Genoa pin the chain verifies (same root, same product name); the signed CPUID
    refuses the manifest."""
    vcek_der, _ask_der, _ark_der = _live_ders()
    _serve_kds(
        monkeypatch,
        {
            LIVE_VCEK_URL: vcek_der,
            f"{KDS}/Genoa/cert_chain": GENOA_CHAIN.read_bytes(),
            f"{KDS}/Genoa/crl": LIVE_CRL.read_bytes(),
        },
    )
    raw = LIVE_REPORT.read_bytes()
    report = parse_snp_report(raw)
    genoa = asyncio.run(snp_verify.verify_snp_report(report, model="Genoa", timeout=1))
    assert genoa.valid is True and genoa.matched_model == "Genoa"
    assert verifier.snp_report_names_model(report, "Genoa") is False
    assert verifier.snp_report_names_model(report, "Siena") is True
    states = {
        check.name: check.passed
        for check in verifier.verify_snp_manifest_constraints(
            report, _manifest(extract_report_fields(raw), "Genoa"), verification=genoa
        )
    }
    assert states["processor_model"] is False


def test_a_genoa_report_never_names_siena():
    genoa = parse_snp_report(GENOA_REPORT.read_bytes())
    assert verifier.snp_report_names_model(genoa, "Genoa") is True
    assert verifier.snp_report_names_model(genoa, "Siena") is False
    states = {
        check.name: check.passed
        for check in verifier.verify_snp_manifest_constraints(
            genoa,
            _manifest(extract_report_fields(GENOA_REPORT.read_bytes())),
            verification=SimpleNamespace(
                matched_model="Siena", vcek_product_name="Genoa"
            ),
        )
    }
    assert states["processor_model"] is False
    # A version-2 report carries no CPUID: never Siena, while Genoa keeps the chain binding.
    v2 = parse_snp_report(
        snp_synthetic.build_synthetic_snp_report(version=2, cpuid=SIENA_CPUID)
    )
    assert verifier.snp_report_names_model(v2, "Siena") is False
    assert verifier.snp_report_names_model(v2, "Genoa") is True


def test_offline_reverification_of_the_real_siena_capture():
    collateral = snp_verify.snp_collateral_document(
        *_live_ders(), LIVE_CRL.read_bytes()
    )
    report = parse_snp_report(LIVE_REPORT.read_bytes())
    result = snp_verify.verify_snp_report_offline(
        report, model="Siena", collateral=collateral, at=CAPTURED_AT
    )
    assert result.errors == [] and result.valid is True
    assert result.matched_model == "Siena" and result.vcek_product_name == "Genoa"
    genoa = snp_verify.verify_snp_report_offline(
        report, model="Genoa", collateral=collateral, at=CAPTURED_AT
    )
    assert genoa.errors == [
        "SEV-SNP report CPUID does not name the pinned processor model 'Genoa'"
    ]


def test_manifest_min_tcb_of_a_siena_pin_is_the_family_19h_four():
    fields = extract_report_fields(LIVE_REPORT.read_bytes())
    assert set(_manifest(fields).snp.min_tcb) == set(LIVE_TCB)
    with pytest.raises(ValueError, match="bootloader,tee,snp,microcode"):
        _manifest(fields, min_tcb={"fmc": 0, **LIVE_TCB})


def test_the_siena_row_is_an_explicit_zero_row():
    row = SNP_PLATFORM_BASELINES["Siena"]
    assert row.min_tcb == {"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0}
    assert row.required_mitigation_bits == row.platform_info_required_bits == 0
    assert "Bergamo" in row.basis["*"]
