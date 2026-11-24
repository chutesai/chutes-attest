"""Real captured SEV-SNP assets load through chutes-attest's call paths on the installed
``cryptography``.

Every real AMD VCEK carries serial number 0, which ``cryptography`` has announced it will reject,
so a dependency update that rejects non-positive serials fails here first. chutes-attest requires
``cryptography >= 46.0.5`` without an exact pin.
"""

import warnings
from pathlib import Path

import cryptography
import pytest
from chutes_attest import snp_verify
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_quote import parse_snp_report
from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "snp"
SERIAL_MESSAGE = "serial number which wasn't positive"


def _load_pairs():
    genoa_vcek = x509.load_der_x509_certificate((ASSETS / "vcek.der").read_bytes())
    genoa_report = parse_snp_report((ASSETS / "report.bin").read_bytes())
    milan_vcek, milan_ask, milan_ark = snp_verify.parse_ghcb_cert_table(
        (ASSETS / "gcp-aux.bin").read_bytes()
    )
    milan_report = parse_snp_report((ASSETS / "gcp-report.bin").read_bytes())
    return genoa_vcek, genoa_report, milan_vcek, milan_ask, milan_ark, milan_report


def test_real_serial_zero_vcek_loads_and_binds_tcb():
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        genoa_vcek, genoa_report, milan_vcek, milan_ask, milan_ark, milan_report = (
            _load_pairs()
        )

        assert genoa_vcek.serial_number == 0
        assert milan_vcek.serial_number == 0
        assert milan_ask.serial_number == 0x10001
        assert milan_ark.serial_number == 0x10000
        assert "SEV-VCEK" in genoa_vcek.subject.rfc4514_string()
        assert "ARK-Milan" in milan_ark.subject.rfc4514_string()

        assert snp_verify._vcek_tcb_parts(genoa_vcek) == {
            "bootloader": 7,
            "tee": 0,
            "snp": 23,
            "microcode": 72,
        }
        assert snp_verify._vcek_tcb_parts(milan_vcek) == {
            "bootloader": 4,
            "tee": 0,
            "snp": 29,
            "microcode": 222,
        }
        snp_verify._check_tcb_binding(genoa_report, genoa_vcek, "Genoa")
        snp_verify._check_tcb_binding(milan_report, milan_vcek, "Milan")
        with pytest.raises(QuoteParseError, match="does not match VCEK"):
            snp_verify._check_tcb_binding(genoa_report, milan_vcek, "Genoa")

        snp_verify._verify_report_signature(genoa_report, genoa_vcek)
        snp_verify._verify_report_signature(milan_report, milan_vcek)
        with pytest.raises(QuoteParseError, match="did not sign"):
            snp_verify._verify_report_signature(genoa_report, milan_vcek)

        # The real Milan chain verifies under its own pinned ARK.
        assert snp_verify._pin_ark(milan_ark, "Milan") == "Milan"
        snp_verify._verify_cert_signed_by(milan_ask, milan_ark.public_key(), "ASK<-ARK")
        snp_verify._verify_cert_signed_by(
            milan_vcek, milan_ask.public_key(), "VCEK<-ASK"
        )
        assert genoa_report.version == 3 and milan_report.version == 5
        assert genoa_report.vmpl == 1 and milan_report.vmpl == 0

    deprecations = [
        w for w in recorded if issubclass(w.category, CryptographyDeprecationWarning)
    ]
    assert (
        deprecations
    ), f"cryptography {cryptography.__version__} no longer warns about serial 0"
    for warning in deprecations:
        assert SERIAL_MESSAGE in str(warning.message), str(warning.message)


GENOA_V5_REPORT = ASSETS / "genoa-report-20261102.bin"
GENOA_V5_REPORT_SHA256 = (
    "80e775237ff5302a0670a5bd1024cd7a3fbdc33c12b4550212015750bd141e2d"
)
GENOA_V5_VCEK = ASSETS / "genoa-vcek-20261102.der"
GENOA_V5_VCEK_SHA256 = (
    "16b8f0b0c4c536955426787ffa308e3fb640874b9b1e0290179ba121f2d0dd12"
)
GENOA_CHAIN = ASSETS / "kds-genoa-cert_chain.pem"
GENOA_CHAIN_SHA256 = "e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3"


def test_real_genoa_v5_bare_metal_report_verifies_and_meets_the_strict_row():
    """A bare-metal Genoa version-5 report (EPYC 9124, SEV firmware 1.58 build 2, configfs-tsm at
    VMPL 0) passes the chain, signature, TCB binding, CPUID gate and policy.
    """
    import hashlib
    from types import SimpleNamespace

    from chutes_attest import verifier
    from chutes_attest.manifest import MeasurementManifest
    from chutes_attest.snp_policy import GENOA_STRICT_BASELINE_PENDING, tcb_parts

    raw = GENOA_V5_REPORT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == GENOA_V5_REPORT_SHA256
    assert (
        hashlib.sha256(GENOA_V5_VCEK.read_bytes()).hexdigest() == GENOA_V5_VCEK_SHA256
    )
    assert hashlib.sha256(GENOA_CHAIN.read_bytes()).hexdigest() == GENOA_CHAIN_SHA256
    report = parse_snp_report(raw)
    fields = report.fields
    assert report.version == 5 and report.vmpl == 0 and report.policy == 0x30000
    assert (fields.cpuid_fam_id, fields.cpuid_mod_id, fields.cpuid_step) == (
        0x19,
        0x11,
        0x01,
    )
    assert verifier.snp_report_names_model(report, "Genoa") is True
    assert verifier.snp_report_names_model(report, "Turin") is False
    tcb = {"bootloader": 12, "tee": 0, "snp": 28, "microcode": 88}
    assert snp_verify._report_tcb_parts(report, "Genoa") == tcb
    for value in (fields.committed_tcb, fields.current_tcb, fields.launch_tcb):
        assert tcb_parts(value, "Genoa") == tcb
    assert fields.current_firmware == fields.committed_firmware == (1, 58, 2)
    assert (
        fields.report_data
        == hashlib.sha512(b"chutes-api turin-live-20261102").hexdigest().upper()
    )
    assert fields.platform_info == 0x25  # SMT_EN, ECC_EN, ALIAS_CHECK_COMPLETE
    assert fields.launch_mit_vector == fields.current_mit_vector == 0xF
    assert snp_verify._build_vcek_url(report, "Genoa") == (
        f"https://kdsintf.amd.com/vcek/v1/Genoa/{report.chip_id.lower()}"
        "?blSPL=12&teeSPL=00&snpSPL=28&ucodeSPL=88"
    )

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        vcek = x509.load_der_x509_certificate(GENOA_V5_VCEK.read_bytes())
        old_genoa_vcek = x509.load_der_x509_certificate(
            (ASSETS / "vcek.der").read_bytes()
        )
    ask, ark = snp_verify._load_ca_chain(GENOA_CHAIN.read_bytes())
    assert vcek.serial_number == 0
    assert snp_verify._pin_ark(ark, "Genoa") == "Genoa"
    snp_verify._verify_cert_signed_by(ark, ark.public_key(), "ARK (self-signed)")
    for model in ("Milan", "Turin"):
        with pytest.raises(QuoteParseError, match="does not match the pinned AMD root"):
            snp_verify._pin_ark(ark, model)
    snp_verify._verify_cert_signed_by(ask, ark.public_key(), "ASK<-ARK")
    snp_verify._verify_cert_signed_by(vcek, ask.public_key(), "VCEK<-ASK")
    assert snp_verify._check_product_name_binding(vcek, "Genoa") == "Genoa"
    assert snp_verify._vcek_tcb_parts(vcek, "Genoa") == tcb
    snp_verify._reject_vlek(report, vcek)
    snp_verify._check_tcb_binding(report, vcek, "Genoa")
    snp_verify._verify_report_signature(report, vcek)
    with pytest.raises(QuoteParseError, match="did not sign"):
        snp_verify._verify_report_signature(report, old_genoa_vcek)

    # A real report that meets the stricter Genoa row (GENOA_STRICT_BASELINE_PENDING), given as
    # the manifest's platform_baseline, through the manifest constraints.
    manifest = MeasurementManifest.model_validate(
        {
            "image": "genoa-live-20261102",
            "image_version": "1.0.0",
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "snp": {
                "measurement": report.measurement,
                "policy": report.policy,
                "processor_model": "Genoa",
                "min_tcb": {"bootloader": 7, "tee": 0, "snp": 23, "microcode": 72},
                "expected_vmpl": 0,
                "platform_baseline": GENOA_STRICT_BASELINE_PENDING.to_dict(),
                "policy_module_version": 3,
            },
        }
    )
    checks = verifier.verify_snp_manifest_constraints(
        report,
        manifest,
        verification=SimpleNamespace(matched_model="Genoa", vcek_product_name="Genoa"),
    )
    assert [check for check in checks if not check.passed] == []
