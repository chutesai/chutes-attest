"""AMD Turin (EPYC 9005, family 1Ah) SEV-SNP: the pinned KDS root, the VCEK request (8-byte PSN,
fmcSPL first), the five-component VCEK binding, the model-aware manifest ``min_tcb`` and the CPUID
gate before any chain verification.

The accepted Turin reports here are synthetic (``tests/fixtures/snp_synthetic.py``); the Turin
root and ASK are real (``tests/assets/snp/kds-turin-cert_chain.pem``). The captured Turin report
(``turin-report.bin``, EPYC 9755, SEV firmware 1.55 build 57) and the KDS VCEKs of its
REPORTED_TCB (``turin-vcek.der``) and CURRENT_TCB (``turin-vcek-current-tcb.der``) do not verify:
the report is version 4, which the parser refuses, and past that gate (lifted in-process only) it
is signed by the CURRENT_TCB VCEK while REPORTED_TCB says microcode 0.
"""

import asyncio
import base64
import hashlib
import re
import sys
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from chutes_attest import snp_quote, snp_verify, verifier
from chutes_attest.manifest import MeasurementManifest
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_policy import (
    PLATFORM_INFO_ALIAS_CHECK_COMPLETE,
    SIGNING_KEY_VCEK,
    SNP_PLATFORM_BASELINES,
    TURIN_STRICT_BASELINE_PENDING,
    extract_report_fields,
    platform_info_bit_names,
    processor_model_from_cpuid,
    tcb_parts,
)
from chutes_attest.snp_quote import parse_snp_report
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))

import snp_synthetic  # noqa: E402

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "snp"
TURIN_CHAIN_SHA256 = "cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85"
TURIN_ARK_SPKI_SHA384 = (
    "3475f08a9727f8ac9a1deaea5f2a2097aa59d64d05c2a678c229c873e6359d3a"
    "6926287a2a22cd5f88a385e333a2fcc5"
)
TURIN_ASK_SPKI_SHA384 = (
    "12f5c8f8f2d876c51f6200df2b9fba7d28889eb4db070d8ef83f954cf536f4ad"
    "0775b392edc696db45328de55fd2b3d8"
)
TURIN_TCB = snp_synthetic.SYNTHETIC_TURIN_TCB
TURIN_REPORT_FIELDS = {
    "version": 5,
    "tcb": TURIN_TCB,
    "cpuid": snp_synthetic.SYNTHETIC_TURIN_CPUID,
    "chip_id": snp_synthetic.SYNTHETIC_TURIN_CHIP_ID,
    "tcb_layout": snp_synthetic.TURIN_TCB_BYTE_LAYOUT,
    "platform_info": PLATFORM_INFO_ALIAS_CHECK_COMPLETE,
}
PSN_HEX = snp_synthetic.SYNTHETIC_TURIN_PSN.hex()
TURIN_QUERY = "fmcSPL=01&blSPL=09&teeSPL=02&snpSPL=05&ucodeSPL=81"
GENOA_CPUID = (0x19, 0x11, 0x01)

# The captured Turin report and its two KDS VCEKs (see the module docstring).
LIVE_REPORT = ASSETS / "turin-report.bin"
LIVE_REPORT_SHA256 = "b253c74fd42ffc926a050b751fd7d82d59f48a0b91084deb0c8c8fa3d996493e"
LIVE_VCEK = ASSETS / "turin-vcek.der"
LIVE_VCEK_SHA256 = "a8eb99a40ccaa37f42d26948617bcff63029daa3dfcffbc4294994f609c26882"
LIVE_VCEK_CURRENT = ASSETS / "turin-vcek-current-tcb.der"
LIVE_VCEK_CURRENT_SHA256 = (
    "ba362d22bb1470bdc52e64d99f8e9e32c09ab794bf48a2db4a1b12f45d1fca58"
)
LIVE_REPORT_DATA_SEED = b"chutes-api turin-live-20261102"
LIVE_PSN_HEX = "cf25552284018606"
LIVE_MEASUREMENT = (
    "BF3E9371F7968C5C034236348DD5603375555E1964BA5C1CBA5C8463129C17BE"
    "2DDFF7AD10204B971CE513BDCF7ADD30"
)
LIVE_REPORTED_TCB = {"fmc": 0, "bootloader": 0, "tee": 0, "snp": 1, "microcode": 0}
LIVE_CURRENT_TCB = {**LIVE_REPORTED_TCB, "microcode": 0x61}
LIVE_VCEK_URL = (
    f"https://kdsintf.amd.com/vcek/v1/Turin/{LIVE_PSN_HEX}"
    "?fmcSPL=00&blSPL=00&teeSPL=00&snpSPL=01&ucodeSPL=00"
)
LIVE_VERSION_REFUSAL = re.escape(
    "Unsupported SNP report version 4 (accepted versions: [2, 3, 5])"
)
VCEK_FMC_SPL_OID = "1.3.6.1.4.1.3704.1.3.9"
VCEK_HWID_OID = "1.3.6.1.4.1.3704.1.4"


@pytest.fixture(autouse=True)
def _clear_crl_cache():
    snp_verify._CRL_CACHE.clear()
    yield
    snp_verify._CRL_CACHE.clear()


def _turin_bundle(*, vcek_tcb=TURIN_TCB, **report_fields):
    """A synthetic ARK -> ASK -> VCEK chain whose VCEK carries Turin's five SPLs and PSN."""
    return snp_synthetic.build_synthetic_snp_bundle(
        model="Turin",
        vcek_tcb=vcek_tcb,
        vcek_hwid=snp_synthetic.SYNTHETIC_TURIN_PSN,
        report_fields={**TURIN_REPORT_FIELDS, **report_fields},
    )


def _trust_turin(monkeypatch, bundle):
    """Replace the real Turin root with the synthetic one, the same way the Genoa tests do."""
    monkeypatch.setitem(snp_verify.ARK_PUBKEY_SHA384, "Turin", bundle.ark_spki_sha384)
    _vcek, ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    crl = x509.load_der_x509_crl(bundle.crl_der)
    snp_verify._CRL_CACHE["Turin"] = snp_verify._cache_record(bundle.crl_der, crl, ask)
    return bundle


def _turin_manifest(**snp_overrides):
    return MeasurementManifest.model_validate(
        {
            "image": "synthetic-snp-turin",
            "image_version": "1.0.0",
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "snp": {
                "measurement": snp_synthetic.SYNTHETIC_MEASUREMENT,
                "policy": snp_synthetic.SYNTHETIC_POLICY,
                "processor_model": "Turin",
                "min_tcb": dict(TURIN_TCB),
                "expected_vmpl": snp_synthetic.SYNTHETIC_VMPL,
                "id_key_digest": snp_synthetic.SYNTHETIC_ID_KEY_DIGEST,
                **snp_overrides,
            },
        }
    )


# --- The pinned AMD root (KDS cert_chain, AMD 57230 Tables 7, 8, 14) ---------------------------


def test_turin_ark_pin_is_the_self_signed_kds_root_that_signs_the_ask():
    chain = (ASSETS / "kds-turin-cert_chain.pem").read_bytes()
    assert hashlib.sha256(chain).hexdigest() == TURIN_CHAIN_SHA256
    certificates = x509.load_pem_x509_certificates(chain)
    ask, ark = snp_verify._load_ca_chain(chain)
    assert certificates == [ask, ark]  # KDS serves the ASK, then the ARK
    assert ark.subject.rfc4514_string().startswith(
        "CN=ARK-Turin,O=Advanced Micro Devices"
    )
    assert ask.subject.rfc4514_string().startswith(
        "CN=SEV-Turin,O=Advanced Micro Devices"
    )
    assert ark.issuer == ark.subject and ask.issuer == ark.subject
    assert ark.serial_number == 0x30000 and ask.serial_number == 0x30001
    for certificate in (ark, ask):
        key = certificate.public_key()
        assert isinstance(key, rsa.RSAPublicKey) and key.key_size == 4096
        assert isinstance(certificate.signature_algorithm_parameters, padding.PSS)
        assert certificate.signature_hash_algorithm.name == "sha384"
        snp_verify._check_cert_time_valid(certificate, "Turin CA")
    assert snp_verify._spki_sha384(ark) == TURIN_ARK_SPKI_SHA384
    assert snp_verify._spki_sha384(ask) == TURIN_ASK_SPKI_SHA384
    assert snp_verify.ARK_PUBKEY_SHA384["Turin"] == TURIN_ARK_SPKI_SHA384
    assert len(set(snp_verify.ARK_PUBKEY_SHA384.values())) == 3
    assert snp_verify._pin_ark(ark, "Turin") == "Turin"
    snp_verify._verify_cert_signed_by(ark, ark.public_key(), "ARK (self-signed)")
    snp_verify._verify_cert_signed_by(ask, ark.public_key(), "ASK<-ARK")
    for model in ("Genoa", "Milan", "Siena"):
        with pytest.raises(QuoteParseError, match="does not match the pinned AMD root"):
            snp_verify._pin_ark(ark, model)
    # The ASK is never accepted in the root's place; Venice has no pinned root at all.
    with pytest.raises(QuoteParseError, match="does not match the pinned AMD root"):
        snp_verify._pin_ark(ask, "Turin")
    with pytest.raises(QuoteParseError, match="no pinned ARK for SNP model 'Venice'"):
        snp_verify._pin_ark(ark, "Venice")


# --- The KDS VCEK request (AMD 57230 Table 13) ---------------------------------------------------


def test_turin_vcek_url_names_the_psn_and_fmc_spl():
    report = parse_snp_report(
        snp_synthetic.build_synthetic_snp_report(**TURIN_REPORT_FIELDS)
    )
    assert len(PSN_HEX) == 16
    assert (
        snp_verify._build_vcek_url(report, "Turin")
        == f"https://kdsintf.amd.com/vcek/v1/Turin/{PSN_HEX}?{TURIN_QUERY}"
    )
    with pytest.raises(
        QuoteParseError, match="no TCB_VERSION layout for SNP model 'Venice'"
    ):
        snp_verify._build_vcek_url(report, "Venice")


def test_genoa_and_milan_vcek_urls_are_unchanged():
    for asset, model, query in (
        ("report.bin", "Genoa", "blSPL=07&teeSPL=00&snpSPL=23&ucodeSPL=72"),
        ("gcp-report.bin", "Milan", "blSPL=04&teeSPL=00&snpSPL=29&ucodeSPL=222"),
    ):
        report = parse_snp_report((ASSETS / asset).read_bytes())
        assert len(report.chip_id) == 128
        assert (
            snp_verify._build_vcek_url(report, model)
            == f"https://kdsintf.amd.com/vcek/v1/{model}/{report.chip_id.lower()}?{query}"
        )


def test_bare_metal_turin_fetches_the_turin_vcek_and_chain(monkeypatch):
    """Without an inline chain the verifier fetches the Turin VCEK and CA chain from KDS."""
    bundle = _trust_turin(monkeypatch, _turin_bundle())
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
            return _Response(
                bundle.ca_pem if url.endswith("/cert_chain") else bundle.vcek_der
            )

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    result = asyncio.run(
        snp_verify.verify_snp_report(
            parse_snp_report(bundle.report), model="Turin", timeout=1
        )
    )
    assert result.errors == [] and result.valid is True
    assert requested == [
        f"https://kdsintf.amd.com/vcek/v1/Turin/{PSN_HEX}?{TURIN_QUERY}",
        "https://kdsintf.amd.com/vcek/v1/Turin/cert_chain",
    ]


# --- The VCEK binding (AMD 57230 Table 11: fmcSPL) -----------------------------------------------


def test_turin_chain_verifies_end_to_end_and_the_manifest_policy_passes(monkeypatch):
    bundle = _trust_turin(monkeypatch, _turin_bundle())
    report = parse_snp_report(bundle.report)
    result = asyncio.run(
        snp_verify.verify_snp_report(
            report, model="Turin", cert_chain=bundle.aux, timeout=1
        )
    )
    assert result.errors == [] and result.valid is True
    assert result.matched_model == "Turin" and result.vcek_product_name == "Turin"
    assert result.revocation_status == {"amd_vcek": "good"}
    vcek, _ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    assert snp_verify._vcek_tcb_parts(vcek, "Turin") == TURIN_TCB
    for served in (None, TURIN_STRICT_BASELINE_PENDING.to_dict()):
        checks = verifier.verify_snp_manifest_constraints(
            report,
            _turin_manifest(platform_baseline=served, policy_module_version=3),
            verification=result,
        )
        assert all(check.passed for check in checks), [
            check for check in checks if not check.passed
        ]
    assert SNP_PLATFORM_BASELINES["Turin"].processor_model == "Turin"
    # The pin floor is compared in Turin's layout, fmc included.
    higher = {
        check.name: check.passed
        for check in verifier.verify_snp_manifest_constraints(
            report,
            _turin_manifest(min_tcb={**TURIN_TCB, "fmc": 2}),
            verification=result,
        )
    }
    assert higher["reported_tcb_floor"] is False
    # A Turin VCEK never satisfies a Genoa model: the real Genoa root refuses the chain.
    genoa = asyncio.run(
        snp_verify.verify_snp_report(
            report, model="Genoa", cert_chain=bundle.aux, timeout=1
        )
    )
    assert genoa.valid is False
    assert any("does not match the pinned AMD root" in error for error in genoa.errors)


@pytest.mark.parametrize(
    ("vcek_tcb", "message"),
    [
        (snp_synthetic.SYNTHETIC_TCB, r"missing TCB extension\(s\) \['fmc'\]"),
        ({**TURIN_TCB, "fmc": 2}, r"reported_tcb fmc=1 does not match VCEK cert \(2\)"),
        (
            {**TURIN_TCB, "bootloader": 8},
            r"reported_tcb bootloader=9 does not match VCEK cert \(8\)",
        ),
        (
            {**TURIN_TCB, "microcode": 0x80},
            r"reported_tcb microcode=81 does not match VCEK cert \(128\)",
        ),
    ],
    ids=["family-19h-vcek", "fmc", "bootloader", "microcode"],
)
def test_turin_vcek_must_carry_and_match_every_spl(monkeypatch, vcek_tcb, message):
    bundle = _trust_turin(monkeypatch, _turin_bundle(vcek_tcb=vcek_tcb))
    report = parse_snp_report(bundle.report)
    result = asyncio.run(
        snp_verify.verify_snp_report(
            report, model="Turin", cert_chain=bundle.aux, timeout=1
        )
    )
    assert result.valid is False
    assert any(re.search(message, error) for error in result.errors), result.errors
    vcek, _ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    with pytest.raises(QuoteParseError, match=message):
        snp_verify._check_tcb_binding(report, vcek, "Turin")


# --- The manifest grammar and the CPUID gate -----------------------------------------------------


def test_manifest_min_tcb_follows_the_pinned_model():
    assert set(_turin_manifest().snp.min_tcb) == set(TURIN_TCB)
    with pytest.raises(ValueError, match="fmc,bootloader,tee,snp,microcode"):
        _turin_manifest(min_tcb=dict(snp_synthetic.SYNTHETIC_TCB))
    with pytest.raises(ValueError, match="bootloader,tee,snp,microcode"):
        _turin_manifest(processor_model="Genoa", min_tcb=dict(TURIN_TCB))
    assert _turin_manifest(
        processor_model="Genoa", min_tcb=dict(snp_synthetic.SYNTHETIC_TCB)
    ).snp.min_tcb == dict(snp_synthetic.SYNTHETIC_TCB)


def test_report_cpuid_names_the_model():
    turin = parse_snp_report(
        snp_synthetic.build_synthetic_snp_report(**TURIN_REPORT_FIELDS)
    )
    genoa = parse_snp_report((ASSETS / "report.bin").read_bytes())
    milan = parse_snp_report((ASSETS / "gcp-report.bin").read_bytes())
    assert verifier.snp_report_names_model(turin, "Turin") is True
    assert verifier.snp_report_names_model(turin, "Genoa") is False
    assert verifier.snp_report_names_model(genoa, "Genoa") is True
    assert verifier.snp_report_names_model(genoa, "Turin") is False
    assert verifier.snp_report_names_model(milan, "Milan") is True
    assert verifier.snp_report_names_model(milan, "Turin") is False
    # A version-2 report carries no CPUID: never Turin, while Genoa keeps the chain binding.
    v2 = parse_snp_report(
        snp_synthetic.build_synthetic_snp_report(
            **{**TURIN_REPORT_FIELDS, "version": 2}
        )
    )
    assert verifier.snp_report_names_model(v2, "Turin") is False
    assert verifier.snp_report_names_model(v2, "Genoa") is True
    # Venice (1Ah/5h) and an unknown family name no Turin.
    for cpuid in ((0x1A, 0x50, 0x00), (0x1B, 0x02, 0x01)):
        other = parse_snp_report(
            snp_synthetic.build_synthetic_snp_report(
                **{**TURIN_REPORT_FIELDS, "cpuid": cpuid}
            )
        )
        assert verifier.snp_report_names_model(other, "Turin") is False


def _leaf_der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attested-turin")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def _instance(monkeypatch, cpuid):
    """An instance serving a synthetic Turin-chain report with ``cpuid`` over a pinned leaf."""
    der = _leaf_der()
    nonce = "c" * 64
    report_data = verifier._public_quote_slot(nonce) + verifier._pubkey_sha256_from_der(
        der
    )
    bundle = _trust_turin(
        monkeypatch, _turin_bundle(cpuid=cpuid, report_data=report_data)
    )
    monkeypatch.setattr(
        verifier, "_fetch_leaf_cert_der", lambda host, port, timeout: der
    )

    async def fetch_b64(host, port, path, requested, cert_pem, timeout):
        payload = bundle.report if path == "snp/report" else bundle.aux
        return base64.b64encode(payload).decode()

    monkeypatch.setattr(verifier, "_fetch_evidence_b64", fetch_b64)
    calls = []
    real = verifier.verify_snp_report

    async def spy(report, *, model, **kwargs):
        calls.append(model)
        return await real(report, model=model, **kwargs)

    monkeypatch.setattr(verifier, "verify_snp_report", spy)
    return nonce, calls


def test_v1_turin_instance_passes_end_to_end(monkeypatch):
    nonce, calls = _instance(monkeypatch, snp_synthetic.SYNTHETIC_TURIN_CPUID)
    result = asyncio.run(
        verifier.verify_instance(
            "snp.example",
            manifest=_turin_manifest(policy_module_version=3),
            nonce=nonce,
            tee_type="sev-snp",
        )
    )
    assert calls == ["Turin"]
    assert result.passed is True, [check for check in result.checks if not check.passed]


def _genoa_manifest():
    return _turin_manifest(
        processor_model="Genoa", min_tcb=dict(snp_synthetic.SYNTHETIC_TCB)
    )


@pytest.mark.parametrize(
    ("cpuid", "manifest", "model"),
    [
        (GENOA_CPUID, _turin_manifest, "Turin"),
        (snp_synthetic.SYNTHETIC_TURIN_CPUID, _genoa_manifest, "Genoa"),
    ],
    ids=["turin-pin-genoa-cpuid", "genoa-pin-turin-cpuid"],
)
def test_v1_pin_never_verifies_a_report_whose_cpuid_names_another_family(
    monkeypatch, cpuid, manifest, model
):
    """A model the signed CPUID does not name is never tried: no chain verification, no KDS."""
    nonce, calls = _instance(monkeypatch, cpuid)
    result = asyncio.run(
        verifier.verify_instance(
            "snp.example", manifest=manifest(), nonce=nonce, tee_type="sev-snp"
        )
    )
    assert calls == []
    assert result.passed is False
    assert result.check("amd_signature").passed is False
    assert f"CPUID does not name the pinned processor model {model!r}" in (
        result.check("amd_signature").detail
    )
    assert result.check("processor_model").passed is False


@pytest.mark.parametrize(
    ("cpuid", "manifest", "verified"),
    [
        (snp_synthetic.SYNTHETIC_TURIN_CPUID, _turin_manifest, True),
        (GENOA_CPUID, _turin_manifest, False),
        (snp_synthetic.SYNTHETIC_TURIN_CPUID, _genoa_manifest, False),
    ],
    ids=["turin-pin-turin-cpuid", "turin-pin-genoa-cpuid", "genoa-pin-turin-cpuid"],
)
def test_v2_hardware_checks_gate_the_chain_on_the_report_cpuid(
    monkeypatch, cpuid, manifest, verified
):
    """The receipt path applies the same CPUID gate before the chain verification."""
    from types import SimpleNamespace

    from chutes_attest import runtime_verifier

    nonce, spki = "d" * 64, "e" * 64
    bundle = _trust_turin(
        monkeypatch, _turin_bundle(cpuid=cpuid, report_data=nonce + spki)
    )
    calls = []
    real = snp_verify.verify_snp_report

    async def spy(report, *, model, **kwargs):
        calls.append(model)
        return await real(report, model=model, **kwargs)

    monkeypatch.setattr(snp_verify, "verify_snp_report", spy)
    receipt = SimpleNamespace(
        tee_type="sev-snp",
        provider="bare-metal",
        quote=base64.b64encode(bundle.report).decode(),
        snp_cert_chain=base64.b64encode(bundle.aux).decode(),
        statement=SimpleNamespace(
            binding=SimpleNamespace(report_data_nonce=nonce),
            keys=SimpleNamespace(agent_spki_sha256=spki),
        ),
    )
    checks, roots, _parsed = asyncio.run(
        runtime_verifier.hardware_checks(receipt, manifest(), timeout=1)
    )
    by_name = {check.name: check for check in checks}
    assert calls == (["Turin"] if verified else [])
    assert roots["amd"] == ("verified" if verified else "failed")
    assert by_name["hardware_signature"].passed is verified
    assert by_name["processor_model"].passed is verified
    if not verified:
        assert "CPUID does not name" in by_name["hardware_signature"].detail


# --- The captured Turin report (EPYC 9755, SEV firmware 1.55 build 57) and its KDS VCEKs ---------


def _live_vceks():
    """(REPORTED_TCB VCEK, CURRENT_TCB VCEK); real AMD VCEKs carry serial 0."""
    assert hashlib.sha256(LIVE_VCEK.read_bytes()).hexdigest() == LIVE_VCEK_SHA256
    assert (
        hashlib.sha256(LIVE_VCEK_CURRENT.read_bytes()).hexdigest()
        == LIVE_VCEK_CURRENT_SHA256
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return tuple(
            x509.load_der_x509_certificate(path.read_bytes())
            for path in (LIVE_VCEK, LIVE_VCEK_CURRENT)
        )


@pytest.fixture
def admit_report_version_4(monkeypatch):
    """Lift the parse gate (versions 2, 3 and 5) in-process so the chain, signature and binding
    facts of the version-4 report can be pinned; the policy's report_version check stays.
    """
    monkeypatch.setattr(snp_quote, "SUPPORTED_REPORT_VERSIONS", frozenset({2, 3, 4, 5}))


def test_real_turin_report_fields_and_its_version_refusal():
    raw = LIVE_REPORT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == LIVE_REPORT_SHA256
    fields = extract_report_fields(raw)
    assert fields.version == 4
    assert (fields.cpuid_fam_id, fields.cpuid_mod_id, fields.cpuid_step) == (
        0x1A,
        0x02,
        0x01,
    )
    assert processor_model_from_cpuid(fields.cpuid_fam_id, fields.cpuid_mod_id) == (
        "Turin"
    )
    # Turin's layout: snp in byte 3 (byte 6, the family-19h position, is zero).
    assert tcb_parts(fields.reported_tcb, "Turin") == LIVE_REPORTED_TCB
    for value in (fields.committed_tcb, fields.current_tcb, fields.launch_tcb):
        assert tcb_parts(value, "Turin") == LIVE_CURRENT_TCB
        assert tcb_parts(value, "Genoa")["snp"] == 0
    assert fields.chip_id == LIVE_PSN_HEX.upper() + "0" * 112  # the PSN, then zeros
    assert fields.platform_info == 0x65
    assert platform_info_bit_names(fields.platform_info) == [
        "SMT_EN",
        "ECC_EN",
        "ALIAS_CHECK_COMPLETE",
        "IOMMU_WRITE_SAFE",
    ]
    assert fields.policy == 0x30000 and fields.vmpl == 0 and not fields.debug_enabled
    assert fields.launch_mit_vector is None and fields.current_mit_vector is None
    assert fields.measurement == LIVE_MEASUREMENT
    assert fields.signing_key == SIGNING_KEY_VCEK
    assert fields.current_firmware == fields.committed_firmware == (1, 55, 57)
    assert (
        fields.report_data == hashlib.sha512(LIVE_REPORT_DATA_SEED).hexdigest().upper()
    )
    # Report version 4 is outside SUPPORTED_REPORT_VERSIONS: the report is refused at parse.
    with pytest.raises(QuoteParseError, match=LIVE_VERSION_REFUSAL):
        parse_snp_report(raw)


def test_real_turin_vceks_chain_to_the_pinned_root_and_carry_fmc_spl(
    admit_report_version_4,
):
    report = parse_snp_report(LIVE_REPORT.read_bytes())
    assert verifier.snp_report_names_model(report, "Turin") is True
    assert verifier.snp_report_names_model(report, "Genoa") is False
    # The KDS request: the 8-byte PSN and the REPORTED_TCB SPLs, fmcSPL first.
    assert snp_verify._build_vcek_url(report, "Turin") == LIVE_VCEK_URL
    ask, ark = snp_verify._load_ca_chain(
        (ASSETS / "kds-turin-cert_chain.pem").read_bytes()
    )
    assert snp_verify._pin_ark(ark, "Turin") == "Turin"
    reported_vcek, current_vcek = _live_vceks()
    for vcek, tcb in (
        (reported_vcek, LIVE_REPORTED_TCB),
        (current_vcek, LIVE_CURRENT_TCB),
    ):
        assert vcek.serial_number == 0
        assert "SEV-Turin" in vcek.issuer.rfc4514_string()
        snp_verify._verify_cert_signed_by(vcek, ask.public_key(), "VCEK<-ASK")
        assert snp_verify._vcek_extension_value(vcek, VCEK_FMC_SPL_OID) is not None
        assert snp_verify._vcek_tcb_parts(vcek, "Turin") == tcb
        assert snp_verify._check_product_name_binding(vcek, "Turin") == "Turin"
        hwid = snp_verify._vcek_extension_value(vcek, VCEK_HWID_OID)
        if hwid[:2] == b"\x04\x08":
            hwid = hwid[2:]
        assert hwid.hex() == LIVE_PSN_HEX
        snp_verify._reject_vlek(report, vcek)
        with pytest.raises(QuoteParseError, match="does not match the pinned"):
            snp_verify._check_product_name_binding(vcek, "Genoa")


def test_real_turin_report_is_signed_by_the_current_tcb_vcek_not_the_reported_one(
    admit_report_version_4,
):
    """The firmware's REPORTED_TCB (microcode 0) is not the TCB of the VCEK that signed the
    report (microcode 0x61): the verifier refuses it with either KDS VCEK."""
    report = parse_snp_report(LIVE_REPORT.read_bytes())
    reported_vcek, current_vcek = _live_vceks()
    # The REPORTED_TCB VCEK binds the reported TCB but did not sign the report...
    snp_verify._check_tcb_binding(report, reported_vcek, "Turin")
    with pytest.raises(QuoteParseError, match="VCEK did not sign this report"):
        snp_verify._verify_report_signature(report, reported_vcek)
    # ...the CURRENT_TCB VCEK signed it and fails the REPORTED_TCB binding.
    snp_verify._verify_report_signature(report, current_vcek)
    with pytest.raises(
        QuoteParseError,
        match=r"reported_tcb microcode=0 does not match VCEK cert \(97\)",
    ):
        snp_verify._check_tcb_binding(report, current_vcek, "Turin")


def test_real_turin_report_through_the_bare_metal_kds_path(
    monkeypatch, admit_report_version_4
):
    """verify_snp_report fetches the REPORTED_TCB VCEK and the Turin chain (served here from the
    captured KDS responses) and refuses the report before any CRL request."""
    chain = (ASSETS / "kds-turin-cert_chain.pem").read_bytes()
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
            return _Response(
                chain if url.endswith("/cert_chain") else LIVE_VCEK.read_bytes()
            )

    async def no_crl(*_args, **_kwargs):
        raise AssertionError("CRL consulted")

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(snp_verify, "_fetch_crl", no_crl)
    report = parse_snp_report(LIVE_REPORT.read_bytes())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        result = asyncio.run(
            snp_verify.verify_snp_report(report, model="Turin", timeout=1)
        )
        current = asyncio.run(
            snp_verify.verify_snp_report(
                report,
                model="Turin",
                vcek_der=LIVE_VCEK_CURRENT.read_bytes(),
                ca_pem=chain,
            )
        )
    assert requested == [
        LIVE_VCEK_URL,
        "https://kdsintf.amd.com/vcek/v1/Turin/cert_chain",
    ]
    assert result.valid is False
    assert result.errors == ["VCEK did not sign this report (report signature invalid)"]
    assert result.matched_model == "Turin" and result.vcek_product_name == "Turin"
    assert current.valid is False
    assert current.errors == ["reported_tcb microcode=0 does not match VCEK cert (97)"]
