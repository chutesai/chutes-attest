"""``snp_verify.verify_snp_report_offline`` applies the online path's model-aware checks to a
kept capture.

The VCEK TCB binding is model-aware (Turin: five components with fmcSPL, its own TCB_VERSION
layout). The offline re-verification passes the pinned model to that binding, refuses a report
whose signed CPUID does not name the pinned model (the online callers' ``snp_report_names_model``
gate, right after the ARK pin) and refuses a report version the parsers refuse (2, 3 and 5 are
accepted; the Turin report in tests/assets is version 4).

The synthetic chains come from ``tests/fixtures/snp_synthetic.py``; every one is signed by the
same embedded test key, so pinning both models to the synthetic root leaves the CPUID gate as the
check that tells a Genoa capture from a Turin one.
"""

import asyncio
import base64
import dataclasses
import hashlib
import re
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

import pytest
from chutes_attest import snp_quote, snp_verify
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_policy import PLATFORM_INFO_ALIAS_CHECK_COMPLETE
from chutes_attest.snp_quote import parse_snp_report
from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))

import snp_synthetic  # noqa: E402

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "snp"
AT = datetime(2026, 11, 3, tzinfo=timezone.utc)
TURIN_REPORT_FIELDS = {
    "version": 5,
    "tcb": snp_synthetic.SYNTHETIC_TURIN_TCB,
    "cpuid": snp_synthetic.SYNTHETIC_TURIN_CPUID,
    "chip_id": snp_synthetic.SYNTHETIC_TURIN_CHIP_ID,
    "tcb_layout": snp_synthetic.TURIN_TCB_BYTE_LAYOUT,
    "platform_info": PLATFORM_INFO_ALIAS_CHECK_COMPLETE,
}
VERSION_4_REFUSAL = "Unsupported SNP report version 4 (accepted versions: [2, 3, 5])"


@pytest.fixture(autouse=True)
def _clear_crl_cache():
    snp_verify._CRL_CACHE.clear()
    yield
    snp_verify._CRL_CACHE.clear()


def _turin_bundle(*, vcek_tcb=snp_synthetic.SYNTHETIC_TURIN_TCB, **report_fields):
    """A synthetic Turin capture: five-SPL VCEK with the PSN hwID, Turin CPUID and layout."""
    return snp_synthetic.build_synthetic_snp_bundle(
        model="Turin",
        vcek_tcb=vcek_tcb,
        vcek_hwid=snp_synthetic.SYNTHETIC_TURIN_PSN,
        report_fields={**TURIN_REPORT_FIELDS, **report_fields},
    )


def _genoa_bundle():
    """A synthetic Genoa capture: four-SPL VCEK, CPUID family 19h, the family-19h layout."""
    return snp_synthetic.build_synthetic_snp_bundle(model="Genoa")


def _collateral(bundle):
    """The kept collateral of a synthetic capture (its chain and its ASK-issued CRL)."""
    _vcek, ask, ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    return snp_verify.snp_collateral_document(
        bundle.vcek_der, snp_verify._der(ask), snp_verify._der(ark), bundle.crl_der
    )


def _pin_synthetic_root(monkeypatch, *models):
    root = snp_synthetic.build_synthetic_snp_bundle().ark_spki_sha384
    for model in models:
        monkeypatch.setitem(snp_verify.ARK_PUBKEY_SHA384, model, root)


def _offline(bundle, model, **kwargs):
    return snp_verify.verify_snp_report_offline(
        parse_snp_report(bundle.report),
        model=model,
        collateral=kwargs.pop("collateral", _collateral(bundle)),
        at=kwargs.pop("at", AT),
    )


# --- Turin: the five-component binding offline ----------------------------------------------


def test_a_synthetic_turin_capture_re_verifies_offline_from_its_kept_collateral(
    monkeypatch,
):
    """The online verdict's collateral re-verifies offline under the Turin pin; the TCB binding
    reads Turin's layout and fmcSPL (the family-19h binding refuses the same capture)."""
    bundle = _turin_bundle()
    _pin_synthetic_root(monkeypatch, "Turin")
    vcek, ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    snp_verify._CRL_CACHE["Turin"] = snp_verify._cache_record(
        bundle.crl_der, x509.load_der_x509_crl(bundle.crl_der), ask
    )
    report = parse_snp_report(bundle.report)
    online = asyncio.run(
        snp_verify.verify_snp_report(
            report, model="Turin", cert_chain=bundle.aux, timeout=1
        )
    )
    assert online.valid, online.errors
    offline = snp_verify.verify_snp_report_offline(
        report, model="Turin", collateral=online.collateral, at=AT
    )
    assert offline.errors == [] and offline.valid is True
    assert offline.matched_model == "Turin" and offline.vcek_product_name == "Turin"
    assert offline.revocation_status == {"amd_vcek": "good"}
    assert offline.collateral == online.collateral == _collateral(bundle)
    assert offline.collateral_sha256 == online.collateral_sha256
    # Bound in the family-19h layout, the same capture fails.
    with pytest.raises(QuoteParseError, match="does not match VCEK cert"):
        snp_verify._check_tcb_binding(report, vcek, None)


@pytest.mark.parametrize(
    ("vcek_tcb", "message"),
    [
        (snp_synthetic.SYNTHETIC_TCB, r"missing TCB extension\(s\) \['fmc'\]"),
        (
            {**snp_synthetic.SYNTHETIC_TURIN_TCB, "fmc": 2},
            r"reported_tcb fmc=1 does not match VCEK cert \(2\)",
        ),
        (
            {**snp_synthetic.SYNTHETIC_TURIN_TCB, "microcode": 0x80},
            r"reported_tcb microcode=81 does not match VCEK cert \(128\)",
        ),
    ],
    ids=["family-19h-vcek", "fmc", "microcode"],
)
def test_a_turin_capture_whose_vcek_tcb_differs_is_refused_offline(
    monkeypatch, vcek_tcb, message
):
    _pin_synthetic_root(monkeypatch, "Turin")
    result = _offline(_turin_bundle(vcek_tcb=vcek_tcb), "Turin")
    assert result.valid is False
    assert len(result.errors) == 1 and re.search(message, result.errors[0])


def test_a_turin_capture_re_verifies_under_an_ark_issued_crl(monkeypatch):
    """AMD's KDS CRL is ARK-issued and lists ASK serials: kept with a Turin capture it
    re-verifies; listing the capture's ASK (synthetic serial 2) refuses it."""
    _pin_synthetic_root(monkeypatch, "Turin")
    bundle = _turin_bundle()
    for revoked, errors in (
        ((), []),
        (
            (2,),
            [
                "ASK certificate is revoked (present in the ARK-issued AMD KDS product CRL); "
                "no VCEK it issued is trusted"
            ],
        ),
    ):
        crl_der = snp_synthetic.build_synthetic_snp_crl(
            bundle, issuer="ark", revoked_serials=revoked
        )
        collateral = {
            **_collateral(bundle),
            "crl": base64.b64encode(crl_der).decode("ascii"),
        }
        result = _offline(bundle, "Turin", collateral=collateral)
        assert result.errors == errors and result.valid is (not errors)


def test_a_capture_time_without_a_timezone_is_refused(monkeypatch):
    _pin_synthetic_root(monkeypatch, "Turin")
    result = _offline(_turin_bundle(), "Turin", at=datetime(2026, 11, 3))
    assert result.valid is False
    assert result.errors == ["the capture time must be a timezone-aware datetime"]


# --- The pinned model: the signed CPUID after the ARK pin -------------------------------------


@pytest.mark.parametrize(
    ("bundle", "model", "error"),
    [
        (_genoa_bundle, "Genoa", None),
        (
            _genoa_bundle,
            "Turin",
            "SEV-SNP report CPUID does not name the pinned processor model 'Turin'",
        ),
        (_turin_bundle, "Turin", None),
        (
            _turin_bundle,
            "Genoa",
            "SEV-SNP report CPUID does not name the pinned processor model 'Genoa'",
        ),
    ],
    ids=[
        "genoa-chain-genoa",
        "genoa-chain-turin",
        "turin-chain-turin",
        "turin-chain-genoa",
    ],
)
def test_the_offline_path_refuses_a_capture_whose_cpuid_names_another_model(
    monkeypatch, bundle, model, error
):
    """Both models pinned to the one synthetic root: the root pin passes either way, and the
    report's signed CPUID refuses the other family before its chain, productName or TCB
    layout is read (``matched_model`` stays unset)."""
    _pin_synthetic_root(monkeypatch, "Genoa", "Turin")
    result = _offline(bundle(), model)
    if error is None:
        assert result.errors == [] and result.valid is True
        assert result.matched_model == model
    else:
        assert result.valid is False and result.errors == [error]
        assert result.matched_model is None and result.vcek_product_name is None


def test_a_turin_chain_over_a_family_19h_cpuid_is_refused_by_the_cpuid_alone(
    monkeypatch,
):
    """A Turin-named chain whose VCEK signed a report in Turin's TCB layout but with Genoa's
    CPUID: the productName, the five-component binding and the signature all pass, so only
    the CPUID gate refuses it."""
    _pin_synthetic_root(monkeypatch, "Turin")
    bundle = _turin_bundle(cpuid=(0x19, 0x11, 0x01))
    report = parse_snp_report(bundle.report)
    vcek, _ask, _ark = snp_verify.parse_ghcb_cert_table(bundle.aux)
    assert snp_verify._check_product_name_binding(vcek, "Turin") == "Turin"
    snp_verify._check_tcb_binding(report, vcek, "Turin")
    snp_verify._verify_report_signature(report, vcek)
    result = _offline(bundle, "Turin")
    assert result.valid is False and result.errors == [
        "SEV-SNP report CPUID does not name the pinned processor model 'Turin'"
    ]


def test_under_the_real_roots_a_synthetic_chain_of_either_model_is_refused():
    for bundle, model in ((_genoa_bundle(), "Turin"), (_turin_bundle(), "Genoa")):
        result = _offline(bundle, model)
        assert result.valid is False
        assert result.errors == [
            "ARK public key does not match the pinned AMD root (untrusted root)"
        ]


# --- The report-version gate ------------------------------------------------------------------


@pytest.fixture
def admit_report_version_4(monkeypatch):
    """Lift the parse gate in-process only (as the Turin suite does) so a version-4 report
    object reaches the offline verifier, which must refuse it on its own."""
    monkeypatch.setattr(snp_quote, "SUPPORTED_REPORT_VERSIONS", frozenset({2, 3, 4, 5}))


def test_a_version_4_report_is_refused_offline(monkeypatch, admit_report_version_4):
    _pin_synthetic_root(monkeypatch, "Turin")
    bundle = _turin_bundle(version=4)
    report = parse_snp_report(bundle.report)
    assert report.version == 4
    version_5 = parse_snp_report(_turin_bundle().report)
    # The gate reads the signed bytes: neither a missing nor a forged ``fields`` (a version-5
    # body's, over the version-4 signed bytes) changes the verdict.
    for candidate in (
        report,
        dataclasses.replace(report, fields=None),
        dataclasses.replace(report, fields=version_5.fields),
    ):
        result = snp_verify.verify_snp_report_offline(
            candidate, model="Turin", collateral=_collateral(bundle), at=AT
        )
        assert result.valid is False and result.errors == [VERSION_4_REFUSAL]
    # The same capture at version 5 verifies (the version alone refused it).
    assert _offline(_turin_bundle(), "Turin").valid is True


def test_a_report_whose_signed_bytes_are_unusable_is_refused_offline(monkeypatch):
    _pin_synthetic_root(monkeypatch, "Turin")
    bundle = _turin_bundle()
    report = dataclasses.replace(parse_snp_report(bundle.report), signed_data=None)
    result = snp_verify.verify_snp_report_offline(
        report, model="Turin", collateral=_collateral(bundle), at=AT
    )
    assert result.valid is False and len(result.errors) == 1
    assert result.errors[0].startswith("SNP report signed bytes are unusable (")
    assert result.errors[0].endswith("; the report version cannot be determined")


def test_the_real_version_4_turin_capture_is_refused_offline(admit_report_version_4):
    """The EPYC 9755 report in tests/assets (version 4) is refused before its collateral is read
    (none was kept: an empty collateral is passed)."""
    raw = (ASSETS / "turin-report.bin").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "b253c74fd42ffc926a050b751fd7d82d59f48a0b91084deb0c8c8fa3d996493e"
    )
    result = snp_verify.verify_snp_report_offline(
        parse_snp_report(raw), model="Turin", collateral={}, at=AT
    )
    assert result.valid is False and result.errors == [VERSION_4_REFUSAL]


# --- The real Genoa capture (EPYC 9124) -------------------------------------------------------


def test_the_real_genoa_capture_passes_every_offline_check_before_the_crl():
    """No AMD CRL was kept with the real Genoa report, so it cannot re-verify offline. Its kept
    chain and VCEK (the KDS Genoa chain, its REPORTED_TCB VCEK) pass every check before the CRL
    under the Genoa pin, in the family-19h layout, and the absent CRL refuses it; under the Turin
    pin the real Genoa root is refused."""
    raw = (ASSETS / "genoa-report-20261102.bin").read_bytes()
    vcek_der = (ASSETS / "genoa-vcek-20261102.der").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "80e775237ff5302a0670a5bd1024cd7a3fbdc33c12b4550212015750bd141e2d"
    )
    ask, ark = snp_verify._load_ca_chain(
        (ASSETS / "kds-genoa-cert_chain.pem").read_bytes()
    )
    without_crl = snp_verify.snp_collateral_document(
        vcek_der, snp_verify._der(ask), snp_verify._der(ark), b""
    )
    assert without_crl["crl"] == ""
    report = parse_snp_report(raw)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        genoa = snp_verify.verify_snp_report_offline(
            report, model="Genoa", collateral=without_crl, at=AT
        )
        turin = snp_verify.verify_snp_report_offline(
            report, model="Turin", collateral=without_crl, at=AT
        )
    assert genoa.valid is False and genoa.errors == ["AMD VCEK CRL is malformed"]
    assert genoa.matched_model == "Genoa" and genoa.vcek_product_name == "Genoa"
    assert turin.valid is False and turin.errors == [
        "ARK public key does not match the pinned AMD root (untrusted root)"
    ]
