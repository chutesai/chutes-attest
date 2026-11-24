"""The offline entry points on real evidence.

Every test runs with the network denied (``_no_network``): Python sockets, httpx, dcap-qvl's
collateral fetches and chutes-attest's own fetch helpers all raise. The vectors are real:

- ``tests/assets/gcp_tdx_offline``: a GCP TDX quote with the DCAP collateral and pin set stored for
  it (see its README);
- ``tests/assets/quote.bin``: the TDX quote of another platform;
- ``tests/assets/snp``: a Genoa report and VCEK and two GCP Milan reports with their GHCB tables
  and the GCE AK intermediate; ``kds-genoa``: AMD KDS's Genoa chain and CRL;
- ``tests/assets/gce``: Google's three launch endorsements and the GCE TCB root.

The synthetic SEV-SNP chain (``tests/fixtures/snp_synthetic.py``) covers the revocation branches no
real CRL lists; ``tests/fixtures/tdvf_synthetic.py`` stands in for Google's firmware binaries.
"""

import ast
import base64
import dataclasses
import datetime as dt
import hashlib
import json
import socket
import struct
import sys
from pathlib import Path

import pytest
from chutes_attest import (
    gce_endorsement,
    gce_firmware,
    gcp_vtpm,
    offline,
    snp_policy,
    snp_verify,
    tdx_verify,
    verifier,
)
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_quote import parse_snp_report
from chutes_attest.tdx_verify import TdxQuoteRejected, VerifierUnavailable
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parents[2]
ASSETS = REPO / "tests" / "assets"
SNP = ASSETS / "snp"
GCE = ASSETS / "gce"
TDX = ASSETS / "gcp_tdx_offline"
RULES_VECTORS = REPO / "tests" / "fixtures" / "gcp_measurement_rules_vectors_v1.json"

# Appended, never prepended, so no fixture module shadows a standard-library module.
if str(REPO / "tests" / "fixtures") not in sys.path:
    sys.path.append(str(REPO / "tests" / "fixtures"))
from snp_synthetic import (  # noqa: E402
    SYNTHETIC_MODEL,
    build_synthetic_snp_bundle,
    build_synthetic_snp_crl,
    synthetic_issuer_key,
)
from tdvf_synthetic import TDVF_MUTATIONS, synthetic_tdvf  # noqa: E402

UTC = dt.timezone.utc
# Inside the real Genoa CRL's window (2026-09-22T07:31:33Z .. 2026-11-09T01:00:00Z) and every
# real certificate's validity; also inside every Google endorsement signer's validity.
AT = dt.datetime(2026, 10, 18, 13, 0, tzinfo=UTC)
GCP_AK_SECURITY_FLAGS = {2: True, 3: False, 4: False, 5: False}
# Google's endorsements by build, named by the launch value Google indexes them under.
ENDORSEMENT_FILES = {
    build: f"{value}.binarypb"
    for build, value in {
        "march": "2d24cf9624ee36449e50c6c84042540b05898f6559f02741b7b354e0cc2ed18d108352ade7dfc4cecce4fa974e51c773",
        "may": "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5",
        "june": "0e017d2fba7c4964575fdd8c770061abf07f0753148d030f94e969a2d1fa5a5747ba0ced9174f2d44b5f6663fa2de00f",
    }.items()
}
UEFI_SHA384 = {
    "march": "759990eeb41a221879ebb42e7ea054aca8e64c7e54a7fdcf152e59a916f062a769c31171b574e51d7f04db4af7c704bf",
    "may": "53c558fe06714203d7428484c46ee7c0b9df748a9789e173421c28d097115b30efb8476304617532488ab40c3122db88",
    "june": "a315a017d8815c680574d2d6c7c593685ef8a8565779217dc6f88835425c54ca12633af3c3aa731e1a2fbf55839a3970",
}


# --- the network is denied in every test --------------------------------------------------------


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


async def _adeny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    monkeypatch.setattr(snp_verify, "_fetch_crl", _adeny)
    monkeypatch.setattr(gcp_vtpm, "_fetch_google_ca_object", _adeny)
    monkeypatch.setattr(gcp_vtpm, "_fetch_intermediate", _adeny)
    monkeypatch.setattr(tdx_verify, "_fetch_collateral", _adeny)
    try:
        import httpx
    except ImportError:  # pragma: no cover - chutes-attest depends on httpx
        httpx = None
    if httpx is not None:
        monkeypatch.setattr(httpx.Client, "send", _deny)
        monkeypatch.setattr(httpx.AsyncClient, "send", _adeny)
    dcap_qvl = sys.modules.get("dcap_qvl")
    if dcap_qvl is None:
        try:
            import dcap_qvl
        except ImportError:
            dcap_qvl = None
    if dcap_qvl is not None:
        for name in (
            "get_collateral",
            "get_collateral_from_pcs",
            "get_collateral_and_verify",
        ):
            if hasattr(dcap_qvl, name):
                monkeypatch.setattr(dcap_qvl, name, _adeny)
    yield


def test_the_network_is_denied():
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("192.0.2.1", 443))


# --- Intel TDX: the real GCP quote and its stored DCAP collateral ---------------------------------


def _dcap():
    return pytest.importorskip("dcap_qvl")


def _tdx_vector():
    documents = json.loads((TDX / "documents.json").read_text())
    collateral = json.loads((TDX / "collateral.json").read_text())
    fetched_at = dt.datetime.fromisoformat(
        collateral["fetched_at"].replace("Z", "+00:00")
    )
    return (TDX / "quote.bin").read_bytes(), documents["documents"]["dcap"], fetched_at


def _pin():
    (pin,) = json.loads((TDX / "pin-set.json").read_text())["pins"]
    return pin


def test_the_tdx_vector_is_the_stored_bundle_members():
    documents = json.loads((TDX / "documents.json").read_text())
    collateral = json.loads((TDX / "collateral.json").read_text())
    canonical = json.dumps(
        documents["documents"], sort_keys=True, separators=(",", ":")
    )
    assert (
        hashlib.sha256(canonical.encode()).hexdigest() == collateral["documents_sha256"]
    )
    assert hashlib.sha256((TDX / "quote.bin").read_bytes()).hexdigest() == (
        "39715f74ab52e076ecdbc6a01ac5e16150df75e33072d21181abf4b63862b2cb"
    )
    assert hashlib.sha256((TDX / "pin-set.json").read_bytes()).hexdigest() == (
        "63325a82d0789f5a1e4e1d76063cb1aed4b1a60746d71a6fdd5326da4c4efa17"
    )
    # The endorsement stored with the collateral is Google's May build, byte for byte.
    (stored,) = documents["documents"]["gcp_launch_endorsements"]
    assert stored["file"] == f"{UEFI_SHA384['may']}.binarypb"
    assert (
        base64.b64decode(stored["body_b64"])
        == (GCE / ENDORSEMENT_FILES["may"]).read_bytes()
    )


@pytest.mark.parametrize("form", ["mapping", "str", "bytes"])
@pytest.mark.parametrize("instant", ["datetime", "seconds"])
def test_a_real_tdx_quote_verifies_offline_over_its_stored_collateral(form, instant):
    _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    collateral = {
        "mapping": dcap,
        "str": json.dumps(dcap),
        "bytes": json.dumps(dcap).encode(),
    }[form]
    now = fetched_at if instant == "datetime" else int(fetched_at.timestamp())
    verdict = offline.verify_tdx_quote_offline(raw, collateral, now=now)
    assert verdict.passed
    assert verdict.status == "UpToDate"
    assert not verdict.fallback
    assert [check.name for check in verdict.checks] == [
        "tcb_status",
        "advisories",
        "td_attributes",
        "not_debug",
    ]
    assert all(check.passed for check in verdict.freshness)
    assert verdict.td10["mr_td"].upper() == _pin()["firmware_policy"]["reference_mrtd"]


def test_stale_tdx_collateral_at_now_is_no_verdict():
    _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    with pytest.raises(
        VerifierUnavailable, match="stale TDX collateral from the supplied"
    ):
        offline.verify_tdx_quote_offline(
            raw, dcap, now=fetched_at + dt.timedelta(days=31)
        )


def test_a_tampered_tdx_quote_is_a_decided_refusal():
    _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    tampered = bytearray(raw)
    tampered[48 + 520] ^= 0x01  # one REPORTDATA bit
    with pytest.raises(TdxQuoteRejected, match="Intel DCAP verification failed"):
        offline.verify_tdx_quote_offline(bytes(tampered), dcap, now=fetched_at)


def test_forged_tdx_collateral_is_a_decided_refusal():
    _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    forged = dict(dcap)
    assert '"UpToDate"' in forged["tcb_info"]
    forged["tcb_info"] = forged["tcb_info"].replace('"UpToDate"', '"OutOfDate"', 1)
    with pytest.raises(TdxQuoteRejected, match="tcb_info"):
        offline.verify_tdx_quote_offline(raw, forged, now=fetched_at)


def test_collateral_of_another_platform_is_a_decided_refusal():
    """Another platform's quote (FMSPC 90C06F000000) against the GCP quote's collateral."""
    _dcap()
    _raw, dcap, fetched_at = _tdx_vector()
    other = (ASSETS / "quote.bin").read_bytes()
    with pytest.raises(TdxQuoteRejected):
        offline.verify_tdx_quote_offline(other, dcap, now=fetched_at)


def _cns(chain_pem: str) -> list:
    return [
        certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        for certificate in x509.load_pem_x509_certificates(chain_pem.encode())
    ]


def test_the_stored_collateral_is_signed_by_intels_tcb_signing_certificate():
    """Intel's own chains have the shape the signer check requires."""
    dcap_qvl = _dcap()
    _raw, dcap, fetched_at = _tdx_vector()
    for name in ("tcb_info_issuer_chain", "qe_identity_issuer_chain"):
        assert _cns(dcap[name]) == ["Intel SGX TCB Signing", "Intel SGX Root CA"]
    collateral = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(dcap))
    tdx_verify.check_collateral_signers(collateral, int(fetched_at.timestamp()))
    # Before the TCB Signing certificate's notBefore (2025-05-06) it signs nothing.
    with pytest.raises(TdxQuoteRejected, match="not valid at the judged time"):
        tdx_verify.check_collateral_signers(
            collateral, int(dt.datetime(2025, 1, 1, tzinfo=UTC).timestamp())
        )


@pytest.mark.parametrize("document", ["tcb_info", "qe_identity"])
@pytest.mark.parametrize("signer", ["pck-chain", "pck-platform-ca", "hidden-pck-chain"])
def test_tdx_collateral_of_another_signer_under_intels_root_is_a_decided_refusal(
    monkeypatch, document, signer
):
    """On Intel's real certificates: every chain here ends in the pinned Intel SGX Root CA and
    none is the TCB Signing certificate. dcap-qvl 0.5.3 would accept as the document's signer the
    platform's own PCK certificate (``pck-chain``; hidden in front of the genuine chain under
    another PEM label it is still the first block dcap-qvl reads, while a reader of
    ``CERTIFICATE`` blocks sees only the genuine chain). Refused before dcap-qvl is handed the
    collateral."""
    dcap_qvl = _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    genuine = dcap[f"{document}_issuer_chain"]
    hidden = (
        dcap["pck_certificate_chain"]
        .replace("BEGIN CERTIFICATE", "BEGIN PCK")
        .replace("END CERTIFICATE", "END PCK")
    ) + genuine
    assert _cns(hidden) == _cns(genuine)
    chain = {
        "pck-chain": dcap["pck_certificate_chain"],
        "pck-platform-ca": dcap["pck_crl_issuer_chain"],
        "hidden-pck-chain": hidden,
    }[signer]
    assert _cns(chain)[-1] == "Intel SGX Root CA"

    def reached(*_args, **_kwargs):
        raise AssertionError("the collateral reached dcap-qvl")

    monkeypatch.setattr(dcap_qvl, "verify_with_root_ca", reached)
    with pytest.raises(
        TdxQuoteRejected, match="is not signed by Intel's TCB Signing certificate"
    ):
        offline.verify_tdx_quote_offline(
            raw, {**dcap, f"{document}_issuer_chain": chain}, now=fetched_at
        )


def _pck_with_cpu_svn(chain_pem: str, cpu_svn: bytes) -> str:
    """A throwaway certificate carrying the SGX extension of ``chain_pem``'s leaf with its
    CPUSVN replaced: what an embedded PCK leaf with rewritten SVNs presents to a parser.
    """
    sgx_extension = x509.ObjectIdentifier("1.2.840.113741.1.13.1")
    # The CPUSVN item: OID 1.2.840.113741.1.13.1.2.18, then a 16-byte OCTET STRING.
    cpu_svn_item = bytes.fromhex("060b2a864886f84d010d0102120410")
    leaf = x509.load_pem_x509_certificates(chain_pem.encode())[0]
    value = leaf.extensions.get_extension_for_oid(sgx_extension).value.value
    at = value.index(cpu_svn_item) + len(cpu_svn_item)
    value = value[:at] + cpu_svn + value[at + 16 :]
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(leaf.subject)
        .issuer_name(leaf.issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(leaf.not_valid_before_utc)
        .not_valid_after(leaf.not_valid_after_utc)
        .add_extension(x509.UnrecognizedExtension(sgx_extension, value), critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def test_the_fallback_reads_the_svns_of_the_pck_chain_dcap_qvl_verifies():
    """On the real library: dcap-qvl verifies the collateral's ``pck_certificate_chain`` when it
    carries one, else the quote's embedded chain, and the module-identity fallback reads
    CPUSVN/PCESVN from that same chain."""
    dcap_qvl = _dcap()
    raw, dcap, _fetched_at = _tdx_vector()
    parsed = dcap_qvl.Quote.parse(raw)
    embedded = parsed.pck_extension()

    def svns(collateral_json):
        extension = tdx_verify._verified_pck_extension(
            dcap_qvl,
            parsed,
            dcap_qvl.QuoteCollateralV3.from_json(json.dumps(collateral_json)),
        )
        return bytes(extension.cpu_svn), extension.pce_svn

    # The stored collateral carries the quote's own chain: the same leaf either way.
    assert parsed.cert_chain_pem_bytes().decode() == dcap["pck_certificate_chain"]
    assert svns(dcap) == (bytes(embedded.cpu_svn), embedded.pce_svn)
    # A collateral that names another leaf: its SVNs, never the embedded leaf's.
    other = bytes(range(1, 17))
    assert other != bytes(embedded.cpu_svn)
    rewritten = _pck_with_cpu_svn(dcap["pck_certificate_chain"], other)
    assert svns({**dcap, "pck_certificate_chain": rewritten}) == (
        other,
        embedded.pce_svn,
    )
    # Without a chain of its own the collateral leaves dcap-qvl the quote's embedded chain.
    bare = {
        name: value for name, value in dcap.items() if name != "pck_certificate_chain"
    }
    assert svns(bare) == (bytes(embedded.cpu_svn), embedded.pce_svn)
    with pytest.raises(TdxQuoteRejected, match="verified PCK certificate's extension"):
        svns({**dcap, "pck_certificate_chain": dcap["tcb_info_issuer_chain"]})


@pytest.mark.parametrize(
    "collateral, message",
    [
        (None, "no DCAP collateral was supplied"),
        ({}, "malformed"),
        ("not json", "malformed"),
        (b"\xff\xfe", "not UTF-8"),
        (42, "must be dcap-qvl's collateral JSON"),
        ({"tcb_info": object()}, "not JSON"),
    ],
)
def test_absent_or_malformed_tdx_collateral_is_no_verdict(collateral, message):
    _dcap()
    raw, _dcap_json, fetched_at = _tdx_vector()
    with pytest.raises(VerifierUnavailable, match=message):
        offline.verify_tdx_quote_offline(raw, collateral, now=fetched_at)


def test_without_dcap_qvl_a_tdx_quote_is_no_verdict(monkeypatch):
    raw, dcap, fetched_at = _tdx_vector()
    monkeypatch.setitem(sys.modules, "dcap_qvl", None)
    with pytest.raises(VerifierUnavailable, match="dcap-qvl 0.5.3 is required"):
        offline.verify_tdx_quote_offline(raw, dcap, now=fetched_at)


@pytest.mark.parametrize("now", [True, 1.5, "2026-10-17", dt.datetime(2026, 10, 17)])
def test_tdx_now_must_be_seconds_or_an_aware_datetime(now):
    raw, dcap, _fetched_at = _tdx_vector()
    with pytest.raises(TypeError):
        offline.verify_tdx_quote_offline(raw, dcap, now=now)


def test_an_empty_tdx_quote_is_refused():
    _raw, dcap, fetched_at = _tdx_vector()
    with pytest.raises(TdxQuoteRejected, match="quote bytes are required"):
        offline.verify_tdx_quote_offline(b"", dcap, now=fetched_at)


def test_the_real_tdx_quote_runs_endorsed_google_firmware():
    """On TDX with real evidence: the verified quote's MRTD is a RAM-independent entry of
    Google's May endorsement (verified to the GCE root at the quote's instant, SVN >= 2), and its
    verified RTMR0 is the pin's template evaluated with that build's CFV (the vectors' reference
    build; Google's binary is not in this repository)."""
    _dcap()
    raw, dcap, fetched_at = _tdx_vector()
    verdict = offline.verify_tdx_quote_offline(raw, dcap, now=fetched_at)
    endorsement = gce_endorsement.verify_launch_endorsement(
        (GCE / ENDORSEMENT_FILES["may"]).read_bytes(), now=fetched_at
    )
    assert endorsement.uefi_sha384 == UEFI_SHA384["may"]
    assert endorsement.tdx is not None
    assert endorsement.tdx.svn >= gce_endorsement.GCE_FIRMWARE_SVN_CODE_FLOOR
    indexed = [
        entry.mrtd
        for entry in endorsement.tdx.measurements
        if entry.ram_gib == 0 and not entry.early_accept
    ]
    assert verdict.td10["mr_td"].lower() in indexed
    reference = json.loads(RULES_VECTORS.read_text())["reference_build"]
    assert reference["uefi_sha384"] == endorsement.uefi_sha384
    template = _pin()["firmware_policy"]["rtmr0_template"]
    assert (
        gce_firmware.evaluate_rtmr0_template(template, reference["cfv_sha384"])
        == verdict.td10["rt_mr0"].upper()
    )
    other_cfv = hashlib.sha384(b"another build").hexdigest()
    assert (
        gce_firmware.evaluate_rtmr0_template(template, other_cfv)
        != verdict.td10["rt_mr0"].upper()
    )


# --- AMD SEV-SNP --------------------------------------------------------------------------------


def _genoa(**overrides):
    arguments = {
        "model": "Genoa",
        "crl_der": (SNP / "kds-genoa" / "crl.der").read_bytes(),
        "at": AT,
        "vcek_der": (SNP / "vcek.der").read_bytes(),
        "ca_pem": (SNP / "kds-genoa" / "cert_chain.pem").read_bytes(),
    }
    arguments.update(overrides)
    return offline.verify_snp_report_offline(
        (SNP / "report.bin").read_bytes(), None, **arguments
    )


def _ghcb_table(*certificates: bytes) -> bytes:
    header = 24 * (len(certificates) + 1)
    table = bytearray(header + sum(len(cert) for cert in certificates))
    offset = header
    for index, cert in enumerate(certificates):
        table[index * 24 : index * 24 + 16] = bytes([index + 1]) * 16
        struct.pack_into("<II", table, index * 24 + 16, offset, len(cert))
        table[offset : offset + len(cert)] = cert
        offset += len(cert)
    return bytes(table)


def test_a_real_genoa_report_verifies_offline_with_amds_crl():
    result = _genoa()
    assert result.valid, result.errors
    assert result.errors == []
    assert result.revocation_status == {"amd_vcek": "good"}
    assert (result.matched_model, result.vcek_product_name) == ("Genoa", "Genoa")


def test_the_real_genoa_chain_verifies_as_a_ghcb_table():
    ask, ark = x509.load_pem_x509_certificates(
        (SNP / "kds-genoa" / "cert_chain.pem").read_bytes()
    )
    table = _ghcb_table(
        (SNP / "vcek.der").read_bytes(),
        ask.public_bytes(serialization.Encoding.DER),
        ark.public_bytes(serialization.Encoding.DER),
    )
    result = offline.verify_snp_report_offline(
        (SNP / "report.bin").read_bytes(),
        table,
        model="Genoa",
        crl_der=(SNP / "kds-genoa" / "crl.der").read_bytes(),
        at=AT,
    )
    assert result.valid, result.errors
    assert result.revocation_status == {"amd_vcek": "good"}


@pytest.mark.parametrize(
    "at, message",
    [
        (dt.datetime(2026, 9, 22, 7, 0, tzinfo=UTC), "not yet valid"),
        (dt.datetime(2026, 11, 9, 2, 0, tzinfo=UTC), "expired"),
    ],
)
def test_the_amd_crl_window_is_judged_at_the_callers_instant(at, message):
    """Outside the window the real CRL still authenticates and lists nothing: the result is
    invalid and says so structurally (stale for ``at``), not only in its error text."""
    result = _genoa(at=at)
    assert not result.valid
    assert result.errors == [f"AMD VCEK CRL is {message}"]
    assert result.revocation_status == {"amd_vcek": offline.REVOCATION_NOT_CURRENT}


def test_certificate_validity_is_judged_at_the_callers_instant():
    # The VCEK is valid from 2026-05-31; the wall clock is never consulted.
    result = _genoa(at=dt.datetime(2026, 5, 1, tzinfo=UTC))
    assert not result.valid
    assert any("VCEK certificate is outside" in error for error in result.errors)


@pytest.mark.parametrize(
    "report, aux",
    [
        ("gcp-report.bin", "gcp-aux.bin"),
        ("gcp-report-20261003.bin", "gcp-aux-20261003.bin"),
    ],
)
def test_real_gcp_milan_reports_without_a_crl_report_only_the_missing_crl(report, aux):
    result = offline.verify_snp_report_offline(
        (SNP / report).read_bytes(),
        (SNP / aux).read_bytes(),
        model="Milan",
        crl_der=None,
        at=AT,
    )
    assert not result.valid
    assert result.revocation_status == {"amd_vcek": offline.CRL_NOT_SUPPLIED}
    assert result.errors == [
        "no AMD CRL was supplied; VCEK/ASK revocation cannot be established offline"
    ]
    assert result.matched_model == "Milan"
    assert result.vcek_product_name == "Milan-B0"


def test_a_crl_of_another_family_is_not_authenticated():
    result = offline.verify_snp_report_offline(
        (SNP / "gcp-report.bin").read_bytes(),
        (SNP / "gcp-aux.bin").read_bytes(),
        model="Milan",
        crl_der=(SNP / "kds-genoa" / "crl.der").read_bytes(),
        at=AT,
    )
    assert not result.valid
    assert "amd_vcek" not in result.revocation_status
    assert any("not authenticated by the ARK/ASK" in error for error in result.errors)


@pytest.mark.parametrize(
    "model, message",
    [
        ("Genoa", "does not match the pinned AMD root"),
        # Turin's ARK is pinned: a Milan chain is refused under it; a
        # model nobody pins is refused before any chain check.
        ("Turin", "does not match the pinned AMD root"),
        ("Venice", "no pinned ARK"),
    ],
)
def test_the_processor_model_is_the_callers_pin(model, message):
    result = offline.verify_snp_report_offline(
        (SNP / "gcp-report.bin").read_bytes(),
        (SNP / "gcp-aux.bin").read_bytes(),
        model=model,
        crl_der=None,
        at=AT,
    )
    assert not result.valid
    assert any(message in error for error in result.errors), result.errors
    assert result.revocation_status == {}


# The real Genoa capture and the real Siena capture (EPYC 8224P, whose VCEK AMD KDS issues as
# product Genoa) share one AMD root, one VCEK productName and one TCB layout: under either pin only
# the report's signed CPUID tells them apart.
_SAME_ROOT_CAPTURES = {
    "Genoa": {
        "report": "report.bin",
        "vcek_der": "vcek.der",
        "ca_pem": "kds-genoa/cert_chain.pem",
        "crl_der": "kds-genoa/crl.der",
        "at": AT,
    },
    "Siena": {
        "report": "siena-report-20261103.bin",
        "vcek_der": "siena-vcek-20261103.der",
        "ca_pem": "kds-genoa-cert_chain.pem",
        "crl_der": "kds-genoa-crl-20261103.der",
        "at": dt.datetime(2026, 11, 3, 20, 0, tzinfo=UTC),
    },
}


def _same_root_collateral(product):
    capture = _SAME_ROOT_CAPTURES[product]
    return {
        name: (SNP / capture[name]).read_bytes()
        for name in ("vcek_der", "ca_pem", "crl_der")
    }


def _same_root_capture(product, model, *, report=None):
    capture = _SAME_ROOT_CAPTURES[product]
    return offline.verify_snp_report_offline(
        (SNP / capture["report"]).read_bytes() if report is None else report,
        None,
        model=model,
        at=capture["at"],
        **_same_root_collateral(product),
    )


def _cpuid_refusal(model):
    return [f"SEV-SNP report CPUID does not name the pinned processor model {model!r}"]


@pytest.mark.parametrize("product", sorted(_SAME_ROOT_CAPTURES))
def test_a_real_report_verifies_offline_under_its_own_products_pin(product):
    result = _same_root_capture(product, product)
    assert result.valid, result.errors
    assert result.errors == []
    assert (result.matched_model, result.vcek_product_name) == (product, "Genoa")
    assert result.revocation_status == {"amd_vcek": "good"}


@pytest.mark.parametrize(("product", "pin"), [("Genoa", "Siena"), ("Siena", "Genoa")])
def test_a_report_of_another_product_under_the_same_amd_root_is_refused_offline(
    monkeypatch, product, pin
):
    """A Genoa report never verifies as Siena, nor a Siena (or Bergamo: the same CPUID) one under
    a Genoa pin: the signed CPUID refuses it right after the ARK pin, before the chain is read
    (``matched_model`` and the productName stay unset, no revocation status)."""
    result = _same_root_capture(product, pin)
    assert not result.valid
    assert result.errors == _cpuid_refusal(pin)
    assert (result.matched_model, result.vcek_product_name) == (None, None)
    assert result.revocation_status == {}
    # The CPUID gate alone refuses it: answered yes, every other check of the entry passes and
    # the report verifies as the other product (the entry before the gate).
    monkeypatch.setattr(offline, "cpuid_matches_model", lambda *_: True)
    admitted = _same_root_capture(product, pin)
    assert admitted.valid, admitted.errors
    assert (admitted.matched_model, admitted.vcek_product_name) == (pin, "Genoa")


@pytest.mark.parametrize("pin", ["Genoa", "Siena"])
@pytest.mark.parametrize("product", sorted(_SAME_ROOT_CAPTURES))
def test_the_offline_cpuid_gate_is_the_online_one(product, pin):
    """The online callers ask ``verifier.snp_report_names_model`` before ``verify_snp_report``
    (``verifier._verify_snp_instance``, ``runtime_verifier.hardware_checks``) and
    ``snp_verify.verify_snp_report_offline`` applies the same predicate after its ARK pin. On the
    same evidence this entry is valid exactly when that gate says yes, with the same verdict,
    error and unset model."""
    capture = _SAME_ROOT_CAPTURES[product]
    parsed = parse_snp_report((SNP / capture["report"]).read_bytes())
    result = _same_root_capture(product, pin)
    assert result.valid is verifier.snp_report_names_model(parsed, pin)
    assert result.valid is (product == pin)
    collateral = _same_root_collateral(product)
    ask, ark = snp_verify._load_ca_chain(collateral["ca_pem"])
    twin = snp_verify.verify_snp_report_offline(
        parsed,
        model=pin,
        collateral=snp_verify.snp_collateral_document(
            collateral["vcek_der"],
            snp_verify._der(ask),
            snp_verify._der(ark),
            collateral["crl_der"],
        ),
        at=capture["at"],
    )
    assert (
        result.valid,
        result.errors,
        result.matched_model,
        result.vcek_product_name,
    ) == (twin.valid, twin.errors, twin.matched_model, twin.vcek_product_name)


def test_the_offline_cpuid_gate_reads_the_signed_report_bytes():
    """A parsed report's ``fields`` are not what the VCEK signed: absent, or another product's
    over the same signed bytes, they change nothing; unusable signed bytes are refused.
    """
    genoa = parse_snp_report((SNP / "report.bin").read_bytes())
    siena = parse_snp_report((SNP / "siena-report-20261103.bin").read_bytes())
    for candidate in (
        genoa,
        dataclasses.replace(genoa, fields=None),
        dataclasses.replace(genoa, fields=siena.fields),
    ):
        result = _same_root_capture("Genoa", "Siena", report=candidate)
        assert not result.valid and result.errors == _cpuid_refusal("Siena")
    unusable = _same_root_capture(
        "Genoa", "Genoa", report=dataclasses.replace(genoa, signed_data=None)
    )
    assert not unusable.valid and len(unusable.errors) == 1
    assert unusable.errors[0].startswith("SNP report signed bytes are unusable (")
    assert unusable.errors[0].endswith("; the processor model cannot be determined")


def test_a_tampered_snp_report_fails_its_signature():
    report = bytearray((SNP / "gcp-report.bin").read_bytes())
    report[0x50] ^= 0x01  # one REPORT_DATA bit
    result = offline.verify_snp_report_offline(
        bytes(report),
        (SNP / "gcp-aux.bin").read_bytes(),
        model="Milan",
        crl_der=None,
        at=AT,
    )
    assert not result.valid
    assert any("did not sign this report" in error for error in result.errors)


def test_a_parsed_report_is_accepted():
    result = offline.verify_snp_report_offline(
        parse_snp_report((SNP / "report.bin").read_bytes()),
        None,
        model="Genoa",
        crl_der=(SNP / "kds-genoa" / "crl.der").read_bytes(),
        at=AT,
        vcek_der=(SNP / "vcek.der").read_bytes(),
        ca_pem=(SNP / "kds-genoa" / "cert_chain.pem").read_bytes(),
    )
    assert result.valid, result.errors


def test_a_chain_must_be_supplied_one_way():
    report = (SNP / "report.bin").read_bytes()
    crl = (SNP / "kds-genoa" / "crl.der").read_bytes()
    missing = offline.verify_snp_report_offline(
        report, None, model="Genoa", crl_der=crl, at=AT
    )
    assert not missing.valid
    assert any("no SEV-SNP certificate chain" in error for error in missing.errors)
    both = offline.verify_snp_report_offline(
        report,
        (SNP / "gcp-aux.bin").read_bytes(),
        model="Genoa",
        crl_der=crl,
        at=AT,
        vcek_der=(SNP / "vcek.der").read_bytes(),
        ca_pem=(SNP / "kds-genoa" / "cert_chain.pem").read_bytes(),
    )
    assert not both.valid
    assert any("not both" in error for error in both.errors)
    empty = offline.verify_snp_report_offline(
        report, b"", model="Genoa", crl_der=crl, at=AT
    )
    assert not empty.valid
    assert any("missing VCEK/ASK/ARK" in error for error in empty.errors)


@pytest.mark.parametrize("at", [dt.datetime(2026, 10, 18), "2026-10-18", 1792328400])
def test_snp_at_must_be_an_aware_datetime(at):
    with pytest.raises(TypeError):
        _genoa(at=at)


# The synthetic chain (serials: ARK 1, ASK 2, VCEK 3) covers what no real CRL lists.


@pytest.fixture(autouse=True)
def _synthetic_model_layout(monkeypatch):
    """The TCB binding is model-aware: the synthetic model takes the family-19h TCB layout and
    CPUID family beside its synthetic ARK pin."""
    monkeypatch.setitem(
        snp_policy.TCB_LAYOUTS, SYNTHETIC_MODEL, snp_policy.TCB_LAYOUTS["Genoa"]
    )
    monkeypatch.setitem(
        snp_policy.PROCESSOR_MODEL_CPUID_FAMILIES, SYNTHETIC_MODEL, 0x19
    )


@pytest.fixture
def synthetic(monkeypatch):
    bundle = build_synthetic_snp_bundle()
    monkeypatch.setitem(
        snp_verify.ARK_PUBKEY_SHA384, SYNTHETIC_MODEL, bundle.ark_spki_sha384
    )
    return bundle


def _synthetic(bundle, crl_der):
    return offline.verify_snp_report_offline(
        bundle.report, bundle.aux, model=SYNTHETIC_MODEL, crl_der=crl_der, at=AT
    )


def test_a_synthetic_report_with_a_clean_crl_verifies(synthetic):
    for issuer in ("ask", "ark"):
        result = _synthetic(
            synthetic, build_synthetic_snp_crl(synthetic, issuer=issuer)
        )
        assert result.valid, (issuer, result.errors)
        assert result.revocation_status == {"amd_vcek": "good"}


@pytest.mark.parametrize(
    "issuer, serial, message",
    [
        ("ask", 3, "VCEK certificate is revoked"),
        ("ark", 2, "ASK certificate is revoked"),
    ],
)
def test_a_revoked_chain_fails(synthetic, issuer, serial, message):
    crl = build_synthetic_snp_crl(synthetic, issuer=issuer, revoked_serials=(serial,))
    result = _synthetic(synthetic, crl)
    assert not result.valid
    assert any(message in error for error in result.errors), result.errors


@pytest.mark.parametrize(
    "issuer, serial, message",
    [
        ("ask", 3, "VCEK certificate is revoked"),
        ("ark", 2, "ASK certificate is revoked"),
    ],
)
def test_a_listing_outranks_the_amd_crl_window(synthetic, issuer, serial, message):
    """An authenticated CRL that lists the chain revokes it even outside its window at ``at``;
    REVOCATION_NOT_CURRENT is only for a CRL that lists nothing."""
    signer = x509.load_pem_x509_certificate(
        synthetic.ask_pem if issuer == "ask" else synthetic.ark_pem
    )
    stale = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(signer.subject)
        .last_update(dt.datetime(2025, 1, 1, tzinfo=UTC))
        .next_update(dt.datetime(2025, 2, 1, tzinfo=UTC))
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(dt.datetime(2025, 1, 1, tzinfo=UTC))
            .build()
        )
        .sign(synthetic_issuer_key(), hashes.SHA384())
        .public_bytes(serialization.Encoding.DER)
    )
    result = _synthetic(synthetic, stale)
    assert not result.valid
    assert len(result.errors) == 1 and message in result.errors[0], result.errors
    assert result.revocation_status == {}


def test_a_crl_signed_by_another_key_is_not_authenticated(synthetic):
    foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    crl = build_synthetic_snp_crl(synthetic, issuer="ask", issuer_key=foreign)
    result = _synthetic(synthetic, crl)
    assert not result.valid
    assert any("not authenticated by the ARK/ASK" in error for error in result.errors)


def test_a_debug_guest_fails_before_its_crl_is_consulted(monkeypatch):
    bundle = build_synthetic_snp_bundle(report_fields={"policy": 0x30000 | (1 << 19)})
    monkeypatch.setitem(
        snp_verify.ARK_PUBKEY_SHA384, SYNTHETIC_MODEL, bundle.ark_spki_sha384
    )
    result = _synthetic(bundle, None)
    assert not result.valid
    assert result.errors == ["guest policy has DEBUG enabled (no confidentiality)"]
    assert result.revocation_status == {}


def _tampered(report: bytes) -> bytes:
    changed = bytearray(report)
    changed[0x50] ^= 0x01
    return bytes(changed)


@pytest.mark.parametrize(
    "case",
    [
        "clean",
        "debug",
        "other model",
        "tampered",
        "tcb mismatch",
        "revoked vcek",
        "revoked ask",
    ],
)
def test_the_offline_snp_checks_agree_with_the_online_verifier(monkeypatch, case):
    """The online verifier, its CRL served from its authenticated cache (no fetch), and the
    offline entry at the same instant reach the same verdict and the same error on synthetic
    evidence.
    """
    import asyncio

    fields = {
        "debug": {"policy": 0x30000 | (1 << 19)},
        "tcb mismatch": {
            "tcb": {"bootloader": 7, "tee": 0, "snp": 24, "microcode": 72}
        },
    }.get(case, {})
    bundle = build_synthetic_snp_bundle(report_fields=fields)
    monkeypatch.setitem(
        snp_verify.ARK_PUBKEY_SHA384, SYNTHETIC_MODEL, bundle.ark_spki_sha384
    )
    issuer, revoked = {"revoked vcek": ("ask", (3,)), "revoked ask": ("ark", (2,))}.get(
        case, ("ask", ())
    )
    crl_der = build_synthetic_snp_crl(bundle, issuer=issuer, revoked_serials=revoked)
    signer = x509.load_pem_x509_certificate(
        bundle.ask_pem if issuer == "ask" else bundle.ark_pem
    )
    monkeypatch.setitem(
        snp_verify._CRL_CACHE,
        SYNTHETIC_MODEL,
        snp_verify._cache_record(crl_der, x509.load_der_x509_crl(crl_der), signer),
    )
    report = _tampered(bundle.report) if case == "tampered" else bundle.report
    model = "Milan" if case == "other model" else SYNTHETIC_MODEL
    online = asyncio.run(
        snp_verify.verify_snp_report(
            parse_snp_report(report), model=model, cert_chain=bundle.aux
        )
    )
    offline_result = offline.verify_snp_report_offline(
        report, bundle.aux, model=model, crl_der=crl_der, at=dt.datetime.now(UTC)
    )
    assert (offline_result.valid, offline_result.errors) == (
        online.valid,
        online.errors,
    )
    assert offline_result.valid == (case == "clean")


# offline.verify_snp_report_offline repeats verify_snp_report's helper sequence by hand. The guard
# below ties the two together: every snp_verify helper the online verifier calls, and every helper
# its revocation step calls, must be called by the offline entry too, or be listed here with what
# stands in for it offline.
_ONLINE_ONLY_SNP_HELPERS = {
    "_build_vcek_url": "the AMD KDS VCEK fetch: offline, the caller supplies the chain",
    "_check_revocation": "the AMD KDS CRL fetch and cache: offline, the supplied CRL (the "
    "helpers it calls are checked one level down)",
    "_fetch_crl": "the AMD KDS CRL fetch",
    "_load_cached_crl": "the process CRL cache",
    "_cache_record": "the process CRL cache",
    # The online verifier also names the KDS product for its fetch URLs and keeps the verdict's
    # collateral; none of them is a check.
    "_kds_product": "the AMD KDS fetch URL's product: offline, the caller supplies the chain",
    "_der": "the kept collateral's DER encoding (no check)",
    "snp_collateral_document": "the kept collateral document (no check)",
    "snp_collateral_sha256_of": "the kept collateral's digest (no check)",
}
# Wall-clock checks and the offline checks that judge the same window at ``at``.
_OFFLINE_SNP_EQUIVALENTS = {
    "_check_cert_time_valid": "_snp_cert_valid_at",
    "_check_crl_freshness": "_amd_crl_not_current_at",
}


def _module_functions(module) -> dict:
    tree = ast.parse(Path(module.__file__).read_text())
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _calls(function, *, via: str) -> set:
    """Names called bare, plus ``<via>.<name>(...)`` calls."""
    names = set()
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            names.add(node.func.id)
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == via
        ):
            names.add(node.func.attr)
    return names


def _attributes_read(function, owner: str) -> set:
    return {
        node.attr
        for node in ast.walk(function)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == owner
    }


def test_the_offline_snp_entry_calls_every_check_of_the_online_verifier():
    online_functions = _module_functions(snp_verify)
    offline_functions = _module_functions(offline)

    def helpers(name):
        return _calls(online_functions[name], via="snp_verify") & set(online_functions)

    online = helpers("verify_snp_report") | helpers("_check_revocation")
    assert {
        "_pin_ark",
        "_verify_report_signature",
        "_check_tcb_binding",
        "_check_cert_time_valid",
        "_check_crl_freshness",
        "_reject_revoked_chain",
    } <= online, "the guard no longer sees verify_snp_report's checks"
    offline_entry = offline_functions["verify_snp_report_offline"]
    offline_calls = _calls(offline_entry, via="snp_verify")
    missing = sorted(
        helper
        for helper in online - set(_ONLINE_ONLY_SNP_HELPERS)
        if _OFFLINE_SNP_EQUIVALENTS.get(helper, helper) not in offline_calls
    )
    assert missing == [], (
        f"verify_snp_report calls {missing} but verify_snp_report_offline does not: mirror the "
        "check offline, or list it with its offline stand-in in this test"
    )
    assert set(_OFFLINE_SNP_EQUIVALENTS.values()) <= set(offline_functions)
    # Inline gates on the report (``report.debug_enabled``) are read offline too.
    assert _attributes_read(online_functions["verify_snp_report"], "report") <= (
        _attributes_read(offline_entry, "parsed")
    )


# --- the GCE vTPM -------------------------------------------------------------------------------


def _intermediate_der() -> bytes:
    return x509.load_pem_x509_certificate(
        (SNP / "gcp-ak-intermediate.pem").read_bytes()
    ).public_bytes(serialization.Encoding.DER)


def _root_named_crl(key):
    root = x509.load_pem_x509_certificate(gcp_vtpm.GCE_EK_AK_CA_ROOT_PEM)
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.subject)
        .last_update(AT - dt.timedelta(days=1))
        .next_update(AT + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


LEAF_CDP = "http://privateca-content-0.storage.googleapis.com/x/crl.crl"


def _issuer_and_leaf(*, leaf_is_ca=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic issuer")])
    issuer = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(AT - dt.timedelta(days=30))
        .not_valid_after(AT + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
        .issuer_name(name)
        .public_key(
            rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        )
        .serial_number(7)
        .not_valid_before(AT - dt.timedelta(days=30))
        .not_valid_after(AT + dt.timedelta(days=30))
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(LEAF_CDP)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=leaf_is_ca, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return key, issuer, leaf


def _crl(key, issuer, *, last, next_, revoked=(), extensions=()):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.subject)
        .last_update(last)
        .next_update(next_)
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    for serial in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(last)
            .build()
        )
    return builder.sign(key, hashes.SHA256())


def test_a_current_supplied_crl_establishes_revocation():
    key, issuer, leaf = _issuer_and_leaf()
    current = _crl(
        key, issuer, last=AT - dt.timedelta(hours=1), next_=AT + dt.timedelta(hours=1)
    )
    stale = _crl(
        key, issuer, last=AT - dt.timedelta(days=9), next_=AT - dt.timedelta(days=1)
    )
    assert offline._supplied_revocation(leaf, issuer, [current], "leaf", AT) == "good"
    assert (
        offline._supplied_revocation(leaf, issuer, [stale, current], "leaf", AT)
        == "good"
    )
    assert (
        offline._supplied_revocation(leaf, issuer, [stale], "leaf", AT)
        == offline.REVOCATION_NOT_CURRENT
    )
    assert (
        offline._supplied_revocation(leaf, issuer, [], "leaf", AT)
        == offline.REVOCATION_NOT_CHECKED
    )
    pem = current.public_bytes(serialization.Encoding.PEM)
    der = stale.public_bytes(serialization.Encoding.DER)
    assert [crl.last_update_utc for crl in offline._load_crls([pem, der])] == [
        current.last_update_utc,
        stale.last_update_utc,
    ]


def test_a_later_crl_listing_the_certificate_outranks_an_earlier_clean_one():
    key, issuer, leaf = _issuer_and_leaf()
    clean = _crl(
        key, issuer, last=AT - dt.timedelta(hours=1), next_=AT + dt.timedelta(hours=1)
    )
    listed = _crl(
        key,
        issuer,
        last=AT - dt.timedelta(hours=2),
        next_=AT + dt.timedelta(hours=2),
        revoked=(7,),
    )
    for crls in ([clean, listed], [listed, clean]):
        with pytest.raises(QuoteParseError, match="leaf certificate is revoked"):
            offline._supplied_revocation(leaf, issuer, crls, "leaf", AT)


def test_a_listed_certificate_is_revoked_even_by_a_stale_crl():
    key, issuer, leaf = _issuer_and_leaf()
    for next_update in (AT + dt.timedelta(hours=1), AT - dt.timedelta(hours=1)):
        listed = _crl(
            key, issuer, last=AT - dt.timedelta(days=2), next_=next_update, revoked=(7,)
        )
        with pytest.raises(QuoteParseError, match="leaf certificate is revoked"):
            offline._supplied_revocation(leaf, issuer, [listed], "leaf", AT)


def _scope(
    *,
    full_name=None,
    relative_name=None,
    user=False,
    ca=False,
    reasons=None,
    indirect=False,
    attribute=False,
):
    """An IssuingDistributionPoint (always critical, RFC 5280 section 5.2.5)."""
    return (
        x509.IssuingDistributionPoint(
            full_name=full_name,
            relative_name=relative_name,
            only_contains_user_certs=user,
            only_contains_ca_certs=ca,
            only_some_reasons=reasons,
            indirect_crl=indirect,
            only_contains_attribute_certs=attribute,
        ),
        True,
    )


OTHER_SHARD = "http://privateca-content-0.storage.googleapis.com/x/crl-shard-b.crl"
# A private-arc OID no CRL processor knows (the critical extension it cannot process).
_UNKNOWN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.9999.1")


@pytest.mark.parametrize(
    "extensions",
    [
        pytest.param([(x509.DeltaCRLIndicator(5), True)], id="delta crl"),
        pytest.param(
            [_scope(full_name=[x509.UniformResourceIdentifier(OTHER_SHARD)])],
            id="another distribution point",
        ),
        pytest.param([_scope(ca=True)], id="ca certificates only"),
        pytest.param([_scope(attribute=True)], id="attribute certificates only"),
        pytest.param(
            [_scope(reasons=frozenset({x509.ReasonFlags.key_compromise}))],
            id="some reasons only",
        ),
        pytest.param([_scope(indirect=True)], id="indirect"),
        pytest.param(
            [
                _scope(
                    relative_name=x509.RelativeDistinguishedName(
                        [x509.NameAttribute(NameOID.COMMON_NAME, "shard a")]
                    )
                )
            ],
            id="relative name",
        ),
        pytest.param(
            [(x509.UnrecognizedExtension(_UNKNOWN_OID, b"\x05\x00"), True)],
            id="unknown critical extension",
        ),
    ],
)
def test_a_crl_whose_scope_does_not_cover_the_certificate_is_not_consulted(extensions):
    """A current, issuer-signed CRL that lists nothing establishes nothing unless it is a complete
    CRL covering the certificate: the online path reads the CRL at the certificate's own
    distribution point, the offline one checks the CRL's scope against it (RFC 5280 6.3.3).
    """
    key, issuer, leaf = _issuer_and_leaf()
    window = {"last": AT - dt.timedelta(hours=1), "next_": AT + dt.timedelta(hours=1)}
    out_of_scope = _crl(key, issuer, extensions=extensions, **window)
    assert (
        offline._supplied_revocation(leaf, issuer, [out_of_scope], "leaf", AT)
        == offline.REVOCATION_NOT_CHECKED
    )
    # An out-of-scope CRL is not consulted at all, its listings included; a covering one is.
    listed = _crl(key, issuer, extensions=extensions, revoked=(7,), **window)
    assert (
        offline._supplied_revocation(leaf, issuer, [listed], "leaf", AT)
        == offline.REVOCATION_NOT_CHECKED
    )
    covering = _crl(key, issuer, **window)
    assert (
        offline._supplied_revocation(leaf, issuer, [out_of_scope, covering], "leaf", AT)
        == "good"
    )


def test_an_end_entity_scope_does_not_cover_a_ca_certificate():
    key, issuer, sub_ca = _issuer_and_leaf(leaf_is_ca=True)
    window = {"last": AT - dt.timedelta(hours=1), "next_": AT + dt.timedelta(hours=1)}
    users_only = _crl(key, issuer, extensions=[_scope(user=True)], **window)
    assert (
        offline._supplied_revocation(sub_ca, issuer, [users_only], "inter", AT)
        == offline.REVOCATION_NOT_CHECKED
    )
    cas_only = _crl(key, issuer, extensions=[_scope(ca=True)], **window)
    assert (
        offline._supplied_revocation(sub_ca, issuer, [cas_only], "inter", AT) == "good"
    )


@pytest.mark.parametrize(
    "extensions",
    [
        pytest.param(
            [_scope(full_name=[x509.UniformResourceIdentifier(LEAF_CDP)])],
            id="the certificate's distribution point",
        ),
        pytest.param(
            [
                _scope(
                    full_name=[
                        x509.UniformResourceIdentifier(OTHER_SHARD),
                        x509.UniformResourceIdentifier(LEAF_CDP),
                    ],
                    user=True,
                )
            ],
            id="one of several names, end entities only",
        ),
        pytest.param([_scope(user=True)], id="end entities, no name"),
        pytest.param([(x509.CRLNumber(9), False)], id="no distribution point"),
    ],
)
def test_a_crl_covering_the_certificate_is_consulted(extensions):
    key, issuer, leaf = _issuer_and_leaf()
    window = {"last": AT - dt.timedelta(hours=1), "next_": AT + dt.timedelta(hours=1)}
    clean = _crl(key, issuer, extensions=extensions, **window)
    assert offline._supplied_revocation(leaf, issuer, [clean], "leaf", AT) == "good"
    listed = _crl(key, issuer, extensions=extensions, revoked=(7,), **window)
    with pytest.raises(QuoteParseError, match="leaf certificate is revoked"):
        offline._supplied_revocation(leaf, issuer, [listed], "leaf", AT)


# --- Google's firmware endorsements -------------------------------------------------------------


def test_the_gce_root_asset_is_the_pinned_root():
    root = (GCE / "GCE-cc-tcb-root_1.crt").read_bytes()
    assert root == gce_endorsement.GCE_CC_TCB_ROOT_DER
    assert hashlib.sha256(root).hexdigest() == gce_endorsement.GCE_CC_TCB_ROOT_SHA256


def test_the_gce_assets_match_their_sums():
    lines = (GCE / "SHA256SUMS").read_text().splitlines()
    assert len(lines) == 6
    for line in lines:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((GCE / name).read_bytes()).hexdigest() == digest, name


@pytest.mark.parametrize("build", sorted(ENDORSEMENT_FILES))
def test_googles_endorsements_verify_offline(build):
    verified = gce_endorsement.verify_launch_endorsement(
        (GCE / ENDORSEMENT_FILES[build]).read_bytes(), now=AT
    )
    assert verified.uefi_sha384 == UEFI_SHA384[build]
    assert verified.snp is not None and verified.tdx is not None
    assert verified.snp.svn == verified.tdx.svn == 2
    assert verified.snp.family_id == gce_endorsement.GCE_UEFI_FAMILY_ID


def test_the_real_snp_reports_run_endorsed_google_firmware():
    """On SEV-SNP: each real report's MEASUREMENT is listed under its vCPU count (never key 1)
    by an endorsement verified to the GCE root."""
    for report, build, vcpus in (
        ("gcp-report.bin", "march", 4),
        ("gcp-report-20261003.bin", "june", 2),
    ):
        measurement = parse_snp_report((SNP / report).read_bytes()).measurement.lower()
        verified = gce_endorsement.verify_launch_endorsement(
            (GCE / ENDORSEMENT_FILES[build]).read_bytes(), now=AT
        )
        assert verified.snp.measurement(vcpus) == measurement, report
        assert verified.snp.measurement(1) != measurement
        others = [
            count for count, value in verified.snp.measurements if value == measurement
        ]
        assert others == [vcpus]


def test_an_endorsement_is_judged_at_the_callers_instant():
    blob = (GCE / ENDORSEMENT_FILES["march"]).read_bytes()
    with pytest.raises(gce_endorsement.GceEndorsementError, match="is not valid at"):
        gce_endorsement.verify_launch_endorsement(
            blob, now=dt.datetime(2031, 3, 4, tzinfo=UTC)
        )


def test_a_tampered_endorsement_fails():
    blob = bytearray((GCE / ENDORSEMENT_FILES["may"]).read_bytes())
    blob[-1] ^= 0x01  # the payload signature's last byte
    with pytest.raises(gce_endorsement.GceEndorsementError, match="does not verify"):
        gce_endorsement.verify_launch_endorsement(bytes(blob), now=AT)


# --- the firmware derivations -------------------------------------------------------------------


def test_gce_pcr0_reproduces_every_shared_vector():
    vectors = json.loads(RULES_VECTORS.read_text())["pcr0"]
    assert vectors["technologies"] == gce_firmware.GCE_PCR0_TECHNOLOGIES
    assert vectors["vectors"]
    for vector in vectors["vectors"]:
        assert (
            gce_firmware.gce_pcr0(vector["svn"], vector["technology"]) == vector["pcr0"]
        )


@pytest.mark.parametrize(
    "svn, technology",
    [
        (-1, "sev-snp"),
        (1 << 32, "sev-snp"),
        (True, "sev-snp"),
        ("2", "tdx"),
        (2, "SEV-SNP"),
    ],
)
def test_gce_pcr0_refuses_other_inputs(svn, technology):
    with pytest.raises(ValueError):
        gce_firmware.gce_pcr0(svn, technology)


@pytest.mark.parametrize("section", ["rtmr0", "rtmr0_updated_dbx"])
def test_evaluate_rtmr0_template_reproduces_every_shared_vector(section):
    block = json.loads(RULES_VECTORS.read_text())[section]
    assert block["vectors"]
    for vector in block["vectors"]:
        assert (
            gce_firmware.evaluate_rtmr0_template(
                block["template"], vector["cfv_sha384"]
            )
            == vector["rtmr0"]
        )


def test_the_cfv_is_the_sha384_of_the_tdvf_cfv_section():
    cfv = bytes(range(256)) * 32
    assert (
        gce_firmware.derive_cfv_sha384(synthetic_tdvf(cfv))
        == hashlib.sha384(cfv).hexdigest()
    )


@pytest.mark.parametrize(
    "message, mutate", TDVF_MUTATIONS, ids=[m for m, _ in TDVF_MUTATIONS]
)
def test_a_malformed_tdvf_layout_is_refused(message, mutate):
    with pytest.raises(gce_firmware.GceFirmwareError, match=message):
        gce_firmware.derive_cfv_sha384(mutate(synthetic_tdvf(b"\x01" * 0x2000)))
