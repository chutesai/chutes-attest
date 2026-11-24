"""A collateral fetch that fails without judging the quote is no verdict.

dcap-qvl 0.5.3 reports every ``get_collateral`` failure as a ``ValueError``: a refused connection,
its own 180 s timeout and an HTTP 503 as much as a quote it cannot parse. An unreachable
collateral service is no verdict (exit 2), never a failing ``intel_signature`` row, so
``tdx_verify.collateral_fetch_is_no_verdict`` sorts the library's texts: the ones that say nothing
about the quote are ``VerifierUnavailable``; the quote itself, the source's answer that it has no
TCB Info for the quote's platform, and every text it does not know stay decided.

The fetcher is a stub (``tdx_verify._fetch_collateral``) raising the library's own texts. The last
section checks those texts against the installed dcap-qvl 0.5.3 and a 127.0.0.1 service. The
library's timeout is not waited for there: after 180 s it reports the text of a refused
connection.
"""

import asyncio
import base64
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_attest import cli, tdx_policy, tdx_verify, verifier
from chutes_attest.manifest import MeasurementManifest
from chutes_attest.tdx_verify import (
    TdxQuoteRejected,
    VerifierUnavailable,
    collateral_fetch_is_no_verdict,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

REPO = Path(__file__).resolve().parents[2]
# Appended, never prepended, so no fixture module shadows a standard-library module.
if str(REPO / "tests" / "fixtures") not in sys.path:
    sys.path.append(str(REPO / "tests" / "fixtures"))
from tdx_synthetic import EXPECTED, SYNTHETIC_TDX_V4_QUOTE  # noqa: E402

NOW = int(datetime(2026, 7, 10, tzinfo=timezone.utc).timestamp())
OUTER = "Failed to get collateral: "
PCS = "https://api.trustedservices.intel.com"
PCKCRL = f"{PCS}/sgx/certification/v4/pckcrl?ca=platform&encoding=der"
TCB = f"{PCS}/tdx/certification/v4/tcb?fmspc=90C06F000000"
QE = f"{PCS}/tdx/certification/v4/qe/identity?update=standard"
ROOT_CRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
PCKCERT = f"{PCS}/sgx/certification/v4/pckcert?qeid=00&encrypted_ppid=00&cpusvn=00"

# The library's texts that say nothing about the quote.
NO_VERDICT = {
    "http-client": "Failed to build HTTP client: builder error",
    "refused-or-timed-out": f"{OUTER}error sending request for url ({PCKCRL})",
    "tcb-refused-or-timed-out": f"{OUTER}error sending request for url ({TCB})",
    "body-truncated": f"{OUTER}error decoding response body",
    "body-failed": f"{OUTER}request or response body error",
    "redirect-loop": f"{OUTER}error following redirect for url ({PCKCRL})",
    "source-url": f"{OUTER}builder error",
    "source-url-scheme": f"{OUTER}builder error for url (ftp://pccs.example/x)",
    **{
        f"pckcrl-{status}": f"{OUTER}Failed to fetch {PCKCRL}: HTTP {status}"
        for status in (429, 500, 502, 503, 504, 599, 404, 403)
    },
    **{
        f"tcb-{status}": f"{OUTER}Failed to fetch {TCB}: HTTP {status}"
        for status in (429, 500, 503)
    },
    **{
        f"qe-identity-{status}": f"{OUTER}Failed to fetch {QE}: HTTP {status}"
        for status in (403, 404, 503)
    },
    **{
        f"root-crl-{status}": f"{OUTER}Failed to fetch {ROOT_CRL}: HTTP {status}"
        for status in (404, 503)
    },
    "header-not-ascii": f"{OUTER}Header sgx-pck-crl-issuer-chain has non-ASCII value: "
    "failed to convert header to a str",
    **{
        f"answer: {text}": OUTER + text
        for text in (
            "Missing SGX-PCK-CRL-Issuer-Chain",
            "Missing TCB-Info-Issuer-Chain",
            "Missing SGX-TCB-Info-Issuer-Chain",
            "Missing SGX-Enclave-Identity-Issuer-Chain",
            "TCB Info response body is not valid UTF-8",
            "TCB Info should be valid JSON",
            "TCB Info signature must be valid hex",
            "QE Identity response body is not valid UTF-8",
            "QE Identity should be valid JSON",
            "QE Identity signature must be valid hex",
            "Failed to convert hex-encoded CRL to string",
            "Failed to decode hex-encoded root CA CRL",
            "No certificate found in QE identity issuer chain",
            "Failed to extract certificates from QE identity issuer chain",
            "Failed to parse certificate",
            "Failed to parse CRL Distribution Points",
            "Could not find CRL distribution point in root certificate",
        )
    },
}
# The texts that judge the quote, and texts the classifier does not know.
DECIDED = {
    "quote-does-not-parse": f"{OUTER}Failed to parse quote",
    "no-pck-chain": f"{OUTER}Failed to get PCK certificate chain",
    "pck-leaf-undecodable": f"{OUTER}Failed to decode certificate",
    "pck-leaf-without-fmspc": f"{OUTER}Intel extension not found",
    "pck-chain-empty": f"{OUTER}Empty certificate chain",
    **{
        f"tcb-{status}": f"{OUTER}Failed to fetch {TCB}: HTTP {status}"
        for status in (404, 400, 403, 410, 301)
    },
    "pckcert-404": f"{OUTER}Failed to fetch {PCKCERT}: HTTP 404",
    "unknown-text": f"{OUTER}a text this library version never wrote",
    "status-with-a-tail": f"{OUTER}Failed to fetch {PCKCRL}: HTTP 503 (tcb)",
    "transport-text-inside-another": f"{OUTER}Failed to parse quote: error sending "
    f"request for url ({PCKCRL})",
    "transport-text-without-the-fetch-prefix": f"error sending request for url ({PCKCRL})",
    "status-without-the-fetch-prefix": f"Failed to fetch {PCKCRL}: HTTP 503",
    "empty": "",
}


@pytest.mark.parametrize("label", sorted(NO_VERDICT))
def test_a_fetch_failure_that_says_nothing_about_the_quote_is_no_verdict(label):
    assert collateral_fetch_is_no_verdict(NO_VERDICT[label]) is True


@pytest.mark.parametrize("label", sorted(DECIDED))
def test_a_fetch_failure_that_judges_the_quote_or_is_unknown_stays_decided(label):
    assert collateral_fetch_is_no_verdict(DECIDED[label]) is False


# --- verify_tdx_quote_bytes over a stub fetcher --------------------------------------------------


def _stub_fetcher(monkeypatch, failure):
    """The pinned library (a stand-in that records whether it was asked to verify) and a
    collateral fetcher that raises ``failure``."""
    reached = []
    library = SimpleNamespace(
        __version__=tdx_policy.DCAP_QVL_AUDITED_VERSION,
        verify_with_root_ca=lambda *args: reached.append(args),
    )

    async def fetch(raw, source):
        raise failure

    monkeypatch.delenv(tdx_verify.COLLATERAL_SOURCE_ENV, raising=False)
    monkeypatch.setattr(tdx_verify, "_library", lambda: library)
    monkeypatch.setattr(tdx_verify, "_fetch_collateral", fetch)
    return reached


def _verify():
    return asyncio.run(
        tdx_verify.verify_tdx_quote_bytes(SYNTHETIC_TDX_V4_QUOTE, now=NOW)
    )


@pytest.mark.parametrize("label", sorted(NO_VERDICT))
def test_the_verifier_gives_no_verdict_when_the_fetch_did_not_judge_the_quote(
    monkeypatch, label
):
    failure = ValueError(NO_VERDICT[label])
    reached = _stub_fetcher(monkeypatch, failure)
    with pytest.raises(VerifierUnavailable) as raised:
        _verify()
    assert str(raised.value) == (
        f"TDX collateral from intel-pcs is unavailable: {NO_VERDICT[label]}"
    )
    assert raised.value.__cause__ is failure
    assert not isinstance(raised.value, ValueError)
    assert reached == []


@pytest.mark.parametrize("label", sorted(DECIDED))
def test_the_verifier_rejects_when_the_fetch_judged_the_quote(monkeypatch, label):
    failure = ValueError(DECIDED[label])
    reached = _stub_fetcher(monkeypatch, failure)
    with pytest.raises(TdxQuoteRejected) as raised:
        _verify()
    assert str(raised.value) == (
        f"TDX quote/collateral request is invalid: {DECIDED[label]}"
    )
    assert raised.value.__cause__ is failure
    assert reached == []


@pytest.mark.parametrize(
    "failure",
    [
        TimeoutError("timed out"),
        ConnectionRefusedError(111, "Connection refused"),
        RuntimeError("the fetch runtime stopped"),
    ],
    ids=lambda failure: type(failure).__name__,
)
def test_a_fetcher_error_of_any_other_type_is_no_verdict(monkeypatch, failure):
    reached = _stub_fetcher(monkeypatch, failure)
    with pytest.raises(VerifierUnavailable, match="from intel-pcs is unavailable"):
        _verify()
    assert reached == []


def test_a_fetchers_own_no_verdict_passes_through(monkeypatch):
    failure = VerifierUnavailable("dcap-qvl 0.5.3 is required")
    _stub_fetcher(monkeypatch, failure)
    with pytest.raises(VerifierUnavailable) as raised:
        _verify()
    assert raised.value is failure


# --- the manifest path and the CLI's exit statuses -----------------------------------------------


def _leaf_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attested-td")])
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


def _td_up_to_the_fetch(monkeypatch, failure):
    """A TD that answers with a leaf certificate and a quote; the collateral fetch then raises
    ``failure``."""
    der = _leaf_der()
    monkeypatch.setattr(
        verifier, "_fetch_leaf_cert_der", lambda host, port, timeout: der
    )

    async def fetch_quote(host, port, nonce, cert_pem, timeout):
        return base64.b64encode(SYNTHETIC_TDX_V4_QUOTE).decode()

    monkeypatch.setattr(verifier, "_fetch_quote_b64", fetch_quote)
    return _stub_fetcher(monkeypatch, failure)


def _manifest():
    return MeasurementManifest.model_validate(
        {
            "image": "fixture",
            "image_version": "1",
            "provider": "bare-metal",
            "tee_type": "tdx",
            "measurements": {
                key: EXPECTED[key]
                for key in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
            },
        }
    )


def _run_v1():
    return asyncio.run(
        verifier.verify_instance("td.example", manifest=_manifest(), nonce="c" * 64)
    )


def _plain(output):
    """CLI output with rich's box-drawing characters removed and whitespace collapsed."""
    return " ".join(
        "".join(" " if "─" <= char <= "╿" else char for char in output).split()
    )


@pytest.mark.parametrize(
    "label", ["refused-or-timed-out", "pckcrl-503", "tcb-429", "body-truncated"]
)
def test_the_manifest_path_has_no_verdict_for_a_collateral_outage(monkeypatch, label):
    """``verify_instance`` raises (never a failing ``intel_signature`` row) and the CLI exits 2,
    "verification could not complete", as the README states."""
    _td_up_to_the_fetch(monkeypatch, ValueError(NO_VERDICT[label]))
    with pytest.raises(VerifierUnavailable, match="from intel-pcs is unavailable"):
        _run_v1()
    invocation = CliRunner().invoke(cli.app, ["verify", "--host", "td.example"])
    output = _plain(invocation.output)
    assert invocation.exit_code == 2, invocation.output
    assert "verification could not complete" in output
    assert "TDX collateral from intel-pcs is unavailable" in output
    assert "NOT VERIFIED" not in output


@pytest.mark.parametrize("label", ["tcb-404", "quote-does-not-parse", "unknown-text"])
def test_the_manifest_path_rejects_when_the_fetch_judged_the_quote(monkeypatch, label):
    """A decided refusal: the failing ``intel_signature`` row, NOT VERIFIED, exit 1."""
    _td_up_to_the_fetch(monkeypatch, ValueError(DECIDED[label]))
    result = _run_v1()
    row = result.check("intel_signature")
    assert row.passed is False and result.passed is False
    assert row.detail == f"TDX quote/collateral request is invalid: {DECIDED[label]}"
    invocation = CliRunner().invoke(cli.app, ["verify", "--host", "td.example"])
    output = _plain(invocation.output)
    assert invocation.exit_code == 1, invocation.output
    assert "NOT VERIFIED" in output
    assert "verification could not complete" not in output


@pytest.mark.parametrize(
    ("failure", "raised"),
    [
        (NO_VERDICT["pckcrl-503"], VerifierUnavailable),
        (DECIDED["tcb-404"], TdxQuoteRejected),
    ],
    ids=["outage", "no-such-platform"],
)
def test_the_receipt_paths_hardware_checks_raise_in_both_classes(
    monkeypatch, failure, raised
):
    """Receipt mode has no no-verdict state: ``verify_runtime_bundle`` turns whatever
    ``hardware_checks`` raises into the failing ``runtime_evidence`` row, so neither class is
    ever a pass there."""
    from chutes_attest import runtime_verifier

    _stub_fetcher(monkeypatch, ValueError(failure))
    bundle = SimpleNamespace(
        quote=base64.b64encode(SYNTHETIC_TDX_V4_QUOTE).decode(),
        tee_type="tdx",
        provider="bare-metal",
        event_log=None,
        statement=SimpleNamespace(
            binding=SimpleNamespace(report_data_nonce="ab" * 32),
            keys=SimpleNamespace(agent_spki_sha256="cd" * 32),
        ),
    )
    with pytest.raises(raised):
        asyncio.run(runtime_verifier.hardware_checks(bundle, _manifest(), now=NOW))


# --- the texts are the installed library's -------------------------------------------------------

LOOPBACK = "http://127.0.0.1:<port>"
LOOPBACK_PCKCRL = f"{LOOPBACK}/sgx/certification/v4/pckcrl?ca=platform&encoding=der"
LOOPBACK_TCB = f"{LOOPBACK}/tdx/certification/v4/tcb?fmspc=90C06F000000"
REAL_QUOTE = REPO / "tests" / "assets" / "quote.bin"
PCKCRL_SERVED = ("pckcrl", 200, (("SGX-PCK-CRL-Issuer-Chain", "chain"),))
# label: (quote bytes kept, the service's answers by path fragment (None: nothing listens),
# the verifier's class, the library's text)
LIBRARY_CASES = {
    "nothing-listens": (
        None,
        None,
        VerifierUnavailable,
        f"{OUTER}error sending request for url ({LOOPBACK_PCKCRL})",
    ),
    "pckcrl-503": (
        None,
        (("pckcrl", 503, ()),),
        VerifierUnavailable,
        f"{OUTER}Failed to fetch {LOOPBACK_PCKCRL}: HTTP 503",
    ),
    "pckcrl-404": (
        None,
        (("pckcrl", 404, ()),),
        VerifierUnavailable,
        f"{OUTER}Failed to fetch {LOOPBACK_PCKCRL}: HTTP 404",
    ),
    "pckcrl-without-its-issuer-chain": (
        None,
        (("pckcrl", 200, ()),),
        VerifierUnavailable,
        f"{OUTER}Missing SGX-PCK-CRL-Issuer-Chain",
    ),
    "tcb-503": (
        None,
        (PCKCRL_SERVED, ("tcb", 503, ())),
        VerifierUnavailable,
        f"{OUTER}Failed to fetch {LOOPBACK_TCB}: HTTP 503",
    ),
    "tcb-404-no-such-platform": (
        None,
        (PCKCRL_SERVED, ("tcb", 404, ())),
        TdxQuoteRejected,
        f"{OUTER}Failed to fetch {LOOPBACK_TCB}: HTTP 404",
    ),
    "truncated-quote": (
        -100,
        (),
        TdxQuoteRejected,
        f"{OUTER}Failed to parse quote",
    ),
}


async def _verify_against_loopback(monkeypatch, dcap_qvl, raw, answers):
    """``verify_tdx_quote_bytes`` with the installed library fetching from a loopback service:
    the verifier's exception class and the library's text behind it (the port masked).
    """

    async def answer(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            path = request.split(b" ", 2)[1].decode("ascii")
            status, headers = next(
                (
                    (status, headers)
                    for fragment, status, headers in answers
                    if fragment in path
                ),
                (500, ()),
            )
            lines = [
                f"HTTP/1.1 {status} stub",
                "Content-Length: 0",
                "Connection: close",
                *(f"{name}: {value}" for name, value in headers),
            ]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    if answers is None:
        server.close()
        await server.wait_closed()

    async def fetch(quote, source):
        return await dcap_qvl.get_collateral(f"http://127.0.0.1:{port}", quote)

    monkeypatch.setattr(tdx_verify, "_fetch_collateral", fetch)
    try:
        # Bounded: a stub that stopped answering would otherwise hold the library for 180 s.
        await asyncio.wait_for(tdx_verify.verify_tdx_quote_bytes(raw, now=NOW), 30)
    except (VerifierUnavailable, TdxQuoteRejected) as exc:
        text = str(exc.__cause__).replace(f"127.0.0.1:{port}", "127.0.0.1:<port>")
        return type(exc), text
    finally:
        server.close()
        await server.wait_closed()
    raise AssertionError("the loopback service cannot have served collateral")


@pytest.mark.parametrize("label", sorted(LIBRARY_CASES))
def test_the_installed_library_writes_these_texts(monkeypatch, label):
    dcap_qvl = pytest.importorskip("dcap_qvl")
    assert dcap_qvl.__version__ == tdx_policy.DCAP_QVL_AUDITED_VERSION
    # The library builds its HTTP client from the environment at every fetch.
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", tdx_verify.COLLATERAL_SOURCE_ENV):
        monkeypatch.delenv(name, raising=False)
    kept, answers, outcome, text = LIBRARY_CASES[label]
    raw = REAL_QUOTE.read_bytes()[:kept]
    observed = asyncio.run(
        _verify_against_loopback(monkeypatch, dcap_qvl, raw, answers)
    )
    assert observed == (outcome, text)
    assert collateral_fetch_is_no_verdict(text) is (outcome is VerifierUnavailable)
