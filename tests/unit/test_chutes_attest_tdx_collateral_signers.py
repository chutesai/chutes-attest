"""The signers of the TDX collateral are pinned.

dcap-qvl 0.5.3 checks the signer of TCB Info and of QE Identity with the chain helper it uses for
the PCK leaf: any end-entity certificate under the Intel SGX Root CA passes, a platform's own PCK
certificate included, so the holder of one PCK key could write the TCB levels its quote is judged
by. ``tdx_verify.check_collateral_signers`` runs before the only call that hands collateral to
dcap-qvl (``_decide``: the online, offline and kept-collateral paths) and requires each issuer
chain to be exactly Intel's TCB Signing certificate, issued directly by the pinned root, then that
root. Any other signer is ``TdxQuoteRejected``, a refusal.

The chains are synthetic, under a throwaway root pinned the way the SNP tests pin a synthetic ARK
(``tdx_collateral_signer_testkit``); the real Intel chains are covered by
``test_chutes_attest_offline.py``. dcap-qvl is a stand-in that records whether it was reached.
"""

import asyncio
import base64
import json
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from chutes_attest import offline, tdx_policy, tdx_verify
from chutes_attest.tdx_verify import TdxQuoteRejected, check_collateral_signers
from cryptography import x509

from tests.unit import tdx_collateral_signer_testkit as kit

NOW = int(datetime(2026, 7, 10, tzinfo=timezone.utc).timestamp())
REFUSAL = "is not signed by Intel's TCB Signing certificate"
# Fresh at NOW under tdx_policy.check_collateral_freshness.
FRESH = json.dumps({"tcbEvaluationDataNumber": 19, "issueDate": "2026-07-02T00:00:00Z"})
VERIFIED = {
    "status": "UpToDate",
    "advisory_ids": [],
    "report": {
        "TD10": {
            "mr_td": "a" * 96,
            "rt_mr0": "b" * 96,
            "rt_mr1": "c" * 96,
            "rt_mr2": "d" * 96,
            "rt_mr3": "e" * 96,
            "report_data": "f" * 128,
            "td_attributes": "0000001000000000",
        }
    },
}


@pytest.fixture
def pki(monkeypatch):
    return kit.pin(monkeypatch, kit.pki())


def _collateral(pki, **chains):
    """A collateral double whose two issuer chains are genuine unless ``chains`` says otherwise."""
    return SimpleNamespace(
        tcb_info=FRESH,
        qe_identity=FRESH,
        **{name: chains.get(name, pki.signer_chain) for name in kit.ISSUER_CHAINS},
    )


def _pem_block(body: str) -> str:
    """One ``CERTIFICATE`` block around the base64 ``body`` as it is given."""
    lines = [body[at : at + 64] for at in range(0, len(body), 64)]
    return "\n".join(
        ["-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----", ""]
    )


def _wrong_signers(pki):
    """Chains that end in the pinned root, or claim to, but are not its TCB Signing certificate."""
    forged_key = kit.new_key()
    ecdsa_with_sha256 = bytes.fromhex("06082a8648ce3d040302")
    unknown_algorithm = kit.der(pki.tcb_signing).replace(
        ecdsa_with_sha256, ecdsa_with_sha256[:-1] + b"\x09"
    )
    other_root_key = kit.new_key()
    other_root = kit.certificate(
        kit.ROOT_CN, other_root_key, kit.name(kit.ROOT_CN), other_root_key, ca=True
    )
    return {
        # What the holder of a platform's PCK key can present: that platform's PCK chain.
        "pck-chain": pki.pck_chain,
        "pck-leaf-and-root": kit.pem(pki.pck, pki.root),
        # Another kind of certificate the root itself issued.
        "pck-certificate-under-the-root": kit.pem(
            pki.issue(kit.PCK_CERTIFICATE_CN, kit.new_key()), pki.root
        ),
        "pck-platform-ca": kit.pem(pki.pck_ca, pki.root),
        # The right name, not issued by the root: by the PCK CA, by a PCK key that names the
        # root as its issuer, or by a root of the same name and another key.
        "named-tcb-signing-by-the-pck-ca": kit.pem(
            kit.certificate(
                kit.TCB_SIGNING_CN,
                forged_key,
                pki.pck_ca.subject,
                pki.pck_ca_key,
                ca=False,
            ),
            pki.root,
        ),
        "named-tcb-signing-by-a-pck-key": kit.pem(
            kit.certificate(
                kit.TCB_SIGNING_CN, forged_key, pki.root.subject, pki.pck_key, ca=False
            ),
            pki.root,
        ),
        "another-root-of-the-same-name": kit.pem(
            kit.certificate(
                kit.TCB_SIGNING_CN,
                forged_key,
                other_root.subject,
                other_root_key,
                ca=False,
            ),
            other_root,
        ),
        # The genuine certificate naming a signature algorithm nothing can verify.
        "an-unknown-signature-algorithm": _pem_block(
            base64.b64encode(unknown_algorithm).decode()
        )
        + kit.pem(pki.root),
        # The genuine certificate relabelled as X.509 v2, a version cryptography does not load.
        "a-version-2-certificate": _pem_block(
            base64.b64encode(
                kit.der(pki.tcb_signing).replace(
                    bytes.fromhex("a003020102"), bytes.fromhex("a003020101"), 1
                )
            ).decode()
        )
        + kit.pem(pki.root),
        # The genuine certificates in any shape but leaf-then-root.
        "leaf-alone": kit.pem(pki.tcb_signing),
        "root-alone": kit.pem(pki.root),
        "root-first": kit.pem(pki.root, pki.tcb_signing),
        "a-third-certificate": kit.pem(pki.tcb_signing, pki.root, pki.root),
        "the-leaf-twice": kit.pem(pki.tcb_signing, pki.tcb_signing),
    }


WRONG_SIGNERS = sorted(_wrong_signers(kit.pki()))


def test_the_genuine_shape_passes(pki):
    check_collateral_signers(_collateral(pki), NOW)
    # As a PCCS may serve it: CRLF line ends, blank lines around and between the certificates.
    spaced = "\n" + pki.signer_chain.replace("\n", "\r\n").replace(
        "-----END CERTIFICATE-----\r\n", "-----END CERTIFICATE-----\r\n\r\n"
    )
    check_collateral_signers(
        _collateral(pki, tcb_info_issuer_chain=spaced, qe_identity_issuer_chain=spaced),
        NOW,
    )


@pytest.mark.parametrize("attribute", kit.ISSUER_CHAINS)
@pytest.mark.parametrize("signer", WRONG_SIGNERS)
def test_any_other_signer_under_the_root_is_refused(pki, attribute, signer):
    chain = _wrong_signers(pki)[signer]
    document = {"tcb_info_issuer_chain": "TCB Info"}.get(attribute, "QE Identity")
    with pytest.raises(TdxQuoteRejected, match=f"{document} {REFUSAL}"):
        check_collateral_signers(_collateral(pki, **{attribute: chain}), NOW)


def test_the_reason_names_what_was_wrong(pki):
    wrong = _wrong_signers(pki)
    for signer, reason in {
        "pck-chain": "not exactly two PEM certificates",
        "pck-platform-ca": "its signer is ['Intel SGX PCK Platform CA']",
        "pck-certificate-under-the-root": "its signer is ['Intel SGX PCK Certificate']",
        "named-tcb-signing-by-a-pck-key": "does not verify under the pinned root",
        "another-root-of-the-same-name": "does not end in the pinned Intel SGX Root CA",
    }.items():
        with pytest.raises(TdxQuoteRejected) as refused:
            check_collateral_signers(
                _collateral(pki, tcb_info_issuer_chain=wrong[signer]), NOW
            )
        assert reason in str(refused.value), signer


def test_the_signer_and_the_root_are_judged_at_the_given_time(monkeypatch, pki):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2026, 12, 31, tzinfo=timezone.utc)
    leaf = pki.issue(kit.TCB_SIGNING_CN, kit.new_key(), not_before=start, not_after=end)
    chain = kit.pem(leaf, pki.root)
    collateral = _collateral(
        pki, tcb_info_issuer_chain=chain, qe_identity_issuer_chain=chain
    )
    for instant in (start, end):
        check_collateral_signers(collateral, int(instant.timestamp()))
    for instant in (start.replace(year=2025, month=12, day=31), end.replace(year=2027)):
        with pytest.raises(TdxQuoteRejected, match="not valid at the judged time"):
            check_collateral_signers(collateral, int(instant.timestamp()))
    # The pinned root's own validity counts as well.
    short = kit.SignerPki()
    short.root = kit.certificate(
        kit.ROOT_CN,
        short.root_key,
        kit.name(kit.ROOT_CN),
        short.root_key,
        ca=True,
        not_before=start,
        not_after=end,
    )
    kit.pin(monkeypatch, short)
    check_collateral_signers(_collateral(short), NOW)
    with pytest.raises(TdxQuoteRejected, match="not valid at the judged time"):
        check_collateral_signers(
            _collateral(short), int(end.replace(year=2027).timestamp())
        )


def _respelled_leaf(pki):
    """A TCB Signing certificate and its PEM with the base64 respelled: the unused bits of the
    last character set, which a lenient decoder reads as the same DER."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    while True:
        leaf = pki.issue(kit.TCB_SIGNING_CN, kit.new_key())
        body = base64.b64encode(kit.der(leaf)).decode()
        if body.endswith("="):
            break
    padding = len(body) - len(body.rstrip("="))
    last = body[-padding - 1]
    respelled = (
        body[: -padding - 1] + alphabet[alphabet.index(last) + 1] + "=" * padding
    )
    assert respelled != body and base64.b64decode(respelled) == kit.der(leaf)
    return leaf, _pem_block(respelled)


def test_a_chain_is_exactly_two_certificate_blocks(pki):
    """dcap-qvl reads every PEM block of a chain, whatever its label, and signs with the first;
    ``cryptography``'s loader skips blocks that are not ``CERTIFICATE``. A chain that hides the
    PCK chain in front of the genuine one under another label is the genuine chain to that
    loader and a PCK signer to dcap-qvl, so the text itself must be the two certificates.
    """
    hidden = (
        pki.pck_chain.replace("BEGIN CERTIFICATE", "BEGIN PCK").replace(
            "END CERTIFICATE", "END PCK"
        )
        + pki.signer_chain
    )
    seen = x509.load_pem_x509_certificates(hidden.encode())
    assert [kit.der(value) for value in seen] == [
        kit.der(pki.tcb_signing),
        kit.der(pki.root),
    ]
    leaf, respelled = _respelled_leaf(pki)
    check_collateral_signers(
        _collateral(pki, tcb_info_issuer_chain=kit.pem(leaf, pki.root)), NOW
    )
    for chain in (
        hidden,
        pki.signer_chain.replace("BEGIN CERTIFICATE", "BEGIN TRUSTED CERTIFICATE", 1),
        respelled + kit.pem(pki.root),
        pki.signer_chain + "trailing data",
        "leading data\n" + pki.signer_chain,
        pki.signer_chain.replace("\n", "\n\u00a0", 1),
        pki.signer_chain.encode(),
        "",
        None,
        42,
    ):
        with pytest.raises(TdxQuoteRejected, match=REFUSAL):
            check_collateral_signers(_collateral(pki, tcb_info_issuer_chain=chain), NOW)
    # A collateral that names no chain at all.
    with pytest.raises(TdxQuoteRejected, match=f"TCB Info {REFUSAL}"):
        check_collateral_signers(
            SimpleNamespace(tcb_info=FRESH, qe_identity=FRESH), NOW
        )


# --- every path refuses before dcap-qvl is handed the collateral ------------------------------


def _dcap_stand_in(monkeypatch, collateral):
    """A dcap-qvl 0.5.3 stand-in that serves ``collateral`` and records each verification."""
    verified = []

    async def fetch(*_args):
        return collateral

    def verify_with_root_ca(_raw, value, root, now):
        verified.append((value, root, now))
        return SimpleNamespace(to_json=lambda: json.dumps(VERIFIED))

    monkeypatch.setitem(
        sys.modules,
        "dcap_qvl",
        SimpleNamespace(
            __version__=tdx_policy.DCAP_QVL_AUDITED_VERSION,
            PHALA_PCCS_URL="https://pccs.invalid",
            get_collateral=fetch,
            get_collateral_from_pcs=fetch,
            QuoteCollateralV3=SimpleNamespace(from_json=lambda _text: collateral),
            verify_with_root_ca=verify_with_root_ca,
        ),
    )
    monkeypatch.delenv(tdx_verify.COLLATERAL_SOURCE_ENV, raising=False)
    return verified


PATHS = {
    "online": lambda: asyncio.run(tdx_verify.verify_tdx_quote_bytes(b"quote", now=NOW)),
    "offline": lambda: offline.verify_tdx_quote_offline(b"quote", "{}", now=NOW),
    "kept": lambda: tdx_verify.verify_tdx_quote_with_collateral(
        b"quote", "{}", now=NOW
    ),
}


@pytest.mark.parametrize("path", sorted(PATHS))
def test_collateral_with_the_genuine_signers_reaches_dcap_qvl(monkeypatch, pki, path):
    collateral = _collateral(pki)
    verified = _dcap_stand_in(monkeypatch, collateral)
    verdict = PATHS[path]()
    assert verdict.passed
    # The library is handed the collateral that was checked and the root it was checked under.
    assert verified == [(collateral, pki.root_der, NOW)]


@pytest.mark.parametrize("path", sorted(PATHS))
@pytest.mark.parametrize("attribute", kit.ISSUER_CHAINS)
def test_collateral_signed_by_a_pck_certificate_never_reaches_dcap_qvl(
    monkeypatch, pki, path, attribute
):
    verified = _dcap_stand_in(
        monkeypatch, _collateral(pki, **{attribute: pki.pck_chain})
    )
    with pytest.raises(TdxQuoteRejected, match=REFUSAL):
        PATHS[path]()
    assert verified == []


@pytest.mark.parametrize("path", sorted(PATHS))
def test_collateral_under_another_root_never_reaches_dcap_qvl(monkeypatch, pki, path):
    """The genuine shape under a root that is not the pinned one."""
    verified = _dcap_stand_in(monkeypatch, _collateral(kit.SignerPki()))
    with pytest.raises(TdxQuoteRejected, match="pinned Intel SGX Root CA"):
        PATHS[path]()
    assert verified == []
