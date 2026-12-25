"""The inference-evidence checks and the per-instance verdict.

An E2E client encrypts only to an instance whose checks all pass. Each check reads recorded
bytes and nothing else: the evidence document, the nonce it was requested with, the instance's
listed key, Intel's DCAP collateral, the measurement list, NVIDIA's answer and key set, and the
time of each.

| Check | Rule |
|---|---|
| I1 listing | the listed key is the canonical base64 of a 1,184-byte ML-KEM-768 public key; evidence naming an instance names this one; evidence from the chute-wide route was asked for this ``chute_id`` and names this instance |
| I2 nonce | the evidence was requested with the caller's own nonce (64 lowercase hex) |
| I3 hardware | a TDX quote (v4, or v5 with a TD 1.0 report) that Intel DCAP verifies over the collateral at the evidence instant, to the pinned Intel root, under this package's TDX policy (``offline.verify_tdx_quote_offline``: collateral freshness and signers, TCB status, advisories, TD attributes, DEBUG clear); the fields DCAP authenticated (MRTD, RTMR0-3, REPORTDATA, TD attributes) equal the parsed ones |
| I6 measurement | MRTD and RTMR0-3 equal a row of the measurement list (``measurements``); the first matching row is the instance's |
| I4 key binding | REPORTDATA[0:32] in the layout of the matched row's VM image (``report_data``): ``n = sha256(nonce + e2e_pubkey)`` before 1.6.0; from 1.6.0 the bound value over ``n``, the workload and the GPU and NVSwitch evidence texts, with exactly the row's ``nvswitch_count`` NVSwitch entries |
| I5 responder | REPORTDATA[32:64] = sha256(DER SPKI(certificate)); the certificate's key is RSA and its RSA-PKCS1v15-SHA256 signature over ``attested_body`` verifies; the signed body names the caller's nonce and carries the same quote and GPU evidence as the outer fields, and, when it carries them, the same GPU and NVSwitch evidence texts and workload, so every other check reads what was signed |
| I7 GPU | ``1 <= n <= row.gpu_count`` GPU entries; each entry's architecture is one of the row's ``expected_gpus`` families (``ARCHITECTURE_GPUS``), all one architecture; each GPU is of the model of one of the row's GPU types (``nras.gpu_model_refusal``: its identity certificate's chip and, from Blackwell on, its report's ``CHIP_INFO``); each report's SPDM request carries ``n``; NVIDIA's answer to the recorded request (exactly these GPU reports under ``n``) verifies under the recorded key set and passes the appraisal and the rule for the architecture with the row's ``gpu_count`` (``nras.appraise``) |
| P8 workload | for a bound quote (row version >= 1.6.0): the signed workload names the requested ``chute_id`` and the listed ``config_id``; its image digest is 32 bytes (``sha256:``); when an image-digest list is given, the digest is the one listed for the chute's listed version. For an unbound quote the result is ``not_applicable`` (the quote binds no workload), or ``fail`` when the caller requires workload binding |

Each check is ``pass``, ``fail`` (a decided negative), ``unproven`` (no decision: no collateral,
no measurement list, no NVIDIA answer or key set, a verifier that could not judge) or
``not_applicable``: P8 for a quote that binds no workload, and I7 when the caller turns the GPU
check off. ``verify_inference_instance`` computes every check without
short-circuiting. A caller that asks NVIDIA itself computes the verdict without an answer first
and asks only when ``nvidia_may_be_asked`` says so (I1-I6 pass), then computes it again with the
answer. The verdict is ``pass`` when every check passes or is ``not_applicable``,
``fail`` when any fails, else ``unavailable``.
Only ``pass`` admits an instance (fail closed). ``InferenceVerdict.code`` names the first failing
check by a stable code (``CODES``); an ``unavailable`` verdict's code is ``clock`` when the only
undecided check is I7, whose NVIDIA answer could not be judged because the local clock is behind
NVIDIA's (set the clock, then retry), else ``unavailable``.

What a pass proves: the key was bound, for the caller's nonce, into a quote by the attestation
service of a TD on genuine, up-to-date Intel TDX hardware, running a VM image whose measurements
are a row of the chosen list, with NVIDIA's verdict on its GPUs in confidential-computing mode; for
a bound quote, the attestation service also named this chute, launch config and image. It does
not prove which code the chute image runs (so not that the private key never leaves the TD), and
with the API's live measurement list it rests on the API's word for which VM images are
accepted.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from chutes_attest.inference_evidence import report_data as rd
from chutes_attest.inference_evidence.common import (
    NONCE_HEX,
    InferenceEvidenceError,
    e2e_public_key,
    key_binding,
)
from chutes_attest.inference_evidence.evidence import (
    AttestedBody,
    Evidence,
    TdxQuote,
    nvswitch_entries,
    parse_attested_body,
    parse_evidence,
)
from chutes_attest.inference_evidence.gpu_report import UnknownLayout
from chutes_attest.inference_evidence.measurements import (
    ImageDigests,
    MeasurementList,
    MeasurementRow,
)
from chutes_attest.inference_evidence.nras import (
    HOPPER_FABRIC_GPUS,
    GpuAnswer,
    GpuVerdict,
    appraise,
    gpu_model_refusal,
    report_nonce_refusal,
    token_expiry,
)

PASS = "pass"
FAIL = "fail"
UNPROVEN = "unproven"
NOT_APPLICABLE = "not_applicable"
RESULTS = (PASS, FAIL, UNPROVEN, NOT_APPLICABLE)
CHECKS = ("I1", "I2", "I3", "I4", "I5", "I6", "I7", "P8")
CHECK_NAMES = {
    "I1": "listing",
    "I2": "nonce",
    "I3": "hardware",
    "I4": "key_binding",
    "I5": "responder",
    "I6": "measurement",
    "I7": "gpu",
    "P8": "workload",
}
VERDICTS = ("pass", "fail", "unavailable")
PROFILE = "inference-v1"
DEFAULT_MAX_AGE = 900
MAX_DETAIL = 2000
# The stable codes a verdict names (``InferenceVerdict.code``).
CODES = (
    "ok",
    "not_listed",
    "quote_invalid",
    "debug",
    "tcb",
    "measurement",
    "key_binding",
    "responder",
    "gpu",
    "workload",
    "unavailable",
    "timeout",
    "clock",
)
_FAIL_CODES = {
    "I1": "not_listed",
    "I2": "key_binding",
    "I3": "quote_invalid",
    "I4": "key_binding",
    "I5": "responder",
    "I6": "measurement",
    "I7": "gpu",
    "P8": "workload",
}
# The Chutes GPU types (a measurement row's ``expected_gpus``, lower case) of each NVIDIA
# architecture a GPU evidence entry names (its ``arch``). An architecture missing here has no GPU
# rule (``nras.GPU_MODE_BY_ARCHITECTURE`` has the same two) and fails I7.
ARCHITECTURE_GPUS = {
    "HOPPER": frozenset({"h100", "h100_nvl", "h100_sxm", "h800", "h200", "h20"}),
    "BLACKWELL": frozenset({"b200", "b300", "pro_6000", "5090"}),
}
# dcap-qvl's names for the TD report fields I3 compares with the parsed quote.
_DCAP_FIELDS = (
    ("mr_td", "mrtd"),
    ("rt_mr0", "rtmr0"),
    ("rt_mr1", "rtmr1"),
    ("rt_mr2", "rtmr2"),
    ("rt_mr3", "rtmr3"),
)


@dataclass(frozen=True)
class Check:
    """One check: ``id`` (``CHECKS``), ``result`` (``RESULTS``), a one-line ``detail`` and, for a
    failing check, a stable ``code`` (``CODES``); an I7 left unproven by the local clock carries
    ``clock``."""

    id: str
    result: str
    detail: str
    code: Optional[str] = None

    def __post_init__(self) -> None:
        if self.result not in RESULTS:
            raise ValueError(f"unknown check result {self.result!r}")

    def record(self) -> dict:
        return {"result": self.result, "detail": self.detail}


def _passed(id: str, detail: str) -> Check:
    return Check(id, PASS, detail)


def _failed(id: str, detail: str, code: Optional[str] = None) -> Check:
    return Check(id, FAIL, detail, code or _FAIL_CODES[id])


def _unproven(id: str, detail: str) -> Check:
    return Check(id, UNPROVEN, detail)


# ---------------------------------------------------------------------------------- I1, I2


def check_listing(
    *,
    chute_id: str,
    instance_id: str,
    e2e_pubkey: str,
    evidence: Optional[Evidence],
    chute_id_asked: Optional[str] = None,
) -> Check:
    """I1 (module docstring). ``chute_id_asked``: for evidence from the chute-wide route, the
    chute the request named; None for the per-instance route."""
    try:
        key = e2e_public_key(e2e_pubkey)
    except InferenceEvidenceError as exc:
        return _failed("I1", f"the listed key is refused: {exc}")
    if evidence is not None and evidence.instance_id not in (None, instance_id):
        return _failed(
            "I1", f"the evidence names instance {evidence.instance_id}, not {instance_id}"
        )
    route = ""
    if chute_id_asked is not None:
        if chute_id_asked != chute_id:
            return _failed(
                "I1", f"the chute evidence was asked for chute {chute_id_asked}, not {chute_id}"
            )
        if evidence is not None and evidence.instance_id != instance_id:
            return _failed("I1", "the chute evidence's entry does not name the instance")
        route = ", by its entry in the chute's evidence"
    return _passed(
        "I1",
        f"instance {instance_id} and its key (sha256 {hashlib.sha256(key).hexdigest()[:16]}...) "
        f"for chute {chute_id}{route}",
    )


def check_nonce(requested: str, nonce: str) -> Check:
    """I2 (module docstring)."""
    if not isinstance(nonce, str) or not NONCE_HEX.fullmatch(nonce):
        return _failed("I2", "the nonce is not 64 lowercase hex characters")
    if requested != nonce:
        return _failed("I2", "the evidence was requested with another nonce than the caller's")
    return _passed("I2", f"the evidence was requested with the caller's nonce {nonce[:16]}...")


# --------------------------------------------------------------------------------------- I3


class QuoteUnverifiable(Exception):
    """The quote verifier could not judge (no usable collateral, stale collateral, no verifier):
    I3 is ``unproven``."""


class QuoteRejected(Exception):
    """The quote verifier refused the quote (Intel's signature chain, its structure, the
    collateral's signers): I3 fails."""


# ``verify(raw, collateral, *, now) -> TdxVerdict``: raises ``QuoteUnverifiable`` or
# ``QuoteRejected``.
QuoteVerifier = Callable[..., Any]


def offline_quote_verifier(
    *, allow_advisories: bool = False, accepted_advisory_ids: Tuple[str, ...] = ()
) -> QuoteVerifier:
    """This package's ``offline.verify_tdx_quote_offline`` (Intel DCAP over dcap-qvl 0.5.3, the
    pinned Intel root, the TDX policy), with its two outcomes raised as ``QuoteUnverifiable`` and
    ``QuoteRejected``."""
    from chutes_attest import offline, tdx_verify

    def verify(raw: bytes, collateral: Any, *, now: dt.datetime) -> Any:
        try:
            return offline.verify_tdx_quote_offline(
                raw,
                collateral,
                now=now,
                allow_advisories=allow_advisories,
                accepted_advisory_ids=accepted_advisory_ids,
            )
        except tdx_verify.VerifierUnavailable as exc:
            raise QuoteUnverifiable(str(exc)) from None
        except tdx_verify.TdxQuoteRejected as exc:
            raise QuoteRejected(str(exc)) from None

    return verify


def _dcap_mismatch(td10: Any, quote: TdxQuote) -> Optional[str]:
    """The first TD report field DCAP authenticated that differs from the parsed quote."""
    if not isinstance(td10, dict):
        return "the verified report carries no TD report"
    for dcap_name, name in _DCAP_FIELDS:
        value = td10.get(dcap_name)
        if not isinstance(value, str) or value.upper() != getattr(quote, name):
            return name.upper()
    value = td10.get("report_data")
    if not isinstance(value, str) or value.lower() != quote.report_data.hex():
        return "REPORTDATA"
    value = td10.get("td_attributes")
    if not isinstance(value, str) or value.lower() != quote.td_attributes.hex():
        return "TD attributes"
    return None


def check_hardware(
    quote: TdxQuote,
    collateral: Any,
    *,
    at: dt.datetime,
    verify_quote: Optional[QuoteVerifier] = None,
) -> Tuple[Check, Optional[str]]:
    """I3 (module docstring): the check and the TCB status Intel's verifier reported (None when
    it gave none). ``collateral`` is dcap-qvl's collateral JSON (a mapping, text or bytes) or
    None; ``at`` the evidence instant (timezone-aware). ``verify_quote`` defaults to
    ``offline_quote_verifier()``."""
    if at.tzinfo is None:
        raise ValueError("the evidence instant must be timezone-aware")
    if quote.debug:
        return _failed("I3", "the TD's attributes have DEBUG set", "debug"), None
    if collateral is None:
        return _unproven("I3", "no DCAP collateral is given for this quote"), None
    verifier = verify_quote or offline_quote_verifier()
    when = at.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        verdict = verifier(quote.raw, collateral, now=at)
    except QuoteUnverifiable as exc:
        return _unproven("I3", f"Intel DCAP could not judge the quote at {when}: {exc}"), None
    except QuoteRejected as exc:
        return _failed("I3", f"Intel DCAP refuses the quote: {exc}"), None
    status = verdict.status
    if not verdict.passed:
        failing = [c for c in verdict.checks if not c.passed]
        names = {c.name for c in failing}
        code = (
            "debug"
            if "not_debug" in names
            else "tcb"
            if names & {"tcb_status", "advisories"}
            else "quote_invalid"
        )
        bad = "; ".join(f"{c.name} ({c.detail})" for c in failing)
        return _failed("I3", f"the TDX policy refuses the quote: {bad}", code), status
    mismatch = _dcap_mismatch(verdict.td10, quote)
    if mismatch is not None:
        return _failed("I3", f"Intel DCAP's report differs from the quote's {mismatch}"), status
    return (
        _passed(
            "I3",
            f"Intel DCAP verifies the TDX quote v{quote.version} over the collateral at {when} "
            f"(pinned Intel root); TCB status {status}; DEBUG clear",
        ),
        status,
    )


# --------------------------------------------------------------------------------------- I6


def check_measurement(
    quote: TdxQuote, measurements: Optional[MeasurementList]
) -> Tuple[Check, Optional[MeasurementRow]]:
    """I6 (module docstring): the check and the matched row."""
    if measurements is None:
        return _unproven("I6", "no measurement list is given"), None
    row = measurements.match(quote)
    if row is None:
        return (
            _failed(
                "I6",
                f"MRTD {quote.mrtd[:16]}... and RTMR0-3 match no row of the list (sha256 "
                f"{measurements.sha256[:16]}..., {len(measurements.rows)} rows, "
                f"{measurements.source})",
            ),
            None,
        )
    return (
        _passed(
            "I6",
            f"MRTD and RTMR0-3 equal row {row.name!r} version {row.version!r} of the list "
            f"(sha256 {measurements.sha256[:16]}..., {measurements.source})",
        ),
        row,
    )


# ---------------------------------------------------------------------------------- I4, I5


def check_key_binding(
    evidence: Evidence,
    row: Optional[MeasurementRow],
    nonce: str,
    e2e_pubkey: str,
) -> Tuple[Check, Optional[str]]:
    """I4 (module docstring): the check and the layout it applied (None without a row)."""
    if row is None:
        return _unproven("I4", "no measurement row matched (I6), so no report-data layout"), None
    try:
        n = key_binding(nonce, e2e_pubkey)
    except InferenceEvidenceError as exc:
        return _failed("I4", str(exc)), None
    got = evidence.quote.report_data[:32]
    form = rd.layout(row.version)
    if form == rd.UNBOUND:
        if got != n:
            return (
                _failed(
                    "I4",
                    f"REPORTDATA[0:32] {got[:8].hex()}... is not sha256(nonce + e2e_pubkey) "
                    f"{n[:8].hex()}... (row version {row.version}, unbound layout)",
                ),
                form,
            )
        return (
            _passed(
                "I4",
                f"REPORTDATA[0:32] = sha256(nonce + e2e_pubkey) (row version {row.version}, "
                "unbound layout)",
            ),
            form,
        )
    if evidence.workload is None:
        return _failed(
            "I4", f"row version {row.version} binds a workload; the evidence has none"
        ), form
    if evidence.gpu_evidence_raw is None or evidence.nvswitch_evidence_raw is None:
        return (
            _failed(
                "I4",
                f"row version {row.version} binds the GPU and NVSwitch evidence texts; the "
                "evidence lacks one",
            ),
            form,
        )
    switches = nvswitch_entries(evidence.nvswitch_evidence_raw)
    if switches is None:
        return _failed("I4", "the NVSwitch evidence is not a JSON list"), form
    if row.nvswitch_count is None or len(switches) != row.nvswitch_count:
        return (
            _failed(
                "I4",
                f"the NVSwitch evidence has {len(switches)} entries; row {row.name!r} expects "
                f"{row.nvswitch_count}",
            ),
            form,
        )
    expected = rd.bound_value(
        n, evidence.workload, evidence.gpu_evidence_raw, evidence.nvswitch_evidence_raw
    )
    if got != expected:
        return (
            _failed(
                "I4",
                f"REPORTDATA[0:32] {got[:8].hex()}... is not the bound value "
                f"{expected[:8].hex()}... over sha256(nonce + e2e_pubkey), the workload and the "
                f"evidence (row version {row.version})",
            ),
            form,
        )
    return (
        _passed(
            "I4",
            f"REPORTDATA[0:32] binds sha256(nonce + e2e_pubkey), the workload and the GPU and "
            f"{len(switches)} NVSwitch evidence entries (row version {row.version}, bound layout)",
        ),
        form,
    )


def _spki_sha256(certificate: bytes) -> Tuple[bytes, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_der_x509_certificate(certificate)
    key = cert.public_key()
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest(), key


def check_responder(
    evidence: Evidence,
    attested: Optional[AttestedBody],
    attested_error: Optional[str],
    nonce: str,
) -> Check:
    """I5 (module docstring). ``attested`` is ``parse_attested_body(evidence.attested_body)``, or
    None with ``attested_error`` saying why."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        digest, key = _spki_sha256(evidence.certificate)
    except (ValueError, UnsupportedAlgorithm, x509.InvalidVersion) as exc:
        return _failed(
            "I5", f"the evidence certificate's public key cannot be read: {str(exc)[:200]}"
        )
    if evidence.quote.report_data[32:] != digest:
        return _failed("I5", "REPORTDATA[32:64] is not the sha256 of the certificate's public key")
    if evidence.signature is None or evidence.attested_body is None:
        return _failed("I5", "the evidence carries no key-possession signature (attested_body)")
    if not isinstance(key, rsa.RSAPublicKey):
        return _failed("I5", f"the certificate's key is {type(key).__name__}, not RSA")
    try:
        key.verify(evidence.signature, evidence.attested_body, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return _failed(
            "I5", "the signature over attested_body does not verify with the certificate"
        )
    if attested is None:
        return _failed("I5", f"the signed attested body is refused: {attested_error}")
    if attested.nonce != nonce:
        named = "names no nonce" if attested.nonce is None else "names another nonce"
        return _failed("I5", f"the signed attested body {named}")
    if attested.quote != evidence.quote.raw:
        return _failed("I5", "the signed attested body carries another quote")
    if attested.gpu_evidence != list(evidence.gpu_evidence):
        return _failed("I5", "the signed attested body carries other GPU evidence")
    if evidence.gpu_evidence_raw is not None and attested.gpu_text != evidence.gpu_evidence_raw:
        return _failed("I5", "the signed GPU evidence text differs from gpu_evidence_raw")
    if attested.nvswitch_text != evidence.nvswitch_evidence_raw:
        return _failed("I5", "the signed NVSwitch evidence text differs from nvswitch_evidence_raw")
    if attested.workload != evidence.workload:
        return _failed("I5", "the signed workload differs from the evidence's workload")
    return _passed(
        "I5",
        "REPORTDATA[32:64] binds the certificate's RSA key, whose signature covers an attested "
        f"body naming the caller's nonce, with the same quote (as {attested.quote_field}), GPU "
        f"evidence (as {attested.gpu_field})"
        + (", NVSwitch evidence and workload" if attested.workload is not None else ""),
    )


# --------------------------------------------------------------------------------------- I7


def gpu_report_sha256s(evidence: Evidence) -> Optional[list]:
    """The sha256 of each GPU entry's decoded report, in order; None when an entry carries no
    base64 report."""
    import base64
    import binascii

    out = []
    for entry in evidence.gpu_evidence:
        report = entry.get("evidence")
        if not isinstance(report, str):
            return None
        try:
            out.append(hashlib.sha256(base64.b64decode(report, validate=True)).hexdigest())
        except (binascii.Error, ValueError):
            return None
    return out


def check_gpu(
    evidence: Evidence,
    row: Optional[MeasurementRow],
    challenge: Optional[bytes],
    answer: Optional[GpuAnswer],
    *,
    policy: Any = None,
) -> Tuple[Check, Optional[GpuVerdict]]:
    """I7 (module docstring): the check and ``nras.appraise``'s verdict (None when no appraisal
    was asked for). ``challenge`` is the key binding ``n`` the GPU evidence answers; ``answer``
    NVIDIA's answer and key set as recorded; ``policy`` defaults to the packaged appraisal policy
    (tests pass one with a test anchor)."""
    count = len(evidence.gpu_evidence)
    if row is None:
        return _unproven("I7", "no measurement row matched (I6), so no GPU rule to apply"), None
    if challenge is None:
        return _failed("I7", "no key binding to challenge the GPUs with"), None
    if count == 0:
        return _failed(
            "I7", "the evidence carries no GPU: an inference instance runs on GPUs"
        ), None
    if count > row.gpu_count:
        return (
            _failed("I7", f"the evidence has {count} GPUs; row {row.name!r} has {row.gpu_count}"),
            None,
        )
    expected = {gpu.lower() for gpu in row.expected_gpus}
    for index, entry in enumerate(evidence.gpu_evidence):
        architecture = entry.get("arch")
        if not isinstance(architecture, str):
            return _failed("I7", f"GPU {index} names no architecture"), None
        family = ARCHITECTURE_GPUS.get(architecture.upper())
        if family is None:
            return (
                _failed(
                    "I7",
                    f"GPU {index}'s architecture {architecture[:40]!r} has no GPU rule (HOPPER: "
                    "ppcie-per-gpu, BLACKWELL: nvle)",
                ),
                None,
            )
        if not family & expected:
            return (
                _failed(
                    "I7",
                    f"GPU {index} is {architecture[:40]!r}, none of the GPU types "
                    f"{sorted(expected)} of row {row.name!r}",
                ),
                None,
            )
    if len({entry.get("arch") for entry in evidence.gpu_evidence}) != 1:
        return _failed("I7", "the GPU entries name more than one architecture"), None
    if (
        str(evidence.gpu_evidence[0].get("arch")).upper() == "HOPPER"
        and row.gpu_count not in (1, HOPPER_FABRIC_GPUS)
    ):
        # Hopper passes only as a whole Protected-PCIe board (``nras.HOPPER_FABRIC_GPUS``) or as the
        # one GPU of a row of one: refused here, so NVIDIA is never asked about GPUs that cannot
        # pass.
        return (
            _failed(
                "I7",
                f"row {row.name!r} has {row.gpu_count} Hopper GPUs; Hopper passes only as a whole "
                f"Protected-PCIe board of {HOPPER_FABRIC_GPUS}, or as one GPU on a row of one",
            ),
            None,
        )
    if (
        str(evidence.gpu_evidence[0].get("arch")).upper() == "HOPPER"
        and row.gpu_count == 1
        and (
            row.nvswitch_count
            or evidence.nvswitch_evidence_raw is not None
            and nvswitch_entries(evidence.nvswitch_evidence_raw) != []
        )
    ):
        return _failed("I7", "one Hopper GPU comes without NVSwitches"), None
    if gpu_report_sha256s(evidence) is None:
        return _failed("I7", "a GPU entry carries no base64 report"), None
    unknown = None
    try:
        refused = gpu_model_refusal(evidence.gpu_evidence, row.expected_gpus)
    except UnknownLayout as exc:
        refused, unknown = None, str(exc)
    if refused is not None:
        return _failed("I7", refused), None
    refused = report_nonce_refusal(evidence.gpu_evidence, challenge.hex())
    if refused is not None:
        return _failed("I7", refused), None
    if unknown is not None:
        return _unproven("I7", unknown), None
    if answer is None:
        return _unproven("I7", f"{count} GPUs and no NVIDIA answer for them"), None
    verdict = appraise(
        list(evidence.gpu_evidence),
        challenge.hex(),
        answer,
        expected_gpu_count=row.gpu_count,
        policy=policy,
    )
    said = f"{verdict.label}: {verdict.detail[:900]}"
    if verdict.result == "pass":
        return _passed(
            "I7", f"{count} GPUs (row {row.name!r} has {row.gpu_count}); {said}"
        ), verdict
    if verdict.result == "fail":
        return _failed("I7", said), verdict
    # No verdict because the local clock is behind NVIDIA's: code ``clock``, so a client can ask
    # its user to set the clock rather than report an attestation failure.
    return Check("I7", UNPROVEN, said, "clock" if verdict.clock_behind else None), verdict


# --------------------------------------------------------------------------------------- P8


def check_workload(
    evidence: Evidence,
    layout: Optional[str],
    *,
    chute_id: str,
    config_id: Optional[str],
    version: Optional[str],
    image_digests: Optional[ImageDigests],
    require_binding: bool,
) -> Check:
    """P8 (module docstring). ``layout`` is I4's (None without a matched row)."""
    if layout is None:
        return _unproven("P8", "no measurement row matched (I6), so no report-data layout")
    if layout == rd.UNBOUND:
        if require_binding:
            return _failed("P8", "the quote's VM image binds no workload (before 1.6.0)")
        return Check(
            "P8",
            NOT_APPLICABLE,
            "the quote's VM image binds no workload (before 1.6.0): chute, launch config and "
            "image are not attested",
        )
    workload = evidence.workload
    if workload is None:
        return _failed("P8", "a bound quote's evidence carries no workload")
    if workload.chute_id != chute_id:
        return _failed(
            "P8", f"the attested workload names chute {workload.chute_id[:64]!r}, not {chute_id}"
        )
    if config_id is None:
        return _unproven("P8", "no listed config_id to compare the attested launch config with")
    if workload.config_id != config_id:
        return _failed(
            "P8",
            f"the attested workload names launch config {workload.config_id[:64]!r}, not the "
            f"listed {config_id[:64]!r}",
        )
    pinned = ""
    if image_digests is not None:
        if version is None:
            return _unproven("P8", "no listed version to look the image digest up by")
        listed = image_digests.digest(chute_id, version)
        if listed is None:
            return _unproven(
                "P8",
                f"the image digest list has no digest for chute {chute_id} version {version[:64]}",
            )
        if listed != workload.image_digest:
            return _failed(
                "P8",
                f"the attested image {workload.image_digest[:23]}... is not the listed "
                f"{listed[:23]}... for version {version[:64]}",
            )
        pinned = f", the digest listed for version {version[:64]}"
    return _passed(
        "P8",
        f"the attested workload names chute {chute_id}, launch config {config_id[:64]} and image "
        f"{workload.image_digest[:23]}...{pinned}",
    )


# ------------------------------------------------------------------------------- the verdict


@dataclass(frozen=True)
class InferenceVerdict:
    """The checks for one instance and what a caller records of them."""

    chute_id: str
    instance_id: str
    verdict: str
    code: str
    checks: Dict[str, Check]
    verified_at: dt.datetime
    valid_until: dt.datetime
    quote_sha256: Optional[str]
    evidence_sha256: Optional[str]
    tcb_status: Optional[str]
    measurement: Optional[dict]
    measurement_list: Optional[dict]
    layout: Optional[str]
    workload: Optional[dict]
    gpu: Optional[GpuVerdict] = field(default=None)
    detail: str = ""

    @property
    def admitted(self) -> bool:
        return self.verdict == "pass"

    @property
    def gpu_mode(self) -> Optional[str]:
        return self.gpu.mode if self.gpu is not None else None

    @property
    def gpu_attested(self) -> Optional[dict]:
        """What a passed I7 attests (``GpuVerdict.attested``: n GPUs of the row's N, the rule and
        the one-GPU form); None when I7 did not pass."""
        if self.checks["I7"].result != PASS or self.gpu is None:
            return None
        return self.gpu.attested()

    @property
    def attested_workload(self) -> Optional[dict]:
        """The workload the TD attested, ``{chute_id, config_id, image_digest}``, for a passed
        verdict of a bound layout: the workload the quote's REPORTDATA binds (I4) and the attestation
        service signed (I5), which P8 compared with the request. None for any other verdict, and
        for an unbound layout (before VM image 1.6.0), whose quote binds no workload. Never a value
        of the listing or the API."""
        if not self.admitted or self.layout != rd.BOUND or self.workload is None:
            return None
        return {key: self.workload[key] for key in ("chute_id", "config_id", "image_digest")}

    def record(self) -> dict:
        def iso(moment: dt.datetime) -> str:
            return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "profile": PROFILE,
            "chute_id": self.chute_id,
            "instance_id": self.instance_id,
            "verdict": self.verdict,
            "code": self.code,
            "checks": {id: self.checks[id].result for id in CHECKS},
            "verified_at": iso(self.verified_at),
            "valid_until": iso(self.valid_until),
            "quote_sha256": self.quote_sha256,
            "evidence_sha256": self.evidence_sha256,
            "tcb_status": self.tcb_status,
            "measurement": self.measurement,
            "measurement_list": self.measurement_list,
            "layout": self.layout,
            "workload": self.workload,
            "gpu": self.gpu.record() if self.gpu is not None else None,
            "gpu_mode": self.gpu_mode,
            "gpu_attested": self.gpu_attested,
            "attested_workload": self.attested_workload,
            "detail": self.detail,
        }


# The checks that must pass before NVIDIA is asked about an instance's GPUs
# (``nvidia_may_be_asked``).
NVIDIA_PRECONDITION = ("I1", "I2", "I3", "I4", "I5", "I6")


def nvidia_may_be_asked(verdict: "InferenceVerdict") -> bool:
    """Whether a caller may now ask NVIDIA about the instance's GPUs, given the verdict computed
    without an answer (``gpu=None``): I1-I6 pass, so the GPU evidence is what the TD signed into
    its attested body (I5) under the key binding (I4), in a quote Intel verified (I3) of a listed
    VM image (I6); and I7 checked everything it reads before an answer (it is ``unproven`` only
    for want of one). Then the caller asks NVIDIA (``nras.gpu_request`` of the evidence's GPU
    entries under the key binding) and computes the verdict again with the answer; otherwise the
    verdict without an answer is the instance's, and NVIDIA is never sent evidence no verified TD
    signed."""
    return (
        all(verdict.checks[id].result == PASS for id in NVIDIA_PRECONDITION)
        and verdict.checks["I7"].result == UNPROVEN
        and verdict.gpu is None
    )


def _collateral_next_updates(collateral: Any) -> list:
    """The ``nextUpdate`` of the collateral's TCB Info and QE Identity (dcap-qvl's collateral JSON:
    ``tcb_info`` and ``qe_identity`` are JSON texts); whichever cannot be read is left out."""
    try:
        if isinstance(collateral, (bytes, bytearray)):
            collateral = json.loads(bytes(collateral).decode("utf-8"))
        elif isinstance(collateral, str):
            collateral = json.loads(collateral)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return []
    if not isinstance(collateral, Mapping):
        return []
    out = []
    for name in ("tcb_info", "qe_identity"):
        try:
            document = json.loads(collateral.get(name))
            moment = dt.datetime.fromisoformat(str(document["nextUpdate"]).replace("Z", "+00:00"))
        except (TypeError, ValueError, KeyError, RecursionError):
            continue
        if moment.tzinfo is not None:
            out.append(moment)
    return out


def _expiries(collateral: Any, gpu: Optional[GpuAnswer], verdict: Optional[GpuVerdict]) -> list:
    """What a pass must not outlive: the collateral's next updates and the expiry of NVIDIA's
    overall token."""
    out = _collateral_next_updates(collateral)
    if gpu is not None and verdict is not None and verdict.result == "pass":
        expiry = token_expiry(gpu.body)
        if expiry is not None:
            out.append(dt.datetime.fromtimestamp(expiry, dt.timezone.utc))
    return out


def _verdict(checks: Dict[str, Check]) -> Tuple[str, str, str]:
    failing = [checks[id] for id in CHECKS if checks[id].result == FAIL]
    open_ = [checks[id] for id in CHECKS if checks[id].result == UNPROVEN]
    if failing:
        verdict, named, code = "fail", failing, failing[0].code or _FAIL_CODES[failing[0].id]
    elif open_:
        clock = all(c.code == "clock" for c in open_)
        verdict, named, code = "unavailable", open_, "clock" if clock else "unavailable"
    else:
        skipped = [id for id in CHECKS if checks[id].result == NOT_APPLICABLE]
        passed = ", ".join(id for id in CHECKS if id not in skipped) + " pass"
        if skipped:
            passed += "; " + ", ".join(
                f"{id} not applicable ({checks[id].detail})" for id in skipped
            )
        return "pass", passed, "ok"
    detail = "; ".join(f"{c.id}: {c.detail}" for c in named)
    return verdict, detail[:MAX_DETAIL], code


def verify_inference_instance(
    evidence: Any,
    *,
    nonce: str,
    chute_id: str,
    instance_id: str,
    e2e_pubkey: str,
    config_id: Optional[str] = None,
    version: Optional[str] = None,
    measurements: Optional[MeasurementList],
    collateral: Any,
    gpu: Optional[GpuAnswer],
    at: dt.datetime,
    now: Optional[dt.datetime] = None,
    requested_nonce: Optional[str] = None,
    chute_id_asked: Optional[str] = None,
    image_digests: Optional[ImageDigests] = None,
    require_workload_binding: bool = False,
    max_age: int = DEFAULT_MAX_AGE,
    check_gpus: bool = True,
    verify_quote: Optional[QuoteVerifier] = None,
    gpu_policy: Any = None,
) -> InferenceVerdict:
    """Every check for one listed instance (module docstring).

    ``evidence`` is the per-instance answer's exact bytes, or an ``Evidence`` (an entry of a
    chute-wide answer, with ``chute_id_asked`` the chute that answer was asked for). ``nonce`` is
    the caller's own nonce the evidence was requested with (``requested_nonce``, default the
    same, is what the request carried); ``chute_id``, ``instance_id``, ``e2e_pubkey``,
    ``config_id`` and ``version`` are the instance's listing entry; ``measurements`` the
    measurement list; ``collateral`` Intel's DCAP collateral for the quote (dcap-qvl JSON);
    ``gpu`` NVIDIA's answer and key set; ``at`` the evidence instant (timezone-aware); ``now``
    the verdict time (default ``at``); ``image_digests`` an optional image-digest list for P8;
    ``check_gpus`` False turns I7 off (``not_applicable``: the verdict then says nothing about
    the GPUs); ``max_age`` the seconds a pass stays valid at most: ``valid_until`` is the
    earliest of ``now + max_age``, the collateral's next update and the expiry of NVIDIA's
    token."""
    if not isinstance(at, dt.datetime) or at.tzinfo is None:
        raise ValueError("the evidence instant must be a timezone-aware datetime")
    now = now or at
    if now.tzinfo is None:
        raise ValueError("the verdict time must be timezone-aware")
    if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 1:
        raise ValueError("max_age is a positive number of seconds")
    if isinstance(evidence, (bytes, bytearray)):
        if chute_id_asked is not None:
            raise ValueError("chute_id_asked is for an entry of a chute-wide answer")
    elif isinstance(evidence, Evidence):
        if chute_id_asked is None:
            raise ValueError("an entry of a chute-wide answer needs chute_id_asked (I1)")
    else:
        raise TypeError("evidence is the per-instance answer's bytes or an Evidence entry")
    checks: Dict[str, Check] = {}
    refused = ""
    parsed: Optional[Evidence]
    if isinstance(evidence, (bytes, bytearray)):
        try:
            parsed = parse_evidence(bytes(evidence))
        except InferenceEvidenceError as exc:
            parsed, refused = None, f"the evidence document is refused: {exc}"
    else:
        parsed = evidence
    checks["I1"] = check_listing(
        chute_id=chute_id,
        instance_id=instance_id,
        e2e_pubkey=e2e_pubkey,
        evidence=parsed,
        chute_id_asked=chute_id_asked,
    )
    valid_until = now
    if parsed is None:
        for id in CHECKS[1:]:
            checks[id] = _failed(id, refused, "quote_invalid")
        verdict, detail, code = _verdict(checks)
        return InferenceVerdict(
            chute_id=chute_id,
            instance_id=instance_id,
            verdict=verdict,
            code=code,
            checks=checks,
            verified_at=now,
            valid_until=valid_until,
            quote_sha256=None,
            evidence_sha256=None,
            tcb_status=None,
            measurement=None,
            measurement_list=None,
            layout=None,
            workload=None,
            detail=detail,
        )
    attested: Optional[AttestedBody] = None
    attested_error: Optional[str] = None
    if parsed.attested_body is not None:
        try:
            attested = parse_attested_body(parsed.attested_body)
        except InferenceEvidenceError as exc:
            attested_error = str(exc)
    checks["I2"] = check_nonce(requested_nonce if requested_nonce is not None else nonce, nonce)
    checks["I3"], tcb_status = check_hardware(
        parsed.quote, collateral, at=at, verify_quote=verify_quote
    )
    checks["I6"], row = check_measurement(parsed.quote, measurements)
    checks["I4"], layout = check_key_binding(parsed, row, nonce, e2e_pubkey)
    checks["I5"] = check_responder(parsed, attested, attested_error, nonce)
    try:
        challenge: Optional[bytes] = key_binding(nonce, e2e_pubkey)
    except InferenceEvidenceError:
        challenge = None
    if check_gpus:
        checks["I7"], gpu_verdict = check_gpu(parsed, row, challenge, gpu, policy=gpu_policy)
    else:
        checks["I7"], gpu_verdict = (
            Check("I7", NOT_APPLICABLE, "GPU attestation is turned off by the caller"),
            None,
        )
    checks["P8"] = check_workload(
        parsed,
        layout,
        chute_id=chute_id,
        config_id=config_id,
        version=version,
        image_digests=image_digests,
        require_binding=require_workload_binding,
    )
    verdict, detail, code = _verdict(checks)
    if verdict == "pass":
        valid_until = min(
            [now + dt.timedelta(seconds=max_age)] + _expiries(collateral, gpu, gpu_verdict)
        )
        if gpu_verdict is not None and gpu_verdict.shared_vm:
            detail = f"{detail}; I7 {gpu_verdict.mode}, {gpu_verdict.shared_vm} (SPT)"
    return InferenceVerdict(
        chute_id=chute_id,
        instance_id=instance_id,
        verdict=verdict,
        code=code,
        checks={id: checks[id] for id in CHECKS},
        verified_at=now,
        valid_until=valid_until,
        quote_sha256=parsed.quote.sha256,
        evidence_sha256=parsed.sha256,
        tcb_status=tcb_status,
        measurement=row.identity() if row is not None else None,
        measurement_list=measurements.record() if measurements is not None else None,
        layout=layout,
        workload=(
            parsed.workload.record() if parsed.workload is not None and layout == rd.BOUND else None
        ),
        gpu=gpu_verdict,
        detail=detail,
    )
