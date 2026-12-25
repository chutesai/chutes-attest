"""NVIDIA's verdict on the GPUs and NVSwitches of a GPU instance, asked of NVIDIA's Remote
Attestation Service (NRAS) by this process and checked here.

``nvidia_verdict`` returns the attested multi-GPU mode, or raises:

- ``ValueError``: a decided refusal, the same however often it is asked: the evidence is not what a
  genuine device in the right state signs for this nonce, or NRAS refuses it
  (``REFUSED_STATUSES`` included);
- ``VerifierUnavailable``: no verdict, and never a pass. The cause lies with NRAS or this computer:
  no answer, another HTTP error, an answer or key set that is not one, a key the set does not have, no
  signed and fresh answer to NVIDIA on whether a certificate is revoked, or a wrong clock or proxy
  setting. The same evidence may be asked about again. A caller that keeps something open meanwhile
  bounds how long;
- ``UpdateRequired``, a ``VerifierUnavailable``: no verdict from asking again either, until this
  package or the machine's NVIDIA driver is updated. A genuine device signed opaque data of an
  unknown version, or NVIDIA uses a signing certificate or claims version that is not known here.

What is sent: ``POST`` of the evidence itself, once for the GPUs and once for the NVSwitches, each
as ``{"nonce", "evidence_list": [{"evidence", "certificate"}, ...], "arch", "claims_version"}``,
and a ``GET`` of NVIDIA's public signing keys. The claims version is 3.0, and for the GPUs 4.0 when
their reports' opaque data has the header ``gpu_report`` describes: NVIDIA judges those reports only
from 4.0 on, and NVSwitches only in 3.0. No account, token, address or name of the instance goes with
it. NVIDIA also sees the IP address the requests come from, and gets a cookie it sets back within the
same exchange, never in a later one. Proxies and certificate authorities the environment names are
honoured, as for every other public service: the verdict rests on signatures checked here, not on the
connection.

Trust: NVIDIA, through three pinned certificates: the root of its device certificates
(``DEVICE_ROOT_SHA256``), and the two Attestation Service intermediates its answers verify up to
(the policy's ``x5c_anchor_sha256s``).

In order:

1. ``read_evidence``, before anything is sent: exactly the expected number of GPUs; the items in
   canonical form, one GPU architecture, which is the one of the chip every GPU's certificate names
   (``GPU_ARCHITECTURES``; another chip is refused, and so is a switch other than ``SWITCH_CHIP``), no
   certificate or device identity twice; every certificate chain ends in NVIDIA's device root,
   every report is signed by its device's key and answers ``nonce``; every GPU's opaque data is in
   the same layout, which the signature covers; and the multi-GPU mode the reports state, under the
   policy's rules:

   - ``none``: every GPU signs single-GPU passthrough (SPT), or is a PCIe-only chip the policy
     names. Several Hopper GPUs are refused in this mode: together they are attested only as
     ``protected-pcie``;
   - ``nvle``: every GPU is BLACKWELL and signs MPT (NVLink encryption);
   - ``protected-pcie``, exactly when NVSwitch evidence is given: a whole board of 8 GPUs and 4
     NVSwitches (``nras.HOPPER_FABRIC_*``); every GPU is HOPPER and signs PPCIE; every NVSwitch signs lock status ``01``, and protected-PCIe status ``aa`` when its
     report carries one; and the signed links close: each GPU is linked to exactly the attested
     NVSwitches, and each NVSwitch to exactly as many GPUs as are attested
     (``nvattest.topology``);

2. NVIDIA's answers (``ask``): the two requests at the same time, then the signing keys, so the key
   set is younger than the tokens it verifies;
3. ``check_answer`` for each: every token verifies (``_claims``), then
   ``nvattest.policy.appraise_eat`` under the packaged policy (the claims
   version asked for; the overall verdict true; the nonce on every token; per device: the report's
   signature and certificate chain valid and not revoked, the firmware identity of the certificate,
   secure boot on, debug off, and measurements that match the reference values NVIDIA signs for the
   driver and the VBIOS or NVSwitch BIOS, in 4.0 also for fields of the opaque data; no warning; and
   in 4.0 that version on every GPU's token, and a signed and fresh revocation answer for each of its
   certificate chains). An answer that misses only claims NVIDIA left undecided is no verdict
   (``_excuse``), and a refusal of any device comes before that. Then: every token is issued by NRAS
   and valid now, the overall token names each device token by its digest, and each device token names
   that device's leaf certificate (``ueid``) and chip (``hwmodel``).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import importlib.resources
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Collection, Sequence

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding

from chutes_attest.inference_evidence import gpu_report, nras
from chutes_attest.inference_evidence.common import load_json
from chutes_attest.inference_evidence.nvattest import chain, jwks, spdm, topology
from chutes_attest.inference_evidence.nvattest import policy as rules
from chutes_attest.tdx_verify import UpdateRequired, VerifierUnavailable

NRAS_SWITCH_URL = f"{nras.NRAS_ORIGIN}/v4/attest/switch"
# The NVSwitch generation of a Hopper board, as NRAS names it.
SWITCH_ARCHITECTURE = "LS10"
# The chip a device's identity certificate names (the first word of its common name), which NVIDIA
# signs, and the architecture of each GPU chip. The evidence's own ``arch`` is not signed.
GPU_ARCHITECTURES = {
    "GH100": "HOPPER",
    "GB100": "BLACKWELL",
    "GB110": "BLACKWELL",
    "GB20X": "BLACKWELL",
}
SWITCH_CHIP = "LS_10"
SWITCH_ITEM_KEYS = frozenset({"certificate", "evidence"})
MAX_SWITCHES = 64
# ``NVIDIA Device Identity CA``, the self-signed root of NVIDIA's GPU and NVSwitch certificates.
DEVICE_ROOT_SHA256 = "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"
# An ECDSA P-384 signature as SPDM writes it: r and s, 48 bytes each.
SIGNATURE_BYTES = 96
# The packaged appraisal policy of claims version 3.0. It differs from the inference-evidence
# profile's (``nras.POLICY_SHA256``) in the NVSwitch statuses of ``protected-pcie`` only. The one of
# 4.0 is the profile's (``nras.POLICY_4_RESOURCE``).
POLICY_RESOURCE = "policy/gpu_claims_v3.json"
POLICY_SHA256 = "27ac17c74bbcb65a25fde6dc67841814f76c1bb71a8f9eeed10661d7d945b193"
# Bounds: one request to NRAS, and the least time the whole exchange may take.
REQUEST_SECONDS = 60
EXCHANGE_SECONDS = 110
# The statuses with which NRAS refuses a request as written. Only the evidence varies in it, so they
# are a refusal of the evidence.
REFUSED_STATUSES = frozenset({400, 413, 415, 422})
# The code in a token's ``x-nvidia-error-details`` when NVIDIA judges a report only in a newer claims
# version (``EVIDENCE_REQUIRES_NEWER_CLAIMS_VERSION``), and the claims such a token leaves out.
NEWER_CLAIMS_VERSION = 4024
NOT_JUDGED = frozenset({"measres", "secboot", "dbgstat"})
TRY_AGAIN = "nothing was decided about the GPUs, try again later"
UPDATE = "nothing was decided about the GPUs, install the current client"
NEWER_DRIVER = "nothing was decided about the GPUs, the machine may need a newer NVIDIA driver"


@functools.cache
def load_policy(claims_version: str = nras.CLAIMS_VERSION) -> rules.Policy:
    if claims_version == nras.CLAIMS_VERSION_4:
        return nras.load_policy(claims_version)
    raw = (importlib.resources.files("chutes_attest") / POLICY_RESOURCE).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != POLICY_SHA256:
        raise RuntimeError(f"the packaged GPU policy is {digest}, not the pinned {POLICY_SHA256}")
    return rules.Policy(document=json.loads(raw), sha256=digest)


# ---------------------------------------------------------------------------- the evidence


@dataclass(frozen=True)
class Device:
    """One GPU or NVSwitch of the evidence: ``name`` for messages, its report and the identity its
    certificate chain names."""

    name: str
    certificate: bytes
    report: bytes
    identity: chain.ChainIdentity


@dataclass(frozen=True)
class Evidence:
    """The evidence as ``read_evidence`` accepted it, the attested ``mode`` its reports sign, the
    ``claims_version`` to ask NRAS for about the GPUs, and the request bodies for NRAS
    (``switch_request`` ``None`` without NVSwitches)."""

    mode: str
    claims_version: str
    gpus: tuple[Device, ...]
    switches: tuple[Device, ...]
    gpu_request: bytes
    switch_request: bytes | None


def _check_signature(certificate: bytes, report: bytes) -> None:
    """The report is signed by the leaf's key, and the leaf's chain ends in NVIDIA's device root.
    The signature covers the whole report before it: the SPDM request, which carries the nonce, and
    the measurements with the opaque data. Raises ``ValueError``."""
    certificates = chain.parse_pem_chain(certificate)
    root = hashlib.sha256(certificates[-1].public_bytes(Encoding.DER)).hexdigest()
    if root != DEVICE_ROOT_SHA256:
        raise ValueError("its certificate chain does not end in NVIDIA's device root")
    key = certificates[0].public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP384R1):
        raise ValueError("its certificate holds no P-384 key")
    signed, signature = report[:-SIGNATURE_BYTES], report[-SIGNATURE_BYTES:]
    half = SIGNATURE_BYTES // 2
    try:
        for certificate_, issuer in zip(certificates, certificates[1:]):
            certificate_.verify_directly_issued_by(issuer)
        key.verify(
            utils.encode_dss_signature(
                int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big")
            ),
            signed,
            ec.ECDSA(hashes.SHA384()),
        )
    except InvalidSignature:
        raise ValueError("its report or certificate chain is not signed as it states") from None


def _device(name: str, item: Any, nonce: str, chips: Collection[str]) -> Device:
    certificate = nras._canonical_base64(item["certificate"], f"{name}'s certificate")
    report = nras._canonical_base64(item["evidence"], f"{name}'s report")
    try:
        identity = chain.chain_identity(certificate)
        _check_signature(certificate, report)
    except nras._UNREADABLE as exc:
        raise ValueError(f"{name}'s evidence is refused: {exc}") from None
    chip = nras._identity_chip(identity)
    if chip not in chips:
        raise ValueError(f"{name}'s certificate names the chip {ascii(chip)[:40]}, which has no rule")
    if report[nras.SPDM_NONCE_START : nras.SPDM_NONCE_END] != bytes.fromhex(nonce):
        raise ValueError(f"{name}'s report does not answer this session's nonce")
    return Device(name, certificate, report, identity)


def _switch_request(items: Sequence[Any], nonce: str) -> bytes:
    if len(items) > MAX_SWITCHES:
        raise ValueError(f"the NVSwitch evidence has more than {MAX_SWITCHES} items")
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != SWITCH_ITEM_KEYS:
            raise ValueError(f"NVSwitch {index}'s item is not exactly certificate and evidence")
    body = json.dumps(
        {
            "nonce": nonce,
            "evidence_list": [
                {"evidence": item["evidence"], "certificate": item["certificate"]}
                for item in items
            ],
            "arch": SWITCH_ARCHITECTURE,
            "claims_version": nras.CLAIMS_VERSION,
        }
    ).encode()
    if len(body) > nras.MAX_REQUEST_BYTES:
        raise ValueError(f"the NVSwitch evidence exceeds {nras.MAX_REQUEST_BYTES} bytes")
    return body


def _signed_mode(
    policy: rules.Policy,
    architectures: list[str],
    gpus: list[spdm.GpuReport],
    switches: list[spdm.SwitchReport],
) -> str:
    """The multi-GPU mode the reports sign, under the policy's rules (module docstring, step 1)."""
    if switches:
        mode = "protected-pcie"
        board = (nras.HOPPER_FABRIC_GPUS, nras.HOPPER_FABRIC_SWITCHES)
        if (len(gpus), len(switches)) != board:
            raise ValueError(
                f"Protected PCIe mode takes a whole board of {board[0]} GPUs and {board[1]} "
                f"NVSwitches; the evidence covers {len(gpus)} and {len(switches)}"
            )
    elif any(report.feature_flag == "PPCIE" for report in gpus):
        raise ValueError(
            "the GPUs run in NVIDIA's Protected PCIe mode, and the evidence of their NVSwitches "
            "is missing"
        )
    else:
        mode = rules.select_from_evidence(policy, gpus)
    rules.apply_gpu_mode_rules(policy, mode, architectures=architectures, gpu_reports=gpus)
    rules.apply_switch_mode_rules(policy, mode, gpu_reports=gpus, switch_reports=switches)
    if mode == "none" and len(gpus) > 1 and "HOPPER" in architectures:
        raise ValueError(
            f"{len(gpus)} Hopper GPUs in one machine are attested only in NVIDIA's Protected PCIe "
            "mode, with the evidence of their NVSwitches"
        )
    if mode == "protected-pcie":
        required = int(policy.mode(mode)["switch_protected_pcie_status_if_signed"], 16)
        for index, report in enumerate(switches):
            if report.protected_pcie_status not in (None, required):
                raise ValueError(
                    f"NVSwitch {index} signs protected-PCIe status "
                    f"{spdm.status_hex(report.protected_pcie_status_raw)}, not {required:02x}"
                )
        topology.validate_topology(gpus, switches)
    return mode


def read_evidence(
    evidence: Any,
    nonce: str,
    nvswitch_evidence: Sequence[Any] = (),
    *,
    gpu_count: int,
) -> Evidence:
    """Step 1 of the module docstring; ``gpu_count`` is the number of GPUs the caller expects, an
    ``int``. Raises ``ValueError``."""
    nras.canonical_entries(evidence, nonce)
    if type(gpu_count) is not int or len(evidence) != gpu_count:
        covered = "1 GPU" if len(evidence) == 1 else f"{len(evidence)} GPUs"
        raise ValueError(f"the evidence covers {covered}, not the expected {gpu_count!r}")
    switch_request = _switch_request(nvswitch_evidence, nonce) if nvswitch_evidence else None
    gpus = [
        _device(f"GPU {i}", item, nonce, GPU_ARCHITECTURES) for i, item in enumerate(evidence)
    ]
    switches = [
        _device(f"NVSwitch {i}", item, nonce, (SWITCH_CHIP,))
        for i, item in enumerate(nvswitch_evidence)
    ]
    architectures = [GPU_ARCHITECTURES[nras._identity_chip(gpu.identity)] for gpu in gpus]
    for gpu, architecture, item in zip(gpus, architectures, evidence):
        if item["arch"] != architecture:
            raise ValueError(
                f"{gpu.name} is {architecture} by its certificate, and its evidence says "
                f"{ascii(item['arch'])[:40]}"
            )
    devices = gpus + switches
    if len({device.certificate for device in devices}) != len(devices) or len(
        {device.identity.device_certificate_sha256 for device in devices}
    ) != len(devices):
        raise ValueError("the NVIDIA evidence names one device twice")
    # After the signatures: only a genuine device can lead to no verdict here.
    try:
        gpu_reports = [gpu_report.parse_gpu_report(d.report, f"{d.name}'s report") for d in gpus]
        switch_reports = [
            gpu_report.parse_switch_report(d.report, f"{d.name}'s report") for d in switches
        ]
    except gpu_report.UnknownLayout as exc:
        raise UpdateRequired(f"{exc}: {UPDATE}") from None
    gpu_request = nras.gpu_request(evidence, nonce)
    claims_version = nras.request_claims_version(evidence)
    mode = _signed_mode(load_policy(claims_version), architectures, gpu_reports, switch_reports)
    return Evidence(
        mode, claims_version, tuple(gpus), tuple(switches), gpu_request, switch_request
    )


# ------------------------------------------------------------------------- asking NVIDIA


def _client() -> httpx.AsyncClient:
    try:
        return httpx.AsyncClient(timeout=REQUEST_SECONDS, follow_redirects=False)
    except (ImportError, OSError, ValueError) as exc:
        raise VerifierUnavailable(
            "NVIDIA's attestation service cannot be asked with the proxy and certificate settings "
            f"of this computer's environment: {exc}"
        ) from None


def _now() -> int:
    return int(time.time())


async def _fetch(client: httpx.AsyncClient, method: str, url: str, body: bytes | None = None):
    """The body of an HTTP 200 answer. ``ValueError`` when NRAS refuses the evidence sent in
    ``body``; anything else is ``VerifierUnavailable``."""
    headers = {"Content-Type": "application/json"} if body is not None else None
    answer = bytearray()
    try:
        async with client.stream(method, url, content=body, headers=headers) as response:
            if body is not None and response.status_code in REFUSED_STATUSES:
                raise ValueError(
                    "NVIDIA's attestation service refuses the evidence (HTTP "
                    f"{response.status_code})"
                )
            if response.status_code != 200:
                raise VerifierUnavailable(
                    f"NVIDIA's attestation service answered HTTP {response.status_code}: "
                    f"{TRY_AGAIN}"
                )
            async for chunk in response.aiter_bytes():
                answer.extend(chunk)
                if len(answer) > nras.MAX_ANSWER_BYTES:
                    raise VerifierUnavailable(
                        f"NVIDIA's attestation service answered more than {nras.MAX_ANSWER_BYTES} "
                        f"bytes: {TRY_AGAIN}"
                    )
    except httpx.HTTPError as exc:
        raise VerifierUnavailable(
            f"no answer from NVIDIA's attestation service ({type(exc).__name__}): {TRY_AGAIN}, and "
            f"check that this computer reaches {nras.NRAS_ORIGIN}"
        ) from None
    return bytes(answer)


async def ask(evidence: Evidence) -> tuple[bytes, bytes | None, bytes]:
    """NRAS's answers for the GPUs and the NVSwitches (``None`` without any), and its key set."""
    async with _client() as client:
        requests = [_fetch(client, "POST", nras.NRAS_ATTEST_URL, evidence.gpu_request)]
        if evidence.switch_request is not None:
            requests.append(_fetch(client, "POST", NRAS_SWITCH_URL, evidence.switch_request))
        answers = await asyncio.gather(*requests)
        keys = await _fetch(client, "GET", nras.NRAS_JWKS_URL)
    return answers[0], (answers[1] if len(answers) > 1 else None), keys


# ---------------------------------------------------------------------- NVIDIA's answer


def _claims(token: str, keys: nras.GpuKeys, at: int, policy: rules.Policy) -> dict:
    """The claims of one of NRAS's tokens, verified up to a pinned certificate. ``ValueError`` when
    the key it names did not sign it. Every other reason lies with NRAS's answer, its key set or this
    computer's clock, none of which the evidence decides: ``VerifierUnavailable``."""
    try:
        return jwks.verify_token(token, keys.document, anchors=policy.anchors, now=at).claims
    except nras._UNREADABLE as exc:
        why = str(exc)
    if why == "token signature is invalid: InvalidSignatureError":
        raise ValueError("NVIDIA's answer is not signed by the key it names")
    if why == "token has expired":
        raise VerifierUnavailable(
            "NVIDIA's answer has already expired by this computer's clock: set the clock and try "
            "again"
        )
    if why.endswith("reaches no pinned anchor"):
        raise UpdateRequired(
            f"NVIDIA signs its answers with a certificate this version does not know: {UPDATE}"
        )
    raise VerifierUnavailable(
        f"NVIDIA's answer cannot be verified with NVIDIA's key list ({why[:200]}): {TRY_AGAIN}"
    )


def _missed_claims(detached: dict[str, str], leg: rules.LegSpec, policy: rules.Policy) -> str:
    """For the message of a refusal: which required claims the device tokens miss."""
    missed = nras.missed_claims(policy, leg, detached)
    return "; ".join(list(dict.fromkeys(f"{name} {claim}" for name, claim, *_ in missed))[:8])


def _not_judged(detached: dict[str, str]) -> set[str]:
    """The tokens in which NVIDIA says that it judges the report only in a newer claims version."""
    details = {
        name: nras._token_claims(token).get("x-nvidia-error-details")
        for name, token in detached.items()
    }
    return {
        name
        for name, detail in details.items()
        if isinstance(detail, dict) and detail.get("code") == NEWER_CLAIMS_VERSION
    }


def _excuse(
    leg: rules.LegSpec, what: str, devices: Sequence[Device], detached: dict[str, str], version: str
) -> tuple[Callable[..., bool], VerifierUnavailable]:
    """What an answer may miss and still be no verdict rather than a refusal, and that outcome:
    the claims a token leaves out because NVIDIA judges its report only in a newer claims version, and
    the signature and freshness of NVIDIA's own revocation answer."""
    waiting = _not_judged(detached)

    def excused(name: str, claim: str, field: str | None, value: Any) -> bool:
        return field in nras.REVOCATION_ANSWER or (
            name in waiting and claim in NOT_JUDGED and value is None
        )

    if not waiting:
        return excused, VerifierUnavailable(f"{nras.NO_REVOCATION_ANSWER}: {TRY_AGAIN}")
    # A report with a header is newer than this package, any other one older than NVIDIA's service.
    headed = any(
        gpu_report.has_header(device.report)
        for index, device in enumerate(devices)
        if f"{leg.key_prefix}{index}" in waiting
    )
    return excused, UpdateRequired(
        f"NVIDIA judges the {what} only in a claims version newer than {version}: "
        f"{UPDATE if headed else NEWER_DRIVER}"
    )


def check_answer(
    leg: rules.LegSpec,
    body: bytes,
    nonce: str,
    devices: Sequence[Device],
    keys: nras.GpuKeys,
    at: int,
    claims_version: str = nras.CLAIMS_VERSION,
) -> None:
    """Step 3 of the module docstring for one of NRAS's answers, received at ``at`` to a request for
    ``claims_version``. Raises ``ValueError`` or, when the cause lies with NRAS or the clock,
    ``VerifierUnavailable``."""
    policy = load_policy(claims_version)
    try:
        value = load_json(body, "NVIDIA's answer", nras.MAX_ANSWER_BYTES, nras.GpuVerdictError)
        eat = json.dumps([["JWT", ""], {leg.verifier_name: value}])
        overall, detached = rules.parse_eat(eat, leg.verifier_name)
    except ValueError:
        raise VerifierUnavailable(
            f"NVIDIA's attestation service answered something other than a verdict: {TRY_AGAIN}"
        ) from None
    version = _claims(overall, keys, at, policy).get("x-nvidia-ver")
    for token in detached.values():
        _claims(token, keys, at, policy)
    if version != policy.claims_version:
        raise UpdateRequired(
            f"NVIDIA answers in version {ascii(version)[:40]}, not in the "
            f"{policy.claims_version} it was asked for: {UPDATE}"
        )
    what = "GPUs" if leg is rules.GPU_LEG else "NVSwitches"

    def appraise_under(applied: rules.Policy) -> rules.LegAppraisal:
        return rules.appraise_eat(
            eat,
            leg=leg,
            nonce=nonce,
            identities=[device.identity for device in devices],
            policy=applied,
            jwks=keys.document,
            jwks_origin=nras.NRAS_ORIGIN,
            expected_iss=nras.NRAS_ISSUER,
            now=at,
        )

    undecided = None
    try:
        appraisal = appraise_under(policy)
    except nras._UNREADABLE as exc:
        excused, undecided = _excuse(leg, what, devices, detached, policy.claims_version)
        appraisal = nras.appraise_the_rest(appraise_under, policy, leg, detached, excused)
        if appraisal is None:
            missed = _missed_claims(detached, leg, policy)
            raise ValueError(
                f"NVIDIA's verdict does not accept the {what}: {exc}"
                + (f" (not as required: {missed})" if missed else "")
            ) from None
    submods = appraisal.eat["submods"]
    for name, token in detached.items():
        if submods[name] != nras._digest_of(token):
            raise ValueError(f"NVIDIA's overall token does not name the token of {name}")
    for device, appraised in zip(devices, appraisal.devices):
        chip = nras._identity_chip(device.identity)
        if (
            appraised.claims.get("ueid") != device.identity.leaf_certificate_serial
            or appraised.claims.get("hwmodel") != chip
        ):
            raise ValueError(f"NVIDIA's token for {device.name} names another device")
    refused = nras.time_refusal(
        [overall, *detached.values()], keys.document, appraisal.eat["kids"], at
    )
    if undecided is not None:
        raise undecided
    if refused is not None:
        raise VerifierUnavailable(f"{refused[1]}: set the clock and try again")


async def nvidia_verdict(
    evidence: Any,
    nonce: str,
    timeout: float,
    *,
    gpu_count: int,
    nvswitch_evidence: Sequence[Any] = (),
) -> str:
    """The attested multi-GPU mode of the GPUs (module docstring); ``nonce`` is the 64 lower-case
    hex characters their reports must answer, ``gpu_count`` how many GPUs there must be. The exchange
    with NRAS ends after ``timeout`` seconds, or after ``EXCHANGE_SECONDS`` when that is more."""
    accepted = read_evidence(evidence, nonce, nvswitch_evidence, gpu_count=gpu_count)
    bound = max(timeout, EXCHANGE_SECONDS)
    try:
        gpu_answer, switch_answer, key_set = await asyncio.wait_for(ask(accepted), bound)
    except asyncio.TimeoutError:
        raise VerifierUnavailable(
            f"no answer from NVIDIA's attestation service within {bound:g} s: {TRY_AGAIN}"
        ) from None
    at = _now()
    try:
        keys = nras.parse_gpu_keys(key_set)
    except ValueError:
        raise VerifierUnavailable(
            f"NVIDIA's attestation service answered something other than its key list: {TRY_AGAIN}"
        ) from None
    answers = [(rules.GPU_LEG, gpu_answer, accepted.gpus, accepted.claims_version)]
    if switch_answer is not None:
        answers.append((rules.SWITCH_LEG, switch_answer, accepted.switches, nras.CLAIMS_VERSION))
    # A refusal in either answer comes before no verdict in the other, and an update before asking
    # again.
    undecided = []
    for leg, body, devices, version in answers:
        try:
            check_answer(leg, body, nonce, devices, keys, at, version)
        except VerifierUnavailable as exc:
            undecided.append(exc)
    if undecided:
        raise next((exc for exc in undecided if isinstance(exc, UpdateRequired)), undecided[0])
    return accepted.mode
