"""NVIDIA's verdict on an inference instance's GPUs, asked of NVIDIA and checked in this process:
check I7's input. The GPU rule is chosen by the GPUs' architecture (``gpu_mode``): Hopper sets take
``ppcie-per-gpu`` (NVIDIA's per-GPU verdict), one Hopper GPU on a row of one the policy's ``none``
(single-GPU passthrough), Blackwell sets the audited ``nvle`` mode, and any other architecture or a
mix none.

The caller asks NVIDIA's Remote Attestation Service (NRAS) itself and records the bytes; this
module opens no connection:

- ``gpu_verdict``: ``POST NRAS_ATTEST_URL`` with ``Content-Type: application/json`` and the body
  ``gpu_request(gpu_evidence, nonce)``, every GPU of the instance in one request. The body is
  NVIDIA SDK 2.7.3's remote attester's (``gpu/attest_gpu_remote.py`` ``build_payload``)::

      {"nonce": <n hex>, "evidence_list": [{"evidence", "certificate"}, ...],
       "arch": <the entries' architecture>, "claims_version": "3.0"}

  as ``json.dumps`` writes it. The claims version is "4.0" when the reports' opaque data has the
  header ``gpu_report`` describes: NVIDIA judges those reports only from that version on. A header
  of another version than the known one is no verdict, and NVIDIA is not asked. The nonce is the one
  each GPU report's SPDM request carries: the key binding ``n = sha256(nonce + e2e_pubkey)``
  (``common.key_binding``), which is REPORTDATA[0:32] before VM image 1.6.0 and the first input of
  the bound value from 1.6.0 (``report_data``), so the GPU evidence answers the same challenge as the
  instance's key.
  ``/v4``: NRAS answers claims versions 3.0 and 4.0 only there. NRAS needs no key.
- ``gpu_keys``: ``GET NRAS_JWKS_URL``, AFTER the ``gpu_verdict`` answers it is to verify. NRAS
  rotates its signing key every few minutes and keeps about two days of keys, so a set fetched
  after the answers names every key they were signed with.

``appraise`` then decides from those bytes and the recorded time of the answer, with no network,
what the Chutes API's GPU verifier (``chutes-nvattest --multi-gpu-mode ppcie-per-gpu
--expected-gpu-count N`` for Hopper, ``--multi-gpu-mode nvle`` for Blackwell) decides after NRAS,
with that verifier's own appraisal code (the ``nvattest`` copies):

1. the GPU evidence in canonical form: 1-64 entries of exactly ``certificate``, ``evidence`` and
   ``arch`` (one architecture), canonical base64, each certificate a PEM chain naming a device
   identity (``chain.chain_identity``), no certificate or identity twice;
2. each report's SPDM request carries ``n`` (``report_nonce_refusal``, read here, not left to
   NVIDIA's claim alone), and the recorded request is ``gpu_request`` of this evidence under
   ``n``, byte for byte (at most ``MAX_REQUEST_BYTES``), so NVIDIA judged exactly these reports
   under this nonce, in the claims version their layout takes;
3. NRAS answered HTTP 200 with ``[["JWT", <overall token>], {"GPU-<i>": <token>, ...}]``;
4. ``policy.appraise_eat`` under the packaged policy of the claims version asked for
   (``load_policy``) with the recorded key set at the recorded time: every token verified through its
   key's ``x5c`` up to a pinned NRAS intermediate (004 or 005), that claims version, NVIDIA's overall
   verdict true, the nonce on every token, every per-GPU claim the policy requires, no NRAS warning.
   The policy of 4.0 has the same rules, and requires that every GPU token states the version and
   that NVIDIA's revocation answer for each certificate chain is signed and fresh
   (``REVOCATION_ANSWER``). When these two claims are all that an answer misses there is no verdict:
   they say nothing about the GPU. In 4.0 ``measres`` also covers NVIDIA's reference values for
   fields of the opaque data;
5. beyond the policy: the overall token and every GPU token are NRAS's (``iss`` is
   ``NRAS_ISSUER``), and the overall token's ``submods`` name each GPU's token by the sha256 of
   its text; at the recorded time of the answer (within ``CLOCK_SKEW_SECONDS``) every token was
   issued (``iat``, ``nbf``) and every certificate of each signing key's ``x5c`` is valid; and each
   GPU's token names that GPU's leaf certificate (``ueid`` = its serial) and its identity
   certificate's chip (``hwmodel``), the model ``gpu_model_refusal`` compared with the row;
6. the rule for the GPUs' one architecture (step 1 refuses a mix; an architecture without a
   rule is refused here, before NVIDIA's answer is read), with ``expected_gpu_count`` the matched
   measurement row's ``gpu_count`` and the GPUs' device identity certificates:

   - HOPPER: ``policy.apply_gpu_mode_rules`` in mode ``ppcie-per-gpu``: exactly that many GPUs,
     distinct identities, and every GPU HOPPER and signing FEATURE_FLAG PPCIE
     (OPAQUE_DATA_VERSION >= 1) and PROTECTED_PCIE_STATUS 0xaa; and a whole Protected-PCIe board:
     the row's count is ``HOPPER_FABRIC_GPUS`` (8) and every GPU signs (SWITCH_PDI) links to the
     same ``HOPPER_FABRIC_SWITCHES`` (4) distinct NVSwitches;
   - HOPPER where the row's count is 1: the count and distinct-identity rules, then
     ``policy.apply_gpu_mode_rules`` in mode ``none``: exactly one GPU, signing FEATURE_FLAG SPT
     (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa;
   - BLACKWELL: the same count and distinct-identity rules (the policy's own, as
     ``ppcie-per-gpu``'s ``gpu_count: "expected"`` and ``distinct_device_certificates`` apply
     them), then ``policy.apply_gpu_mode_rules`` in mode ``nvle`` as audited: every GPU BLACKWELL
     and signing FEATURE_FLAG MPT (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa;
     or the one-GPU form (``SINGLE_GPU_RULES``, in the policy's own terms and applied by its own
     functions): exactly one GPU, BLACKWELL and signing FEATURE_FLAG SPT
     (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa. Such an instance is a pod on 1
     of its TDX VM's GPUs: the VM and that GPU are attested, the VM's other GPUs and the other
     chutes' pods that share the VM are not checked. One GPU where the row's count is not 1 is
     read as the one-GPU form, and so is one GPU signing SPT where it is 1; every other count or
     mode is refused;

   then ``apply_switch_mode_rules`` with no switch evidence: NVSwitch evidence is never sent to
   NRAS or appraised here (``SWITCH_EVIDENCE``). The verdict names mode ``nvle`` for both
   Blackwell forms, with the row's count as ``expected_gpu_count``.

The verdict is ``pass``, ``fail`` (a decided negative, NVIDIA's own false verdict included) or
``unavailable`` (no verdict: no answer, an answer other than HTTP 200, no key set, an expected GPU
count the mode cannot take, a report whose opaque data has a header of an unknown version, or an
answer that lacks nothing but signed and fresh revocation answers). Only ``pass`` passes I7. What each
rule does not check is its scope sentence (``SCOPE_TEXTS``): for Hopper the NVSwitches and the
Protected-PCIe setup between the GPUs, for Blackwell the NVLink encryption between the GPUs, the
NVSwitches and the host's NVLink fabric management; for the one-GPU form (``NVLE_ONE_GPU``) the VM's
other GPUs and the other chutes' pods that share the VM.
"""

from __future__ import annotations

import base64
import binascii
import copy
import functools
import hashlib
import importlib.resources
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import ModuleType
from typing import Any, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from chutes_attest.inference_evidence import gpu_report
from chutes_attest.inference_evidence.common import InferenceEvidenceError, load_json

NRAS_HOST = "nras.attestation.nvidia.com"
NRAS_ORIGIN = f"https://{NRAS_HOST}"
NRAS_ATTEST_URL = f"{NRAS_ORIGIN}/v4/attest/gpu"
NRAS_JWKS_URL = f"{NRAS_ORIGIN}/.well-known/jwks.json"
NRAS_ISSUER = NRAS_ORIGIN
# The claims version asked for: 3.0, or 4.0 for reports whose opaque data has a header
# (``gpu_report.has_header``).
CLAIMS_VERSION = "3.0"
CLAIMS_VERSION_4 = "4.0"
# The GPU rule by the GPUs' architecture (the API's GPU verifier's modes of these names): any
# other architecture has none, and is refused.
PPCIE_PER_GPU_MODE = "ppcie-per-gpu"
NVLE_MODE = "nvle"
GPU_MODE_BY_ARCHITECTURE = {"HOPPER": PPCIE_PER_GPU_MODE, "BLACKWELL": NVLE_MODE}
# One Hopper GPU on a row of one: the policy's mode of a GPU passed through on its own.
SINGLE_HOPPER_MODE = "none"
# The count and certificate rules ``ppcie-per-gpu`` carries in the policy, applied as they are to
# ``nvle`` too (the policy's ``nvle`` takes no count of its own).
COUNT_RULES = {"gpu_count": "expected", "distinct_device_certificates": True}
VERIFIER = "nras"
# NVSwitch evidence is never sent to NRAS or appraised here (a bound quote binds it; I4).
SWITCH_EVIDENCE = "not appraised"
# The packaged appraisal policy (``nvattest/policy/gpu_claims_v3.json``, version 3, the Chutes
# API's GPU verifier's policy): its digest is pinned here and moves with the API's.
POLICY_SHA256 = "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e"
# The policy for claims version 4.0, for this profile and for GPU instances (``gpu_nras``). It accepts
# a GPU that meets the rules of version 3, whose token states claims version 4.0, and for whose
# certificate chains the token states ``REVOCATION_ANSWER``.
POLICY_4_RESOURCE = "policy/gpu_claims_v4.json"
POLICY_4_SHA256 = "ad727a357b0d417c9f6e109636b30e074b714cbc22e125e5d1258d2d829a4db1"
# What NVIDIA states of its own revocation answer for a certificate chain: signed by its responder,
# and an answer to the nonce it sent.
REVOCATION_ANSWER = frozenset(
    {"x-nvidia-cert-ocsp-response-valid", "x-nvidia-cert-ocsp-nonce-matches"}
)
NO_REVOCATION_ANSWER = (
    "NVIDIA got no signed and fresh answer on whether the GPUs' certificates are revoked"
)
GPU_ITEM_KEYS = frozenset({"certificate", "evidence", "arch"})
MAX_GPUS = 64
MAX_ARCHITECTURE = 64
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_ANSWER_BYTES = 4 * 1024 * 1024
MAX_KEYS_BYTES = 4 * 1024 * 1024
MAX_DETAIL = 1500
NONCE_HEX = re.compile(r"[0-9a-f]{64}")
RESULTS = ("pass", "fail", "unavailable")
LABEL = "GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set"
# The one-GPU Blackwell form (module docstring, step 6), in the policy's own terms: exactly one
# GPU, BLACKWELL, FEATURE_FLAG SPT read with OPAQUE_DATA_VERSION >= 1, no PROTECTED_PCIE_STATUS
# 0xaa, no switch evidence. Applied by nv-attest's ``apply_gpu_mode_rules`` and
# ``apply_switch_mode_rules`` (``_OneGpuRules``); its refusals name ``ONE_GPU_LABEL``.
SPT = "SPT"
SINGLE_GPU_RULES: dict[str, Any] = {
    "architecture": "BLACKWELL",
    "min_opaque_data_version": 1,
    "feature_flag": SPT,
    "refuse_protected_pcie_status": ["aa"],
    "switch_evidence": "forbidden",
    "gpu_count": "expected",
    "distinct_device_certificates": True,
}
ONE_GPU_LABEL = f"{NVLE_MODE} (one GPU, {SPT})"
# The device model of each Chutes GPU type (a measurement row's ``expected_gpus``): the chip its
# device identity certificate names (the first word of the common name, which NRAS signs as
# ``hwmodel``) and, from Blackwell on, the chip its report's ``CHIP_INFO`` names (None: Hopper
# reports carry none). A GPU of another model than the row's types fails I7 (``gpu_model_refusal``).
GPU_MODELS: dict[str, tuple[str, str | None]] = {
    "h100": ("GH100", None),
    "h100_nvl": ("GH100", None),
    "h100_sxm": ("GH100", None),
    "h800": ("GH100", None),
    "h200": ("GH100", None),
    "h20": ("GH100", None),
    "b200": ("GB100", "GB100"),
    "b300": ("GB110", "GB110"),
    "pro_6000": ("GB20X", "GB202"),
    "5090": ("GB20X", "GB202"),
}
# Hopper's ``ppcie-per-gpu`` takes a whole Protected-PCIe board: exactly ``HOPPER_FABRIC_GPUS``
# GPUs, each signing (``SWITCH_PDI``) links to the same ``HOPPER_FABRIC_SWITCHES`` distinct
# NVSwitches. The NVSwitches' own reports are not appraised (``SWITCH_EVIDENCE``).
HOPPER_FABRIC_GPUS = 8
HOPPER_FABRIC_SWITCHES = 4
# The SPDM GET_MEASUREMENTS request's nonce (bytes 4-35 of each report).
SPDM_NONCE_START = 4
SPDM_NONCE_END = 36
# The clock difference allowed between NRAS and the recorded time of its answer, for the tokens'
# ``iat`` and ``nbf`` and the signing certificates' validity at that time.
CLOCK_SKEW_SECONDS = 60
# ``SCOPE_TEXTS``' key for the one-GPU form's sentence: a sentence key, not a mode (the verdict's
# mode stays ``nvle``).
NVLE_ONE_GPU = "nvle-one-gpu"
# The GPU scope sentence per rule: what was checked and what was not. Hopper's states the
# per-GPU verdict. Blackwell's states what ``nvle`` and the count and certificate rules check (each
# GPU's NVIDIA verdict; BLACKWELL; FEATURE_FLAG MPT; the row's count; distinct device
# certificates) and what nothing here checks: no per-link NVLink attestation exists (only each
# GPU's signed mode flag), NVSwitch evidence is not appraised, and the host's fabric manager is
# outside every check. The one-GPU form's (``NVLE_ONE_GPU``) states that the instance is a pod on
# 1 of its TDX VM's GPUs; the VM and that GPU are attested, the VM's other GPUs and the other
# chutes' pods that share the VM are not checked.
SCOPE_TEXTS = {
    SINGLE_HOPPER_MODE: (
        "NVIDIA's verdict on its GPU, the only one the matched measurement names. The GPU's signed "
        "report names NVIDIA's single-GPU passthrough mode (SPT)."
    ),
    PPCIE_PER_GPU_MODE: (
        "NVIDIA's verdict on each of its GPUs. The GPUs run in NVIDIA's Protected-PCIe multi-GPU "
        "mode; the NVSwitches and the Protected-PCIe setup between the GPUs were not checked."
    ),
    NVLE_MODE: (
        "NVIDIA's verdict on each of its GPUs. The GPUs are Blackwell GPUs whose signed reports "
        "name NVIDIA's multi-GPU passthrough mode (MPT), exactly the matched measurement's GPU "
        "count, each with its own device certificate; the NVLink encryption between the GPUs, "
        "the NVSwitches and the host's NVLink fabric management were not checked."
    ),
    NVLE_ONE_GPU: (
        "This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured "
        "image) and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and "
        "the other chutes' pods that share the VM are not checked."
    ),
}


def shared_vm(gpu_count: Any, expected_gpu_count: Any) -> str | None:
    """The shared VM a one-GPU form's verdict names, from its counts: "shared VM: 1 of N GPUs
    attested" for one GPU where the row's count N is more (None otherwise: the row's count is
    the instance's)."""
    if (
        gpu_count == 1
        and isinstance(expected_gpu_count, int)
        and not isinstance(expected_gpu_count, bool)
        and expected_gpu_count > 1
    ):
        return f"shared VM: 1 of {expected_gpu_count} GPUs attested"
    return None


class GpuVerdictError(InferenceEvidenceError):
    code = "gpu_verdict_refused"


# ------------------------------------------------------------------------------ the inputs


@dataclass(frozen=True)
class GpuKeys:
    """NRAS's key set as recorded (the ``gpu_keys`` answer): its exact bytes, their sha256 and the
    parsed set."""

    raw: bytes
    sha256: str
    document: dict[str, Any]

    @property
    def count(self) -> int:
        return len(self.document["keys"])


def parse_gpu_keys(body: bytes) -> GpuKeys:
    """The ``gpu_keys`` answer: strict JSON, at most ``MAX_KEYS_BYTES``, an object whose ``keys``
    is a non-empty list. Which keys verify which token is ``appraise``'s. Raises
    ``GpuVerdictError``."""
    value = load_json(body, "NRAS's key set", MAX_KEYS_BYTES, GpuVerdictError)
    if not isinstance(value, dict) or not isinstance(value.get("keys"), list) or not value["keys"]:
        raise GpuVerdictError("NRAS's key set is not an object with a non-empty keys list")
    return GpuKeys(raw=bytes(body), sha256=hashlib.sha256(bytes(body)).hexdigest(), document=value)


@dataclass(frozen=True)
class GpuAnswer:
    """One ``gpu_verdict`` call as recorded, and the run's ``gpu_keys`` answer: what ``appraise``
    reads. ``request`` the body sent; ``status`` NRAS's HTTP status (None: no answer, ``error``
    says why); ``body`` its answer; ``answered_at`` the recorded time of the answer in Unix
    seconds (a token must not have expired by then); ``keys`` the run's key set (None: none was
    recorded)."""

    request: bytes
    status: int | None
    body: bytes
    answered_at: int
    keys: GpuKeys | None
    error: str | None = None


def _canonical_base64(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or not value or not value.isascii():
        raise GpuVerdictError(f"{what} is not base64 text")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise GpuVerdictError(f"{what} is not base64") from None
    if not data or base64.b64encode(data).decode("ascii") != value:
        raise GpuVerdictError(f"{what} is not canonical base64")
    return data


def _entries(gpu_evidence: Any) -> list[Mapping[str, Any]]:
    """The GPU entries in canonical form (step 1, without the certificate chains)."""
    if not isinstance(gpu_evidence, (list, tuple)) or not 1 <= len(gpu_evidence) <= MAX_GPUS:
        raise GpuVerdictError(f"the GPU evidence is not a list of 1..{MAX_GPUS} entries")
    architecture: str | None = None
    for index, entry in enumerate(gpu_evidence):
        if not isinstance(entry, Mapping) or set(entry) != GPU_ITEM_KEYS:
            raise GpuVerdictError(
                f"GPU {index}'s entry is not exactly certificate, evidence and arch"
            )
        _canonical_base64(entry["certificate"], f"GPU {index}'s certificate")
        _canonical_base64(entry["evidence"], f"GPU {index}'s report")
        arch = entry["arch"]
        if not isinstance(arch, str) or not 1 <= len(arch) <= MAX_ARCHITECTURE:
            raise GpuVerdictError(f"GPU {index} names no architecture")
        if architecture is None:
            architecture = arch
        elif arch != architecture:
            raise GpuVerdictError("the GPU entries name different architectures")
    return list(gpu_evidence)


def canonical_entries(
    gpu_evidence: Sequence[Mapping[str, Any]], nonce: str
) -> list[Mapping[str, Any]]:
    """The GPU entries when they and ``nonce`` are in canonical form; else ``GpuVerdictError``."""
    if not isinstance(nonce, str) or not NONCE_HEX.fullmatch(nonce):
        raise GpuVerdictError("the GPU nonce is not 64 lower-case hex characters")
    return _entries(gpu_evidence)


def request_claims_version(entries: Sequence[Mapping[str, Any]]) -> str:
    """The claims version NVIDIA is asked for about these canonical entries: ``CLAIMS_VERSION_4``
    when their reports' opaque data has a header, else ``CLAIMS_VERSION``. The device signs what
    decides it. The GPUs of one machine run under one driver, which writes one layout, so entries of
    both are refused (``GpuVerdictError``). Raises ``gpu_report.UnknownLayout``."""
    headers = set()
    for index, entry in enumerate(entries):
        name = f"GPU {index}'s report"
        try:
            headers.add(gpu_report.has_header(base64.b64decode(entry["evidence"]), name))
        except gpu_report.spdm.SpdmError as exc:
            raise GpuVerdictError(f"{name} is refused: {exc}") from None
    if len(headers) != 1:
        raise GpuVerdictError("the GPUs' reports have opaque data in different layouts")
    return CLAIMS_VERSION_4 if headers.pop() else CLAIMS_VERSION


def gpu_request(gpu_evidence: Sequence[Mapping[str, Any]], nonce: str) -> bytes:
    """The ``gpu_verdict`` request body (module docstring) for these GPU entries under ``nonce``
    (``n`` in lower-case hex), at most ``MAX_REQUEST_BYTES``. Raises ``GpuVerdictError`` for
    entries that are not in canonical form, or a body over the limit, and
    ``gpu_report.UnknownLayout`` for a report NVIDIA cannot be asked about by this version."""
    entries = canonical_entries(gpu_evidence, nonce)
    payload = {
        "nonce": nonce,
        "evidence_list": [
            {"evidence": entry["evidence"], "certificate": entry["certificate"]}
            for entry in entries
        ],
        "arch": entries[0]["arch"],
        "claims_version": request_claims_version(entries),
    }
    body = json.dumps(payload).encode("utf-8")
    if len(body) > MAX_REQUEST_BYTES:
        raise GpuVerdictError(f"the NRAS request would exceed {MAX_REQUEST_BYTES} bytes")
    return body


def report_nonce_refusal(gpu_evidence: Sequence[Mapping[str, Any]], nonce: str) -> str | None:
    """Why the GPU reports do not answer ``nonce`` (``n`` in hex), or None: each report's SPDM
    GET_MEASUREMENTS request (its first ``spdm.REQUEST_LENGTH`` bytes) carries the nonce at bytes
    4-35, checked here and not left to NVIDIA's ``report-nonce-match`` claim alone."""
    expected = bytes.fromhex(nonce) if isinstance(nonce, str) and NONCE_HEX.fullmatch(nonce) else None
    if expected is None:
        return "the GPU nonce is not 64 lower-case hex characters"
    for index, entry in enumerate(gpu_evidence):
        try:
            report = base64.b64decode(entry["evidence"], validate=True)
        except (binascii.Error, ValueError, TypeError, KeyError):
            return f"GPU {index} carries no base64 report"
        if len(report) < SPDM_NONCE_END or report[SPDM_NONCE_START:SPDM_NONCE_END] != expected:
            return f"GPU {index}'s report does not answer the key binding (SPDM request nonce)"
    return None


def _identity_chip(identity: Any) -> str:
    """The chip the device identity certificate names: its common name's first word
    (``GH100 A01 GSP BROM``: GH100)."""
    words = str(identity.identity_certificate_cn).split()
    return words[0] if words else ""


def gpu_model_refusal(
    gpu_evidence: Sequence[Mapping[str, Any]], gpu_types: Sequence[str]
) -> str | None:
    """Why these GPUs are not of the row's GPU types (``gpu_types``, a measurement row's
    ``expected_gpus``), or None. Each GPU's device identity certificate must name the chip of one
    of the types (``GPU_MODELS``) and, for a type with a ``CHIP_INFO``, its report must name that
    chip exactly once. Read from the evidence before NVIDIA is asked; after NVIDIA's answer,
    ``appraise`` requires each GPU's NRAS-signed ``hwmodel`` to be that identity's chip, and the
    report is the one NVIDIA verified the device's signature on. Raises
    ``gpu_report.UnknownLayout`` for a report this version cannot read."""
    chain_module = _nvattest()[2]
    wanted = [GPU_MODELS.get(str(name).lower()) for name in gpu_types]
    for index, entry in enumerate(gpu_evidence):
        try:
            identity = chain_module.chain_identity(
                base64.b64decode(entry["certificate"], validate=True)
            )
            report = gpu_report.parse_gpu_report(
                base64.b64decode(entry["evidence"], validate=True), f"GPU {index}'s report"
            )
        except gpu_report.UnknownLayout:
            raise
        except (*_UNREADABLE, binascii.Error) as exc:
            return f"GPU {index}'s certificate chain or report cannot be read: {str(exc)[:200]}"
        model, chip = _identity_chip(identity), report.chip_name
        if not any(
            known is not None and known[0] == model and known[1] in (None, chip)
            for known in wanted
        ):
            return (
                f"GPU {index} is a {ascii(model)[:40]} (CHIP_INFO {ascii(chip)[:40]}), not a GPU "
                f"of the row's types {sorted(str(name) for name in gpu_types)}"
            )
    return None


# ------------------------------------------------------------------------------ the policy


def _nvattest() -> Tuple[ModuleType, ModuleType, ModuleType, ModuleType, ModuleType]:
    """``(policy, jwks, chain, spdm, environment)`` of the copies (imported on first use: ``jwks``
    imports PyJWT)."""
    from chutes_attest.inference_evidence.nvattest import chain, environment, jwks, policy, spdm

    return policy, jwks, chain, spdm, environment


@functools.cache
def load_policy(claims_version: str = CLAIMS_VERSION) -> Any:
    """The packaged appraisal policy for answers in ``claims_version`` (nv-attest's ``Policy``); its
    sha256 must be ``POLICY_SHA256`` or ``POLICY_4_SHA256`` (a packaging defect raises, never a
    verdict)."""
    policy_module = _nvattest()[0]
    if claims_version == CLAIMS_VERSION_4:
        raw = (importlib.resources.files("chutes_attest") / POLICY_4_RESOURCE).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != POLICY_4_SHA256:
            raise RuntimeError(
                f"the packaged GPU policy of claims version 4.0 is {digest}, not the pinned "
                f"{POLICY_4_SHA256}"
            )
        return policy_module.Policy(document=json.loads(raw), sha256=digest)
    policy = policy_module.load_policy()
    if policy.sha256 != POLICY_SHA256:
        raise RuntimeError(
            f"the packaged GPU appraisal policy is {policy.sha256}, not the pinned {POLICY_SHA256}"
        )
    return policy


def missed_claims(
    policy: Any, leg: Any, detached: Mapping[str, str]
) -> list[tuple[str, str, str | None, Any]]:
    """``(token, claim, field, value)`` for everything the policy requires of a device and its token
    does not state; ``field`` is one of a certificate chain's, else None."""
    matches = _nvattest()[0]._matches
    missed = []
    for name, token in sorted(detached.items()):
        claims = _token_claims(token)
        for claim, expected in policy.document[leg.required].items():
            value = claims.get(claim)
            if isinstance(expected, dict) and isinstance(value, dict):
                missed += [
                    (name, claim, field, value.get(field))
                    for field, wanted in expected.items()
                    if not matches(value.get(field), wanted)
                ]
            elif not matches(value, expected):
                missed.append((name, claim, None, value))
    return missed


def appraise_the_rest(
    appraise_under: Callable[[Any], Any],
    policy: Any,
    leg: Any,
    detached: Mapping[str, str],
    excused: Callable[[str, str, str | None, Any], bool],
) -> Any:
    """For an answer that failed ``appraise_under(policy)``: its appraisal under the policy without
    the claims it misses, when ``excused`` holds for each of them on every device; else None. NVIDIA's
    overall verdict is false when one of them is, so it is left out too. Everything else must hold."""
    try:
        missed = missed_claims(policy, leg, detached)
        if not missed or not all(excused(*miss) for miss in missed):
            return None
        document = copy.deepcopy(policy.document)
        document["overall_required"] = {}
        for _name, claim, field, _value in missed:
            if field is None:
                document[leg.required].pop(claim, None)
            else:
                document[leg.required][claim].pop(field, None)
        return appraise_under(replace(policy, document=document))
    except (*_UNREADABLE, IndexError):
        return None


# ------------------------------------------------------------------------------ the verdict


@dataclass(frozen=True)
class GpuVerdict:
    """``appraise``'s verdict on one instance's GPUs. ``result`` (``RESULTS``) and a one-line
    ``detail``; ``nonce`` the challenge ``n``; ``gpu_count`` the GPU entries; ``evidence_sha256s``
    the sha256 of each report appraised, in the evidence's order; ``expected_gpu_count`` the row's
    count the rule took; ``policy_sha256`` the policy applied and ``token_kid`` the overall
    token's key (None when no appraisal ran, or the overall token did not verify);
    ``answer_sha256`` and ``keys_sha256`` the bytes appraised; ``appraised`` whether NVIDIA's
    answer was appraised at all (False: no answer, no key set, or input refused before);
    ``mode`` the rule the GPUs' architecture takes (None: evidence refused before the rule was
    chosen, or an architecture without a rule); ``one_gpu`` whether step 6 applied a one-GPU form
    (``nvle``'s ``SINGLE_GPU_RULES``, or ``SINGLE_HOPPER_MODE``); ``clock_behind`` whether the verdict is ``unavailable``
    because a token or signing certificate was not yet valid at the time of the answer (the local
    clock is behind NVIDIA's); ``claims_version`` the claims version NVIDIA was asked for."""

    result: str
    detail: str
    nonce: str
    gpu_count: int
    evidence_sha256s: tuple[str, ...]
    expected_gpu_count: int | None
    policy_sha256: str | None
    token_kid: str | None
    answer_sha256: str | None
    keys_sha256: str | None
    appraised: bool
    mode: str | None = None
    one_gpu: bool = False
    clock_behind: bool = False
    claims_version: str = CLAIMS_VERSION

    @property
    def label(self) -> str:
        return LABEL

    @property
    def shared_vm(self) -> str | None:
        """For a passed one-GPU form on a row of more GPUs, the shared VM it names (``shared_vm``,
        module function); None otherwise."""
        if self.result != "pass" or not self.one_gpu:
            return None
        return shared_vm(self.gpu_count, self.expected_gpu_count)

    @property
    def scope_text(self) -> str | None:
        """The GPU scope sentence for the rule applied (``SCOPE_TEXTS``; None without a rule).
        The one-GPU form's (``NVLE_ONE_GPU``) states that the pod's GPU is attested, so only a
        passed one-GPU form has it (None for a refused one)."""
        if self.mode is None:
            return None
        if self.one_gpu:
            text = SCOPE_TEXTS[NVLE_ONE_GPU if self.mode == NVLE_MODE else self.mode]
            return text if self.result == "pass" else None
        return SCOPE_TEXTS.get(self.mode)

    def attested(self) -> dict[str, Any] | None:
        """For a passed verdict, what it attests: ``{"attested": n, "of": N, "mode": mode,
        "one_gpu": bool}``, n GPUs attested of the matched row's N, under the rule ``mode``
        (``nvle`` for both Blackwell forms, ``none`` for one Hopper GPU; ``one_gpu`` names a one-GPU
        form). None otherwise.
        A client sets its own policy on it (a pod on 1 of 8 GPUs, say)."""
        if self.result != "pass" or self.mode is None:
            return None
        return {
            "attested": self.gpu_count,
            "of": self.expected_gpu_count,
            "mode": self.mode,
            "one_gpu": self.one_gpu,
        }

    def record(self) -> dict[str, Any] | None:
        """What an instance verdict records of the GPU appraisal: None when NVIDIA's answer was
        not appraised."""
        if not self.appraised or self.mode is None:
            return None
        return {
            "verifier": VERIFIER,
            "mode": self.mode,
            "expected_gpu_count": self.expected_gpu_count,
            "switch_evidence": SWITCH_EVIDENCE,
            "claims_version": self.claims_version,
            "policy_sha256": self.policy_sha256,
            "token_kid": self.token_kid,
        }


class _Refused(Exception):
    def __init__(self, result: str, detail: str, *, clock_behind: bool = False) -> None:
        super().__init__(detail)
        self.result = result
        self.detail = detail
        self.clock_behind = clock_behind


# What nv-attest's code may raise on bytes it cannot read, besides its own refusals.
# ``cryptography`` raises ``DuplicateExtension`` (a certificate naming one extension twice) and
# ``UnsupportedGeneralNameType`` outside ``ValueError``, when a certificate's extensions are read:
# a GPU entry's chain (``chain.chain_identity``) or a key's ``x5c`` (``jwks.verify_token``); and
# ``InvalidVersion`` outside ``ValueError`` when it loads a certificate of a version other than
# v1 or v3.
_UNREADABLE = (
    ValueError,
    TypeError,
    KeyError,
    UnsupportedAlgorithm,
    x509.DuplicateExtension,
    x509.UnsupportedGeneralNameType,
    x509.InvalidVersion,
)


def _digest_of(token: str) -> list[Any]:
    return ["DIGEST", ["SHA-256", hashlib.sha256(token.encode("ascii")).hexdigest()]]


class _OneGpuRules:
    """``SINGLE_GPU_RULES`` as a policy of one mode, for nv-attest's rule functions (which read a
    mode's rules through ``policy.mode``)."""

    def mode(self, name: str) -> dict[str, Any]:
        return SINGLE_GPU_RULES


def gpu_mode(architecture: Any, expected_gpu_count: Any) -> str | None:
    """The rule for GPUs of ``architecture`` on a row of ``expected_gpu_count``; None without one."""
    if architecture == "HOPPER" and type(expected_gpu_count) is int and expected_gpu_count == 1:
        return SINGLE_HOPPER_MODE
    return GPU_MODE_BY_ARCHITECTURE.get(architecture)


def one_gpu_form(mode: str | None, gpu_reports: Sequence[Any], expected_gpu_count: Any) -> bool:
    """Whether step 6 reads these parsed GPU reports (nv-attest ``spdm.parse_gpu_report``) as
    ``nvle``'s one-GPU form: one GPU where the row's count is not 1, or one GPU signing SPT
    where it is (module docstring)."""
    return (
        mode == NVLE_MODE
        and len(gpu_reports) == 1
        and (expected_gpu_count != 1 or gpu_reports[0].feature_flag == SPT)
    )


def apply_gpu_rule(
    mode: str,
    *,
    architectures: Sequence[str],
    gpu_reports: Sequence[Any],
    expected_gpu_count: int,
    device_certificate_sha256s: Sequence[str],
    switch_reports: Sequence[Any] = (),
    policy: Any = None,
) -> bool:
    """Step 6 (module docstring): the rule for the GPUs' one architecture over the parsed GPU
    reports, with the row's ``expected_gpu_count`` and the GPUs' device identity certificate
    digests. Returns whether it applied a one-GPU form. Raises nv-attest's
    ``PolicyError`` with the refusal (``MisconfiguredError`` for a count the mode cannot take)."""
    policy_module = _nvattest()[0]
    policy = load_policy() if policy is None else policy
    reports = list(gpu_reports)
    architectures = list(architectures)
    certificates = list(device_certificate_sha256s)
    if one_gpu_form(mode, reports, expected_gpu_count):
        rules = _OneGpuRules()
        policy_module.apply_gpu_mode_rules(
            rules,
            ONE_GPU_LABEL,
            architectures=architectures,
            gpu_reports=reports,
            expected_gpu_count=1,
            device_certificate_sha256s=certificates,
        )
        policy_module.apply_switch_mode_rules(
            rules, ONE_GPU_LABEL, gpu_reports=reports, switch_reports=list(switch_reports)
        )
        return True
    if mode in (NVLE_MODE, SINGLE_HOPPER_MODE):
        # The count and certificate rules exactly as ``ppcie-per-gpu``'s policy entry has them
        # applied (nv-attest's own code), before the mode's per-GPU rules, as there.
        policy_module._apply_count_rules(
            COUNT_RULES,
            mode,
            gpu_reports=reports,
            expected_gpu_count=expected_gpu_count,
            device_certificate_sha256s=certificates,
        )
    policy_module.apply_gpu_mode_rules(
        policy,
        mode,
        architectures=architectures,
        gpu_reports=reports,
        expected_gpu_count=(
            expected_gpu_count if policy.requires_expected_gpu_count(mode) else None
        ),
        device_certificate_sha256s=certificates,
    )
    policy_module.apply_switch_mode_rules(
        policy, mode, gpu_reports=reports, switch_reports=list(switch_reports)
    )
    return mode == SINGLE_HOPPER_MODE


def _token_claims(token: str) -> dict[str, Any]:
    """The claims of a token ``appraise_eat`` has verified (read again, never trusted
    unverified)."""
    payload = token.split(".")[1]
    value = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return value if isinstance(value, dict) else {}


def time_refusal(
    tokens: Sequence[str], jwks_document: Any, kids: Sequence[str], at: int
) -> tuple[str, str] | None:
    """``(result, why)`` when NVIDIA's verified tokens were not valid at ``at`` (the recorded time
    of the answer, in Unix seconds), or None. Each token's ``iat`` and its ``nbf`` (when it has
    one) must be no later than ``at``, and every certificate of each signing key's ``x5c`` valid at
    ``at``, each within ``CLOCK_SKEW_SECONDS``. A certificate no longer valid, or a malformed time,
    is ``fail``; otherwise a token or certificate not yet valid at ``at`` is ``unavailable`` (the
    local clock is behind NVIDIA's: no verdict). Every token and certificate is read, so a
    ``fail`` is never hidden by an ``unavailable``. (The token verification itself checks the
    certificates at the token's own ``iat``.)"""
    jwks_module = _nvattest()[1]
    behind: str | None = None
    for token in tokens:
        claims = _token_claims(token)
        for name in ("iat", "nbf"):
            value = claims.get(name)
            if name == "nbf" and value is None:
                continue
            if type(value) is not int:
                return "fail", f"an NRAS token's {name} is not an integer"
            if value > at + CLOCK_SKEW_SECONDS and behind is None:
                behind = (
                    f"an NRAS token's {name} is after the time of its answer: the local clock is "
                    "behind NVIDIA's"
                )
    for kid in kids:
        try:
            certificates, _digests = jwks_module._certificates(
                jwks_module._key_for(jwks_document, kid), kid
            )
        except jwks_module.TokenError as exc:
            return "fail", f"the key of an NRAS token cannot be read again: {exc}"
        for position, certificate in enumerate(certificates):
            before = int(certificate.not_valid_before_utc.timestamp())
            after = int(certificate.not_valid_after_utc.timestamp())
            where = f"x5c[{position}] of NRAS key {ascii(kid)[:40]}"
            if at > after + CLOCK_SKEW_SECONDS:
                return "fail", f"{where} is no longer valid at the time of the answer"
            if at < before - CLOCK_SKEW_SECONDS and behind is None:
                behind = (
                    f"{where} is not yet valid at the time of the answer: the local clock is "
                    "behind NVIDIA's"
                )
    return None if behind is None else ("unavailable", behind)


def device_binding_refusal(
    claims: Sequence[Mapping[str, Any]], identities: Sequence[Any]
) -> str | None:
    """Why a GPU's verified token does not name that GPU, or None: each token's ``ueid`` is its
    leaf certificate's serial and its ``hwmodel`` its identity certificate's chip (the model
    ``gpu_model_refusal`` compared with the row). ``claims`` are the devices' recorded claims, in
    the order of ``identities``."""
    for index, (device, identity) in enumerate(zip(claims, identities)):
        if device.get("ueid") is None or device.get("ueid") != identity.leaf_certificate_serial:
            return f"GPU {index}'s token does not name its leaf certificate (ueid)"
        if device.get("hwmodel") != _identity_chip(identity):
            return (
                f"GPU {index}'s token names model {ascii(device.get('hwmodel'))[:40]}, not its "
                f"identity certificate's {ascii(_identity_chip(identity))[:40]}"
            )
    return None


def hopper_fabric_refusal(reports: Sequence[Any]) -> str | None:
    """Why these parsed Hopper GPU reports are not one Protected-PCIe board, or None: every GPU
    signs (``SWITCH_PDI``) links to the same ``HOPPER_FABRIC_SWITCHES`` distinct NVSwitches."""
    fabrics = {report.switch_pdi_set() for report in reports}
    if len(fabrics) != 1 or len(next(iter(fabrics))) != HOPPER_FABRIC_SWITCHES:
        return (
            f"the {len(reports)} HOPPER GPUs do not each sign links to the same "
            f"{HOPPER_FABRIC_SWITCHES} NVSwitches (SWITCH_PDI): not one Protected-PCIe board"
        )
    return None


def token_expiry(body: bytes) -> int | None:
    """The ``exp`` of the overall token in an NRAS answer ``appraise`` passed, or None when it
    cannot be read. Read only after the appraisal verified the token."""
    try:
        value = load_json(body, "NRAS's answer", MAX_ANSWER_BYTES, GpuVerdictError)
        expiry = _token_claims(value[0][1]).get("exp")
    except (GpuVerdictError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        return None
    return expiry if type(expiry) is int else None


def appraise(
    gpu_evidence: Sequence[Mapping[str, Any]],
    nonce: str,
    answer: GpuAnswer,
    *,
    expected_gpu_count: int,
    policy: Any = None,
) -> GpuVerdict:
    """NVIDIA's verdict on these GPU entries under ``nonce`` (``n`` in hex), checked
    (module docstring, steps 1-6). ``expected_gpu_count`` is the matched measurement row's
    ``gpu_count``; ``policy`` defaults to the packaged one of the claims version asked for
    (``load_policy``); tests pass a policy with a test anchor. Never raises for what NVIDIA, Chutes or
    the record supplied: every outcome is a verdict."""
    policy_module, jwks_module, chain_module, spdm_module, environment = _nvattest()
    given, version = policy, CLAIMS_VERSION
    policy = load_policy(version) if given is None else given
    reports: list[bytes] = []
    if isinstance(gpu_evidence, (list, tuple)):
        for entry in gpu_evidence:
            try:
                reports.append(base64.b64decode(entry["evidence"], validate=True))
            except (binascii.Error, ValueError, TypeError, KeyError):
                reports = []
                break
    digests = tuple(hashlib.sha256(report).hexdigest() for report in reports)
    count = len(gpu_evidence) if isinstance(gpu_evidence, (list, tuple)) else 0
    state: dict[str, Any] = {"kid": None, "appraised": False, "mode": None, "one_gpu": False}

    def verdict(result: str, detail: str, clock_behind: bool = False) -> GpuVerdict:
        return GpuVerdict(
            result=result,
            detail=detail[:MAX_DETAIL],
            nonce=nonce,
            gpu_count=count,
            evidence_sha256s=digests,
            expected_gpu_count=expected_gpu_count,
            policy_sha256=policy.sha256,
            token_kid=state["kid"],
            answer_sha256=(
                hashlib.sha256(answer.body).hexdigest() if answer.status is not None else None
            ),
            keys_sha256=answer.keys.sha256 if answer.keys is not None else None,
            appraised=state["appraised"],
            mode=state["mode"],
            one_gpu=state["one_gpu"],
            clock_behind=clock_behind,
            claims_version=version,
        )

    try:
        # 1-2. The evidence in canonical form, and the request NVIDIA judged.
        unknown = None
        try:
            expected = gpu_request(gpu_evidence, nonce)
            version = request_claims_version(gpu_evidence)
            policy = load_policy(version) if given is None else given
        except gpu_report.UnknownLayout as exc:
            unknown = str(exc)
        except GpuVerdictError as exc:
            raise _Refused("fail", f"the GPU evidence is refused: {exc}") from None
        identities = []
        certificates = []
        for index, entry in enumerate(gpu_evidence):
            pem = base64.b64decode(entry["certificate"], validate=True)
            certificates.append(pem)
            try:
                identities.append(chain_module.chain_identity(pem))
            except _UNREADABLE as exc:
                raise _Refused(
                    "fail", f"GPU {index}'s certificate chain names no device identity: {exc}"
                ) from None
        if len(set(certificates)) != len(certificates):
            raise _Refused("fail", "the GPU evidence repeats a device certificate")
        refused_nonce = report_nonce_refusal(gpu_evidence, nonce)
        if refused_nonce is not None:
            raise _Refused("fail", refused_nonce)
        if unknown is not None:
            raise _Refused("unavailable", unknown)
        if policy.claims_version != version:
            raise _Refused(
                "unavailable",
                f"the policy given is of claims version {policy.claims_version}, and these reports "
                f"take {version}",
            )
        if bytes(answer.request) != expected:
            raise _Refused(
                "fail",
                "the recorded NRAS request is not these GPUs' evidence under the key binding "
                f"(nv-attest's request form, claims version {version})",
            )
        # The rule for the GPUs' one architecture (step 1 refused a mix).
        architecture = gpu_evidence[0]["arch"]
        mode = gpu_mode(architecture, expected_gpu_count)
        if mode is None:
            raise _Refused(
                "fail",
                f"no GPU rule takes architecture {ascii(architecture)[:40]} (HOPPER: "
                f"{PPCIE_PER_GPU_MODE}, BLACKWELL: {NVLE_MODE})",
            )
        state["mode"] = mode
        if mode == PPCIE_PER_GPU_MODE and expected_gpu_count != HOPPER_FABRIC_GPUS:
            raise _Refused(
                "fail",
                f"mode {mode} takes a whole Protected-PCIe board of {HOPPER_FABRIC_GPUS} Hopper "
                f"GPUs; the row's GPU count is {expected_gpu_count!r}",
            )
        # 3. NVIDIA's answer and the key set.
        if answer.status is None:
            raise _Refused("unavailable", f"NRAS gave no answer ({answer.error or 'no detail'})")
        if answer.status != 200:
            raise _Refused("unavailable", f"NRAS answered HTTP {answer.status}")
        if answer.keys is None:
            raise _Refused("unavailable", "no NRAS key set is recorded to verify the answer with")
        if not policy_module.valid_expected_gpu_count(expected_gpu_count):
            raise _Refused(
                "unavailable",
                f"the row's GPU count {expected_gpu_count!r} is not one mode {mode} can take",
            )
        try:
            value = load_json(answer.body, "NRAS's answer", MAX_ANSWER_BYTES, GpuVerdictError)
        except GpuVerdictError as exc:
            raise _Refused("fail", str(exc)) from None
        state["appraised"] = True
        leg = policy_module.GPU_LEG
        eat = json.dumps([["JWT", ""], {leg.verifier_name: value}])
        try:
            overall, detached = policy_module.parse_eat(eat, leg.verifier_name)
        except policy_module.PolicyError as exc:
            raise _Refused("fail", f"NRAS's answer is not its token list: {exc}") from None
        try:
            state["kid"] = jwks_module.verify_token(
                overall, answer.keys.document, anchors=policy.anchors, now=answer.answered_at
            ).kid
        except _UNREADABLE:
            pass  # appraise_eat names the reason
        # 4. nv-attest's appraisal of every token at the recorded time.
        def appraise_under(applied: Any) -> Any:
            return policy_module.appraise_eat(
                eat,
                leg=leg,
                nonce=nonce,
                identities=identities,
                policy=applied,
                jwks=answer.keys.document,
                jwks_origin=NRAS_ORIGIN,
                now=answer.answered_at,
            )

        no_revocation_answer = False
        try:
            appraisal = appraise_under(policy)
        except policy_module.PolicyError as exc:
            appraisal = appraise_the_rest(
                appraise_under,
                policy,
                leg,
                detached,
                lambda _name, _claim, field, _value: field in REVOCATION_ANSWER,
            )
            if appraisal is None:
                raise _Refused("fail", f"NVIDIA's answer fails the appraisal: {exc}") from None
            # No verdict, like a clock behind NVIDIA's (below): only once every later rule passed.
            no_revocation_answer = True
        except _UNREADABLE as exc:
            # A key set or token ``cryptography`` cannot read (a malformed extension, say) is a
            # decided negative like any token that does not verify, never an exception.
            raise _Refused(
                "fail", f"NVIDIA's answer cannot be verified: {type(exc).__name__}: {exc}"
            ) from None
        # 5. Beyond the policy: every token is NRAS's, and the overall token names each GPU token.
        top = _token_claims(overall)
        if top.get("iss") != NRAS_ISSUER or appraisal.iss != NRAS_ISSUER:
            raise _Refused("fail", f"the overall token's issuer is not {NRAS_ISSUER}")
        submods = top.get("submods")
        for name, token in sorted(detached.items()):
            if not isinstance(submods, dict) or submods.get(name) != _digest_of(token):
                raise _Refused("fail", f"the overall token's digest of {name} is not its token's")
        # 5b. At the time of the answer: every token issued (``iat``, ``nbf``) and every signing
        # key's certificates valid; each GPU's token names its own leaf certificate (``ueid`` = the
        # leaf's serial) and its identity's chip (``hwmodel``).
        refused_time = time_refusal(
            [overall, *(token for _name, token in sorted(detached.items()))],
            answer.keys.document,
            appraisal.eat["kids"],
            answer.answered_at,
        )
        if refused_time is not None and refused_time[0] == "fail":
            raise _Refused(*refused_time)
        # A clock behind NVIDIA's gives no verdict, but only once every later rule passed: a
        # decided failure is never reported as a clock to set.
        clock_behind = refused_time is not None
        refused_binding = device_binding_refusal(
            [device.claims for device in appraisal.devices], identities
        )
        if refused_binding is not None:
            raise _Refused("fail", refused_binding)
        # 6. The rule for the GPUs' architecture.
        try:
            parsed = [gpu_report.parse_gpu_report(report) for report in reports]
        except spdm_module.SpdmError as exc:
            raise _Refused("fail", f"a GPU report is refused: {exc}") from None
        certificate_sha256s = [i.device_certificate_sha256 for i in identities]
        state["one_gpu"] = mode == SINGLE_HOPPER_MODE or one_gpu_form(
            mode, parsed, expected_gpu_count
        )
        try:
            apply_gpu_rule(
                mode,
                architectures=[entry["arch"] for entry in gpu_evidence],
                gpu_reports=parsed,
                expected_gpu_count=expected_gpu_count,
                device_certificate_sha256s=certificate_sha256s,
                policy=policy,
            )
        except policy_module.PolicyError as exc:
            raise _Refused("fail", str(exc)) from None
        except environment.MisconfiguredError as exc:  # pragma: no cover - checked above
            raise _Refused("unavailable", str(exc)) from None
        refused_fabric = hopper_fabric_refusal(parsed) if mode == PPCIE_PER_GPU_MODE else None
        if refused_fabric is not None:
            raise _Refused("fail", refused_fabric)
        if no_revocation_answer:
            raise _Refused("unavailable", NO_REVOCATION_ANSWER)
        if clock_behind:
            raise _Refused("unavailable", refused_time[1], clock_behind=True)
    except _Refused as refused:
        return verdict(refused.result, refused.detail, refused.clock_behind)
    claims = [device.claims for device in appraisal.devices]
    drivers = sorted({str(c.get("driver_version")) for c in claims})
    vbioses = sorted({str(c.get("vbios_version")) for c in claims})
    verified = (
        f"NRAS's verdict on {count} GPUs verifies (claims {version}, overall true, "
        f"{len(appraisal.eat['kids'])} signing key(s), each up to a pinned anchor, measres "
        f"success, driver {', '.join(drivers)}, VBIOS {', '.join(vbioses)}); mode {mode}: "
    )
    if state["one_gpu"]:
        # A pod on 1 of its TDX VM's GPUs: a row of more names the shared VM, a row of 1 its own
        # count (module docstring).
        shared = shared_vm(count, expected_gpu_count)
        head = f"{verified[:-2]}, {shared} (SPT): " if shared else verified
        counted = "" if shared else f"the row's {expected_gpu_count}, "
        return verdict(
            "pass",
            f"{head}1 {architecture} GPU signing single-GPU passthrough mode SPT (not 0xaa), "
            f"{counted}its own device certificate, switch evidence absent",
        )
    signed = (
        f"{count} HOPPER GPUs signing PPCIE and 0xaa and links to the same "
        f"{HOPPER_FABRIC_SWITCHES} NVSwitches"
        if mode == PPCIE_PER_GPU_MODE
        else f"{count} BLACKWELL GPUs signing MPT (not 0xaa)"
    )
    return verdict(
        "pass",
        f"{verified}{signed}, the row's {expected_gpu_count}, distinct device certificates, "
        "switch evidence absent",
    )


__all__ = [
    "CLAIMS_VERSION",
    "CLAIMS_VERSION_4",
    "GPU_MODE_BY_ARCHITECTURE",
    "LABEL",
    "NRAS_ATTEST_URL",
    "NRAS_ISSUER",
    "NRAS_JWKS_URL",
    "NVLE_MODE",
    "NVLE_ONE_GPU",
    "ONE_GPU_LABEL",
    "SCOPE_TEXTS",
    "POLICY_4_SHA256",
    "POLICY_SHA256",
    "PPCIE_PER_GPU_MODE",
    "REVOCATION_ANSWER",
    "SINGLE_GPU_RULES",
    "SINGLE_HOPPER_MODE",
    "SPT",
    "GpuAnswer",
    "GpuKeys",
    "GpuVerdict",
    "GpuVerdictError",
    "apply_gpu_rule",
    "appraise",
    "appraise_the_rest",
    "canonical_entries",
    "device_binding_refusal",
    "gpu_mode",
    "gpu_model_refusal",
    "gpu_request",
    "hopper_fabric_refusal",
    "load_policy",
    "missed_claims",
    "one_gpu_form",
    "parse_gpu_keys",
    "report_nonce_refusal",
    "request_claims_version",
    "shared_vm",
    "time_refusal",
    "token_expiry",
]
