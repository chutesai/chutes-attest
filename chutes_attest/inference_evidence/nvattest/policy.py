"""The packaged appraisal policy and the relying-party appraisal of NRAS EATs.

It covers the switch leg and the device-signed multi-GPU mode rules: the ``nvle`` rules, ``from-evidence``, the
``none`` rule's ``MPT`` refusal, and the ``none`` rule's requirement of ``FEATURE_FLAG`` SPT with
``OPAQUE_DATA_VERSION`` >= 1 of every GPU the policy does not name PCIe-only (on NVLink parts an absent flag cannot
show SPT against MPT).

The SDK-free verification adds:
- the pinned signer anchors (``signer.x5c_anchor_sha256s``, required and non-empty): every token verifies through its
  ``x5c`` up to one of them (:func:`chutes_attest.inference_evidence.nvattest.jwks.verify_token`);
- the explicit mode ``ppcie-per-gpu``, NVIDIA's verdict on each GPU of a Protected-PCIe placement that comes without
  switch evidence: every GPU HOPPER and signing FEATURE_FLAG ``PPCIE`` (OPAQUE_DATA_VERSION >= 1) and
  PROTECTED_PCIE_STATUS 0xAA, exactly the caller's expected GPU count, distinct device identity certificates, no switch
  evidence admitted and its absence recorded in the result. The NVSwitches and the Protected-PCIe setup between the GPUs
  are not checked; the strict ``protected-pcie`` mode is unchanged, and ``from-evidence`` never selects either mode.

``attest()`` truthiness is necessary, not sufficient: every token of the EAT is signature-verified against the one
JWKS snapshot and appraised against the packaged policy ``policy/gpu_claims_v3.json``, whose sha256 is emitted
with every result and pinned by every consumer. Any miss is a :class:`PolicyError`: a decided negative (exit 1).
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from chutes_attest.inference_evidence.nvattest.chain import ChainIdentity
from chutes_attest.inference_evidence.nvattest.environment import MisconfiguredError
from chutes_attest.inference_evidence.nvattest.jwks import TokenError, verify_token
from chutes_attest.inference_evidence.nvattest.spdm import (
    FEATURE_FLAG_NAMES,
    GpuReport,
    SwitchReport,
    status_hex,
    status_value,
)

POLICY_PACKAGE = "chutes_attest.inference_evidence.nvattest"
POLICY_RESOURCE = "policy/gpu_claims_v3.json"
POLICY_SCHEMA = "chutes.nvattest-appraisal-policy"
POLICY_VERSION = 3
CLAIMS_VERSION = "3.0"
MAX_ISSUER_LENGTH = 256
MAX_VERSION_LENGTH = 64
MAX_RECORDED_LENGTH = 128
MAX_KIDS = 16
BINDING_MODES = frozenset({"record", "require"})
BINDING_NAMES = ("hwmodel_matches_identity_cn", "ueid_matches_leaf_serial")
IDENTITY_CLAIMS = ("hwmodel", "ueid", "oemid")
CERT_CHAIN_FIELDS = (
    "x-nvidia-cert-status",
    "x-nvidia-cert-ocsp-status",
    "x-nvidia-cert-revocation-reason",
    "x-nvidia-cert-expiration-date",
)
WARNING_CLAIM = "x-nvidia-attestation-warning"

MULTI_GPU_MODES = ("none", "protected-pcie", "nvle", "from-evidence", "ppcie-per-gpu")
# The rule sets the packaged policy defines (``from-evidence`` is a selection among them, not a rule set).
POLICY_MODES = frozenset({"none", "protected-pcie", "nvle", "ppcie-per-gpu"})
# Modes a caller names explicitly: ``from-evidence`` never selects them.
EXPLICIT_ONLY_MODES = frozenset({"protected-pcie", "ppcie-per-gpu"})
POLICY_MODE_RULE_KEYS = frozenset(
    {
        "architecture",
        "min_opaque_data_version",
        "feature_flag",
        "refuse_feature_flags",
        "protected_pcie_status",
        "refuse_protected_pcie_status",
        "switch_evidence",
        "switch_protected_pcie_status",
        "switch_lock_status",
        "unless_pcie_only",
        "pcie_only_chips",
        "gpu_count",
        "distinct_device_certificates",
    }
)
# ``gpu_count: "expected"``: the evidence carries exactly the GPU count the caller expects (the placement's).
GPU_COUNT_EXPECTED = "expected"
MAX_EXPECTED_GPU_COUNT = 64
SHA256_HEX_LENGTH = 64
# The rules a mode's ``unless_pcie_only`` may hold (every GPU the mode's ``pcie_only_chips`` does not name must also
# meet them) and the keys of one ``pcie_only_chips`` entry.
UNLESS_PCIE_ONLY_RULE_KEYS = frozenset({"min_opaque_data_version", "feature_flag"})
PCIE_ONLY_CHIP_KEYS = frozenset({"architecture", "chip_info"})
MAX_CHIP_FIELD_LENGTH = 64
POLICY_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "version",
        "claims_version",
        "overall_required",
        "require_eat_nonce",
        "require_iss_consistency",
        "expected_issuer",
        "device_required",
        "device_required_present",
        "device_recorded",
        "refuse_warnings",
        "device_bindings",
        "signer",
        "switch_required",
        "switch_required_present",
        "switch_recorded",
        "switch_bindings",
        "modes",
        "from_evidence",
        "topology",
    }
)


class PolicyError(ValueError):
    """The EAT or the device-signed reports miss the appraisal policy (decided negative, exit 1)."""


@dataclass(frozen=True)
class LegSpec:
    """The policy sections and result names of one NRAS leg (GPU or NVSwitch)."""

    name: str
    verifier_name: str
    key_prefix: str
    required: str
    required_present: str
    recorded: str
    bindings: str
    present_results: dict = field(default_factory=dict)
    chain_results: dict = field(default_factory=dict)


GPU_LEG = LegSpec(
    name="gpu",
    verifier_name="REMOTE_GPU_CLAIMS",
    key_prefix="GPU-",
    required="device_required",
    required_present="device_required_present",
    recorded="device_recorded",
    bindings="device_bindings",
    present_results={
        "x-nvidia-gpu-driver-version": "driver_version",
        "x-nvidia-gpu-vbios-version": "vbios_version",
    },
    chain_results={
        "x-nvidia-gpu-attestation-report-cert-chain": "report",
        "x-nvidia-gpu-driver-rim-cert-chain": "driver_rim",
        "x-nvidia-gpu-vbios-rim-cert-chain": "vbios_rim",
    },
)
SWITCH_LEG = LegSpec(
    name="switch",
    verifier_name="REMOTE_SWITCH_CLAIMS",
    key_prefix="SWITCH-",
    required="switch_required",
    required_present="switch_required_present",
    recorded="switch_recorded",
    bindings="switch_bindings",
    present_results={"x-nvidia-switch-bios-version": "bios_version"},
    chain_results={
        "x-nvidia-switch-attestation-report-cert-chain": "report",
        "x-nvidia-switch-bios-rim-cert-chain": "bios_rim",
    },
)


@dataclass(frozen=True)
class Policy:
    document: dict
    sha256: str

    @property
    def version(self) -> int:
        return self.document["version"]

    @property
    def claims_version(self) -> str:
        return self.document["claims_version"]

    def mode(self, name: str) -> dict:
        return self.document["modes"][name]

    @property
    def anchors(self) -> frozenset[str]:
        """The pinned signer anchors: sha256 of the DER of each admitted ``x5c`` anchor certificate."""

        return frozenset(self.document["signer"]["x5c_anchor_sha256s"])

    def requires_expected_gpu_count(self, mode: str) -> bool:
        """Whether a mode's rules need the caller's expected GPU count (``gpu_count: "expected"``)."""

        rules = self.document["modes"].get(mode)
        return isinstance(rules, dict) and rules.get("gpu_count") == GPU_COUNT_EXPECTED


def policy_bytes() -> bytes:
    return (importlib.resources.files(POLICY_PACKAGE) / POLICY_RESOURCE).read_bytes()


def _policy_misconfigured(why: str) -> MisconfiguredError:
    return MisconfiguredError(f"packaged appraisal policy is invalid: {why}")


def _validate_leg_sections(document: dict, leg: LegSpec) -> None:
    required = document.get(leg.required)
    if not isinstance(required, dict) or not required:
        raise _policy_misconfigured(f"{leg.required} is not a non-empty object")
    present = document.get(leg.required_present)
    if not isinstance(present, list) or set(present) != set(leg.present_results):
        raise _policy_misconfigured(
            f"{leg.required_present} names claims this build does not emit"
        )
    recorded = document.get(leg.recorded)
    if not isinstance(recorded, list) or not set(recorded) <= set(
        IDENTITY_CLAIMS
    ) | set(leg.chain_results):
        raise _policy_misconfigured(
            f"{leg.recorded} names claims this build does not record"
        )
    bindings = document.get(leg.bindings)
    if (
        not isinstance(bindings, dict)
        or set(bindings) != set(BINDING_NAMES)
        or not set(bindings.values()) <= BINDING_MODES
    ):
        raise _policy_misconfigured(f"{leg.bindings} is not a binding-mode object")


def _validate_pcie_only_rules(name: str, rules: dict) -> None:
    """``unless_pcie_only`` and ``pcie_only_chips`` come together, in their audited shapes."""

    if ("unless_pcie_only" in rules) != ("pcie_only_chips" in rules):
        raise _policy_misconfigured(
            f"mode {name} states only half of its PCIe-only exemption"
        )
    if "unless_pcie_only" not in rules:
        return
    required = rules["unless_pcie_only"]
    if (
        not isinstance(required, dict)
        or not required
        or not set(required) <= UNLESS_PCIE_ONLY_RULE_KEYS
        or (
            "feature_flag" in required
            and required["feature_flag"] not in FEATURE_FLAG_NAMES.values()
        )
        or (
            "min_opaque_data_version" in required
            and (
                type(required["min_opaque_data_version"]) is not int
                or required["min_opaque_data_version"] < 1
            )
        )
    ):
        raise _policy_misconfigured(
            f"mode {name} unless_pcie_only is not the audited rule shape"
        )
    chips = rules["pcie_only_chips"]
    if (
        not isinstance(chips, list)
        or not all(
            isinstance(entry, dict)
            and set(entry) == PCIE_ONLY_CHIP_KEYS
            and all(
                _short_string(entry[key], MAX_CHIP_FIELD_LENGTH)
                for key in PCIE_ONLY_CHIP_KEYS
            )
            for entry in chips
        )
        or len({(entry["architecture"], entry["chip_info"]) for entry in chips})
        != len(chips)
    ):
        raise _policy_misconfigured(
            f"mode {name} pcie_only_chips is not a list of distinct architecture and chip pairs"
        )


def validate_policy_document(document: Any) -> None:
    if not isinstance(document, dict) or set(document) != POLICY_TOP_LEVEL_KEYS:
        raise _policy_misconfigured("unexpected top-level keys")
    if document["schema"] != POLICY_SCHEMA or document["version"] != POLICY_VERSION:
        raise _policy_misconfigured("schema or version is not the audited one")
    if document["claims_version"] != CLAIMS_VERSION:
        raise _policy_misconfigured("claims version is not 3.0")
    if document["overall_required"] != {"x-nvidia-overall-att-result": True}:
        raise _policy_misconfigured("overall_required is not the audited rule")
    for flag in ("require_eat_nonce", "require_iss_consistency", "refuse_warnings"):
        if document[flag] is not True:
            raise _policy_misconfigured(f"{flag} must be true")
    issuer = document["expected_issuer"]
    if issuer is not None and (not isinstance(issuer, str) or not issuer):
        raise _policy_misconfigured(
            "expected_issuer must be null or a non-empty string"
        )
    signer = document["signer"]
    if (
        not isinstance(signer, dict)
        or set(signer) != {"jwks_origin", "kids", "x5c_anchor_sha256s"}
        or not isinstance(signer["kids"], list)
        or not isinstance(signer["x5c_anchor_sha256s"], list)
    ):
        raise _policy_misconfigured("signer is not the audited shape")
    anchors = signer["x5c_anchor_sha256s"]
    if (
        not anchors
        or len(set(anchors)) != len(anchors)
        or not all(
            isinstance(anchor, str)
            and len(anchor) == SHA256_HEX_LENGTH
            and not set(anchor) - set("0123456789abcdef")
            for anchor in anchors
        )
    ):
        raise _policy_misconfigured(
            "signer.x5c_anchor_sha256s is not a non-empty list of distinct lowercase sha256 values"
        )
    for leg in (GPU_LEG, SWITCH_LEG):
        _validate_leg_sections(document, leg)
    modes = document["modes"]
    if not isinstance(modes, dict) or set(modes) != POLICY_MODES:
        raise _policy_misconfigured(
            "modes must define exactly none, protected-pcie, nvle and ppcie-per-gpu"
        )
    for name, rules in modes.items():
        if not isinstance(rules, dict) or not set(rules) <= POLICY_MODE_RULE_KEYS:
            raise _policy_misconfigured(f"mode {name} carries unknown rules")
        if rules.get("switch_evidence") not in ("required", "forbidden"):
            raise _policy_misconfigured(
                f"mode {name} does not state its switch evidence"
            )
        if "gpu_count" in rules and rules["gpu_count"] != GPU_COUNT_EXPECTED:
            raise _policy_misconfigured(f'mode {name} gpu_count is not "expected"')
        if (
            "distinct_device_certificates" in rules
            and rules["distinct_device_certificates"] is not True
        ):
            raise _policy_misconfigured(
                f"mode {name} distinct_device_certificates is not true"
            )
        _validate_pcie_only_rules(name, rules)
    selection = document["from_evidence"]
    if (
        not isinstance(selection, dict)
        or set(selection)
        != {
            "refuse_feature_flags",
            "refuse_protected_pcie_status",
            "select",
            "refuse_mixed",
        }
        or selection["refuse_mixed"] is not True
        or not isinstance(selection["select"], dict)
        or set(selection["select"]) != {"MPT", "SPT", "absent"}
        or not set(selection["select"].values()) <= set(modes)
        or set(selection["select"].values()) & EXPLICIT_ONLY_MODES
    ):
        raise _policy_misconfigured("from_evidence is not the audited selection")
    if document["topology"] != {"bijection": True, "exclude_zero_pdis": True}:
        raise _policy_misconfigured("topology is not the audited rule")


def load_policy(data: Optional[bytes] = None) -> Policy:
    raw = policy_bytes() if data is None else data
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise _policy_misconfigured("not JSON") from exc
    validate_policy_document(document)
    return Policy(document=document, sha256=hashlib.sha256(raw).hexdigest())


def _matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, bool):
        return actual is expected
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            _matches(actual.get(key), value) for key, value in expected.items()
        )
    return type(actual) is type(expected) and actual == expected


def _short_string(value: Any, limit: int) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= limit


def parse_eat(token_text: Any, verifier_name: str) -> tuple[str, dict]:
    """``(overall_jwt, detached)`` from the SDK's EAT in its real ``_create_eat`` layout.

    ``eat[0]`` is ``["JWT", <SDK-local HS256 JWT>]`` and is otherwise IGNORED (never a trust input); ``eat[1]`` is
    ``{verifier_name: <NRAS response>}`` and the NRAS response is ``[["JWT", overall_jwt], {"<prefix><i>": jwt}]``.
    """

    if not isinstance(token_text, str) or not token_text:
        raise PolicyError("the SDK returned no EAT")
    try:
        eat = json.loads(token_text)
    except ValueError as exc:
        raise PolicyError("the EAT is not JSON") from exc
    if not isinstance(eat, list) or len(eat) != 2:
        raise PolicyError("the EAT is not a two-element list")
    local = eat[0]
    if not (
        isinstance(local, list)
        and len(local) == 2
        and local[0] == "JWT"
        and isinstance(local[1], str)
    ):
        raise PolicyError("the EAT's first element is not the SDK's JWT pair")
    verifier_claims = eat[1]
    if not isinstance(verifier_claims, dict) or set(verifier_claims) != {verifier_name}:
        raise PolicyError(f"the EAT carries no {verifier_name} (and nothing else)")
    remote = verifier_claims[verifier_name]
    if not isinstance(remote, list) or len(remote) != 2:
        raise PolicyError("the NRAS response is not a two-element list")
    head, detached = remote
    if not (
        isinstance(head, list)
        and len(head) == 2
        and head[0] == "JWT"
        and isinstance(head[1], str)
    ):
        raise PolicyError("the NRAS response carries no overall JWT")
    if not isinstance(detached, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in detached.items()
    ):
        raise PolicyError("the NRAS detached tokens are not a string map")
    return head[1], dict(detached)


@dataclass
class DeviceAppraisal:
    token_key: str
    claims: dict
    bindings: dict


@dataclass
class LegAppraisal:
    iss: str
    eat: dict
    devices: list[DeviceAppraisal]


def _verified(token: str, jwks: dict, what: str, policy: Policy, now: Optional[int]):
    try:
        return verify_token(token, jwks, anchors=policy.anchors, now=now)
    except TokenError as exc:
        raise PolicyError(f"{what}: {exc}") from exc


def _recorded_claims(claims: dict, leg: LegSpec, policy: Policy, where: str) -> dict:
    recorded = policy.document[leg.recorded]
    block: dict = {
        "measres": claims.get("measres"),
        "secboot": claims.get("secboot"),
        "dbgstat": claims.get("dbgstat"),
    }
    for claim_name, result_name in leg.present_results.items():
        block[result_name] = claims[claim_name]
    for name in IDENTITY_CLAIMS:
        if name not in recorded:
            continue
        value = claims.get(name)
        if value is None:
            continue
        if not _short_string(value, MAX_RECORDED_LENGTH):
            raise PolicyError(
                f"{where}: {name} is not a string of at most {MAX_RECORDED_LENGTH} characters"
            )
        block[name] = value
    cert_status: dict = {}
    for claim_name, result_name in leg.chain_results.items():
        if claim_name not in recorded:
            continue
        chain_block = claims.get(claim_name)
        if not isinstance(chain_block, dict):
            raise PolicyError(f"{where}: {claim_name} is not an object")
        entry = {}
        for field_name in CERT_CHAIN_FIELDS:
            if field_name not in chain_block:
                continue
            value = chain_block[field_name]
            if value is not None and not (
                isinstance(value, str) and len(value) <= MAX_RECORDED_LENGTH
            ):
                raise PolicyError(
                    f"{where}: {claim_name}.{field_name} is not a short string"
                )
            entry[field_name] = value
        cert_status[result_name] = entry
    block["cert_status"] = cert_status
    return block


def _bindings(claims: dict, identity: ChainIdentity) -> dict:
    hwmodel = claims.get("hwmodel")
    ueid = claims.get("ueid")
    return {
        "hwmodel_matches_identity_cn": None
        if hwmodel is None
        else hwmodel == identity.identity_certificate_cn,
        "ueid_matches_leaf_serial": None
        if ueid is None
        else ueid == identity.leaf_certificate_serial,
    }


def appraise_eat(
    token_text: Any,
    *,
    leg: LegSpec,
    nonce: str,
    identities: list[ChainIdentity],
    policy: Policy,
    jwks: dict,
    jwks_origin: str,
    expected_iss: Optional[str] = None,
    now: Optional[int] = None,
) -> LegAppraisal:
    """Appraise one leg's EAT (the GPU leg, or the switch leg with the GPU leg's ``iss``).

    Every token verifies up to a pinned anchor at ``now`` (default: the current time; an offline re-check passes the
    time it recorded).
    """

    document = policy.document
    overall_token, detached = parse_eat(token_text, leg.verifier_name)
    overall = _verified(overall_token, jwks, f"{leg.name} overall token", policy, now)
    claims = overall.claims
    for name, expected in document["overall_required"].items():
        if not _matches(claims.get(name), expected):
            raise PolicyError(f"{leg.name} overall token: {name} is not {expected!r}")
    claims_version = claims.get("x-nvidia-ver")
    if claims_version != policy.claims_version:
        raise PolicyError(
            f"{leg.name} overall token: x-nvidia-ver is {ascii(claims_version)[:40]}, "
            f"not {policy.claims_version}"
        )
    if document["require_eat_nonce"] and claims.get("eat_nonce") != nonce:
        raise PolicyError(f"{leg.name} overall token: eat_nonce is missing or foreign")
    iss = claims.get("iss")
    if not _short_string(iss, MAX_ISSUER_LENGTH):
        raise PolicyError(f"{leg.name} overall token: iss is not a non-empty string")
    if document["expected_issuer"] is not None and iss != document["expected_issuer"]:
        raise PolicyError(f"{leg.name} overall token: iss is not the pinned issuer")
    if expected_iss is not None and iss != expected_iss:
        raise PolicyError(f"{leg.name} overall token: iss differs from the GPU leg's")
    exp = claims.get("exp")
    if not isinstance(exp, int) or isinstance(exp, bool):
        raise PolicyError(f"{leg.name} overall token: exp is not an integer")
    submods = claims.get("submods")
    if not isinstance(submods, dict):
        raise PolicyError(f"{leg.name} overall token: submods is not an object")
    expected_keys = {f"{leg.key_prefix}{index}" for index in range(len(identities))}
    if set(detached) != expected_keys:
        raise PolicyError(
            f"{leg.name} detached token keys are not {leg.key_prefix}0..{len(identities) - 1}"
        )
    if set(submods) != set(detached):
        raise PolicyError(
            f"{leg.name} overall submods keys differ from the detached token keys"
        )

    kids = {overall.kid}
    signers = {overall.signer_x5c_sha256}
    devices: list[DeviceAppraisal] = []
    for index, identity in enumerate(identities):
        key = f"{leg.key_prefix}{index}"
        token = _verified(detached[key], jwks, f"{key} token", policy, now)
        device_claims = token.claims
        for name, expected in document[leg.required].items():
            if not _matches(device_claims.get(name), expected):
                raise PolicyError(
                    f"{key}: {name} does not satisfy the appraisal policy"
                )
        for name in document[leg.required_present]:
            if not _short_string(device_claims.get(name), MAX_VERSION_LENGTH):
                raise PolicyError(f"{key}: {name} is missing or not a short string")
        if document["require_eat_nonce"] and device_claims.get("eat_nonce") != nonce:
            raise PolicyError(f"{key}: eat_nonce is missing or foreign")
        # A warning reaches us only as a non-null value of this claim inside the NRAS-signed token: NRAS /v4 claims 3.0
        # answers carry it as null when NRAS attached none (NVIDIA's /v4 samples), and NVIDIA's own 3.0 claim builders
        # omit it when empty, so null or absent passes (absence was accepted before /v4 too). Any other value, including
        # an empty string or false, is refused; the refusal names the signed value and its type for diagnosis.
        warning = device_claims.get(WARNING_CLAIM)
        if document["refuse_warnings"] and warning is not None:
            raise PolicyError(
                f"{key}: NRAS attached an attestation warning ({type(warning).__name__} {ascii(warning)[:80]})"
            )
        if document["require_iss_consistency"] and device_claims.get("iss") != iss:
            raise PolicyError(f"{key}: iss differs from the overall token's")
        bindings = _bindings(device_claims, identity)
        for name, mode in document[leg.bindings].items():
            if mode == "require" and bindings[name] is not True:
                raise PolicyError(
                    f"{key}: binding {name} is required and does not hold"
                )
        devices.append(
            DeviceAppraisal(
                token_key=key,
                claims=_recorded_claims(device_claims, leg, policy, key),
                bindings=bindings,
            )
        )
        kids.add(token.kid)
        signers.add(token.signer_x5c_sha256)

    signer_policy = document["signer"]
    if signer_policy["kids"] and not kids <= set(signer_policy["kids"]):
        raise PolicyError(
            f"{leg.name} tokens are signed by a kid outside the pinned set"
        )
    # Every token above verified through its x5c up to a pinned anchor (``verify_token``).
    if len(kids) > MAX_KIDS:
        raise PolicyError(f"{leg.name} tokens name too many signing keys")
    eat_block = {
        "jwks_origin": jwks_origin,
        "kids": sorted(kids),
        "signer_x5c_sha256s": sorted(signers),
        "iss": iss,
        "exp": exp,
        "overall_result": True,
        "submods": submods,
        "tokens": {
            "overall": overall_token,
            "detached": dict(sorted(detached.items())),
        },
    }
    return LegAppraisal(iss=iss, eat=eat_block, devices=devices)


# --- device-signed multi-GPU mode rules --------------------------------------------------------------------


def describe_devices(reports: Iterable[GpuReport]) -> str:
    return "; ".join(
        f"GPU {index} {report.describe()}" for index, report in enumerate(reports)
    )


def _mode_miss(mode: str, why: str, reports: list[GpuReport]) -> PolicyError:
    """One stderr reason naming each device's index and (feature_flag, opaque_data_version, pps)."""

    return PolicyError(
        f"multi-GPU mode {mode} refused: {why}; devices: {describe_devices(reports)}"
    )


def _status_int(value: str) -> int:
    return int(value, 16)


def pcie_only_gpu(rules: dict, architecture: str, report: GpuReport) -> bool:
    """Whether a mode's ``pcie_only_chips`` names this GPU; fail-safe ``False``.

    A GPU is PCIe-only (without NVLink) only when its evidence architecture -- the prover's ``arch``, which NRAS
    authenticates (``x-nvidia-gpu-arch-check``) -- and the chip its report device-signs in exactly one ``CHIP_INFO``
    (Blackwell and later; NVIDIA selects the driver RIM by that name) form a pair the policy lists. A Hopper report
    (it carries no ``CHIP_INFO``), a missing, repeated or undecodable ``CHIP_INFO`` and every chip the policy does
    not list are not PCIe-only.
    """

    chip = report.chip_name
    if chip is None:
        return False
    return any(
        entry["architecture"] == architecture and entry["chip_info"] == chip
        for entry in rules.get("pcie_only_chips", ())
    )


def _not_pcie_only(index: int, architecture: str, report: GpuReport) -> str:
    chip = report.chip_name
    return (
        f"GPU {index} is not a PCIe-only GPU of the policy (architecture "
        f"{ascii(architecture)[:40]}, CHIP_INFO {'none' if chip is None else ascii(chip)[:40]})"
    )


def valid_expected_gpu_count(value: Any) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_EXPECTED_GPU_COUNT
    )


def _apply_count_rules(
    rules: dict,
    mode: str,
    *,
    gpu_reports: list[GpuReport],
    expected_gpu_count: Optional[int],
    device_certificate_sha256s: Optional[list[str]],
) -> None:
    """``gpu_count: "expected"`` and ``distinct_device_certificates`` (mode ``ppcie-per-gpu``).

    A caller that omits what a mode needs, or passes an expected count to a mode without the rule, is a misconfigured
    caller (exit 2 before NRAS in the CLI, which checks the same first), never a verdict against the evidence.
    """

    if rules.get("gpu_count") == GPU_COUNT_EXPECTED:
        if not valid_expected_gpu_count(expected_gpu_count):
            raise MisconfiguredError(
                f"multi-GPU mode {mode} needs the expected GPU count (1..{MAX_EXPECTED_GPU_COUNT})"
            )
        if len(gpu_reports) != expected_gpu_count:
            raise _mode_miss(
                mode,
                f"the evidence carries {len(gpu_reports)} GPUs, not the expected {expected_gpu_count}",
                gpu_reports,
            )
    elif expected_gpu_count is not None:
        raise MisconfiguredError(f"multi-GPU mode {mode} takes no expected GPU count")
    if rules.get("distinct_device_certificates") is True:
        if not isinstance(device_certificate_sha256s, list) or len(
            device_certificate_sha256s
        ) != len(gpu_reports):
            raise MisconfiguredError(
                f"multi-GPU mode {mode} needs one device certificate digest per GPU"
            )
        if len(set(device_certificate_sha256s)) != len(device_certificate_sha256s):
            raise _mode_miss(
                mode, "two GPUs present the same device certificate", gpu_reports
            )


def apply_gpu_mode_rules(
    policy: Policy,
    mode: str,
    *,
    architectures: list[str],
    gpu_reports: list[GpuReport],
    expected_gpu_count: Optional[int] = None,
    device_certificate_sha256s: Optional[list[str]] = None,
) -> None:
    """The GPU half of a mode's rules (runs before any switch round: a GPU miss ends the run).

    ``expected_gpu_count`` is the placement's GPU count, for a mode whose rules carry ``gpu_count: "expected"``;
    ``device_certificate_sha256s`` are the GPUs' device identity certificate digests (``ChainIdentity``), in the order
    of ``gpu_reports``, for a mode whose rules carry ``distinct_device_certificates``.
    """

    rules = policy.mode(mode)
    _apply_count_rules(
        rules,
        mode,
        gpu_reports=gpu_reports,
        expected_gpu_count=expected_gpu_count,
        device_certificate_sha256s=device_certificate_sha256s,
    )
    refused_status = {
        _status_int(value) for value in rules.get("refuse_protected_pcie_status", ())
    }
    for index, report in enumerate(gpu_reports):
        flag = report.feature_flag
        status = report.protected_pcie_status
        if "architecture" in rules and architectures[index] != rules["architecture"]:
            raise _mode_miss(
                mode, f"GPU {index} is not {rules['architecture']}", gpu_reports
            )
        if "min_opaque_data_version" in rules and (
            report.opaque_data_version is None
            or report.opaque_data_version < rules["min_opaque_data_version"]
        ):
            raise _mode_miss(
                mode,
                f"GPU {index} signs no OPAQUE_DATA_VERSION >= {rules['min_opaque_data_version']}",
                gpu_reports,
            )
        if "feature_flag" in rules and flag != rules["feature_flag"]:
            raise _mode_miss(
                mode,
                f"GPU {index} does not sign FEATURE_FLAG {rules['feature_flag']}",
                gpu_reports,
            )
        if flag is not None and flag in rules.get("refuse_feature_flags", ()):
            raise _mode_miss(
                mode, f"GPU {index} signs FEATURE_FLAG {flag}", gpu_reports
            )
        if "protected_pcie_status" in rules and status != _status_int(
            rules["protected_pcie_status"]
        ):
            raise _mode_miss(
                mode,
                f"GPU {index} does not sign PROTECTED_PCIE_STATUS {rules['protected_pcie_status']}",
                gpu_reports,
            )
        if status is not None and status in refused_status:
            raise _mode_miss(
                mode,
                f"GPU {index} signs PROTECTED_PCIE_STATUS {status_hex(report.protected_pcie_status_raw)}",
                gpu_reports,
            )
        # A GPU the policy does not name PCIe-only must also meet ``unless_pcie_only``
        # (for ``none``: sign SPT with OPAQUE_DATA_VERSION >= 1 -- an absent flag cannot show SPT against MPT).
        required = rules.get("unless_pcie_only")
        if required is None or pcie_only_gpu(rules, architectures[index], report):
            continue
        if "min_opaque_data_version" in required and (
            report.opaque_data_version is None
            or report.opaque_data_version < required["min_opaque_data_version"]
        ):
            raise _mode_miss(
                mode,
                f"{_not_pcie_only(index, architectures[index], report)} and signs no "
                f"OPAQUE_DATA_VERSION >= {required['min_opaque_data_version']}",
                gpu_reports,
            )
        if "feature_flag" in required and flag != required["feature_flag"]:
            raise _mode_miss(
                mode,
                f"{_not_pcie_only(index, architectures[index], report)} and does not sign "
                f"FEATURE_FLAG {required['feature_flag']}",
                gpu_reports,
            )


def apply_switch_mode_rules(
    policy: Policy,
    mode: str,
    *,
    gpu_reports: list[GpuReport],
    switch_reports: list[SwitchReport],
) -> None:
    """The switch half: the evidence presence rule and every switch's signed statuses."""

    rules = policy.mode(mode)
    if rules["switch_evidence"] == "forbidden" and switch_reports:
        raise _mode_miss(mode, "switch evidence is not admitted", gpu_reports)
    if rules["switch_evidence"] == "required" and not switch_reports:
        raise _mode_miss(mode, "switch evidence is required", gpu_reports)
    for index, switch in enumerate(switch_reports):
        if (
            "switch_protected_pcie_status" in rules
            and switch.protected_pcie_status
            != _status_int(rules["switch_protected_pcie_status"])
        ):
            raise _mode_miss(
                mode,
                f"switch {index} does not sign PROTECTED_PCIE_STATUS {rules['switch_protected_pcie_status']}",
                gpu_reports,
            )
        if "switch_lock_status" in rules and switch.lock_status != _status_int(
            rules["switch_lock_status"]
        ):
            raise _mode_miss(
                mode,
                f"switch {index} does not sign SWITCH_LOCK_STATUS {rules['switch_lock_status']}",
                gpu_reports,
            )


def select_from_evidence(policy: Policy, gpu_reports: list[GpuReport]) -> str:
    """The rule set ``from-evidence`` applies: ``nvle`` iff every GPU signs MPT, ``none`` iff none does.

    A GPU signing ``PPCIE`` or status 0xAA is refused (a Protected-PCIe placement is verified only with its switch
    evidence), and a mix of ``MPT`` and non-``MPT`` is refused; ``protected-pcie`` is never selected.
    """

    rules = policy.document["from_evidence"]
    refused_status = {
        _status_int(value) for value in rules["refuse_protected_pcie_status"]
    }
    for index, report in enumerate(gpu_reports):
        if report.feature_flag in rules["refuse_feature_flags"]:
            raise _mode_miss(
                "from-evidence",
                f"GPU {index} signs FEATURE_FLAG {report.feature_flag}",
                gpu_reports,
            )
        if report.protected_pcie_status in refused_status:
            raise _mode_miss(
                "from-evidence",
                f"GPU {index} signs PROTECTED_PCIE_STATUS {status_hex(report.protected_pcie_status_raw)}",
                gpu_reports,
            )
    selected = {
        rules["select"][report.feature_flag or "absent"] for report in gpu_reports
    }
    if len(selected) != 1:
        raise _mode_miss(
            "from-evidence", "the GPUs sign a mix of multi-GPU modes", gpu_reports
        )
    return selected.pop()


__all__ = [
    "CLAIMS_VERSION",
    "EXPLICIT_ONLY_MODES",
    "GPU_LEG",
    "MULTI_GPU_MODES",
    "POLICY_MODES",
    "POLICY_VERSION",
    "Policy",
    "PolicyError",
    "SWITCH_LEG",
    "appraise_eat",
    "apply_gpu_mode_rules",
    "apply_switch_mode_rules",
    "describe_devices",
    "load_policy",
    "parse_eat",
    "pcie_only_gpu",
    "policy_bytes",
    "select_from_evidence",
    "status_value",
    "valid_expected_gpu_count",
]
