"""Owner-side NVIDIA GPU verification of a GPU instance.

- ``validate_owner_document`` checks the document the TD serves its owner: the nonce bound to the
  attested TLS key, the signed manifest's GPU profile and shape, the placement, the device count and
  the devices' architecture (``ATTESTED_GPU_ARCHITECTURES``).
- ``verify_nvidia`` asks NVIDIA's Remote Attestation Service for its verdict on the evidence and
  checks it here (``gpu_nras``). The owner document and the statement bundle carry the TD's
  ``nvswitch_evidence`` (``[]`` without switch evidence): a non-empty list is appraised as Protected
  PCIe, together with the GPUs. ``VerifierUnavailable`` is no verdict; every other exception is a
  decided failure.

In receipt mode (``runtime_verifier``) the devices' architecture is compared with the one the
selected launch profile's ``expected_gpus`` pin.
"""

import base64
import hashlib
import re
from uuid import UUID

from chutes_attest.gpu_nras import nvidia_verdict
from chutes_attest.manifest import ExpectedGpuManifest

MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_NVSWITCH_ITEMS = 64

# The architecture every device of a CC-capable GPU identifier must attest: the evidence ``arch``
# that NRAS authenticates (``x-nvidia-gpu-arch-check``). An identifier without an entry is refused.
ATTESTED_GPU_ARCHITECTURES = {
    "h100": "HOPPER",
    "h100_nvl": "HOPPER",
    "h100_sxm": "HOPPER",
    "h800": "HOPPER",
    "h20": "HOPPER",
    "h200": "HOPPER",
    "b200": "BLACKWELL",
    "b300": "BLACKWELL",
    "pro_6000": "BLACKWELL",
    "rtxpro6000": "BLACKWELL",
}


def gpu_nonce(nonce, spki):
    return hashlib.sha256(
        b"chutes-gpu-owner-v1\0" + bytes.fromhex(nonce) + bytes.fromhex(spki)
    ).hexdigest()


def _validate_placement_binding(binding, spki):
    """Check a GPU placement binding: a container's field set, or an owner VM's
    (``chutes.vm-placement.v2``) with its own identity fields."""
    container = {
        "server_id",
        "config_id",
        "lease_id",
        "lease_generation",
        "host_boot_generation",
        "process_incarnation",
        "cert_spki_sha256",
    }
    owner_vm = {
        "schema",
        "compute_type",
        "server_id",
        "vm_id",
        "artifact_id",
        "launch_generation",
        "mount_declarations_sha256",
        "lease_id",
        "lease_generation",
        "host_boot_generation",
        "process_incarnation",
        "cert_spki_sha256",
    }
    if not isinstance(binding, dict):
        raise ValueError("GPU active placement has invalid boot/lease identity")
    if set(binding) == container:
        generations = ("lease_generation", "host_boot_generation")
        identities = ("server_id", "config_id", "lease_id", "process_incarnation")
    elif (
        set(binding) == owner_vm
        and binding["schema"] == "chutes.vm-placement.v2"
        and binding["compute_type"] == "gpu"
    ):
        generations = ("launch_generation", "lease_generation", "host_boot_generation")
        identities = (
            "server_id",
            "vm_id",
            "artifact_id",
            "lease_id",
            "process_incarnation",
        )
        try:
            if not all(
                isinstance(binding[key], str)
                and str(UUID(binding[key])) == binding[key]
                for key in ("vm_id", "artifact_id", "lease_id", "process_incarnation")
            ):
                raise ValueError("GPU owner VM requires canonical identity UUIDs")
        except (ValueError, AttributeError):
            raise ValueError("GPU owner VM requires canonical identity UUIDs") from None
        if not isinstance(
            binding["mount_declarations_sha256"], str
        ) or not re.fullmatch(r"[a-f0-9]{64}", binding["mount_declarations_sha256"]):
            raise ValueError(
                "GPU owner VM requires its signed mount declaration digest"
            )
    else:
        raise ValueError("GPU active placement has an unsupported identity schema")
    if (
        binding["cert_spki_sha256"] != spki
        or any(type(binding[key]) is not int or binding[key] < 1 for key in generations)
        or any(
            not isinstance(binding[key], str)
            or not 1 <= len(binding[key]) <= 128
            or any(ord(char) < 32 for char in binding[key])
            for key in identities
        )
    ):
        raise ValueError("GPU active placement has invalid boot/lease identity")


def _identifier_architectures(identifiers, what):
    """The NVIDIA architectures ``identifiers`` pin; an identifier without an attested
    architecture, or one that is not a string, is refused (a decided failure)."""
    for identifier in identifiers:
        if (
            not isinstance(identifier, str)
            or identifier not in ATTESTED_GPU_ARCHITECTURES
        ):
            raise ValueError(
                f"{what} {repr(identifier)[:80]} has no attested NVIDIA architecture"
            )
    return {ATTESTED_GPU_ARCHITECTURES[identifier] for identifier in identifiers}


def manifest_architectures(policy):
    """The NVIDIA architectures the signed manifest's GPU identifiers pin; an identifier
    without an attested architecture is refused (a decided failure)."""
    return _identifier_architectures(policy.identifiers, "GPU manifest identifier")


def launch_profile_architectures(profile):
    """The NVIDIA architectures a release receipt's selected launch profile pins: its
    ``expected_gpus``, which the receipt key signs with or without a signed shape. A GPU launch
    profile that names no ``expected_gpus`` (the key absent, null, empty or not a list), or an
    identifier without an attested architecture, is refused."""
    identifiers = profile.get("expected_gpus") if isinstance(profile, dict) else None
    if not isinstance(identifiers, list) or not identifiers:
        raise ValueError(
            "GPU receipt launch profile names no expected_gpus (a non-empty list of GPU "
            "identifiers)"
        )
    return _identifier_architectures(
        identifiers, "GPU receipt launch profile identifier"
    )


def validate_owner_document(document, policy, nonce, spki):
    if (
        not isinstance(document, dict)
        or set(document)
        != {
            "schema",
            "nonce",
            "gpu_nonce",
            "placement_binding",
            "gpu",
            "gpu_uuids",
            "evidence",
            "nvswitch_evidence",
        }
        or document["schema"] != "chutes.gpu-owner-evidence.v1"
    ):
        raise ValueError("GPU owner evidence has an unexpected shape")
    if document["nonce"] != nonce or document["gpu_nonce"] != gpu_nonce(nonce, spki):
        raise ValueError("GPU evidence nonce is not bound to this attested TLS key")
    observed_policy = ExpectedGpuManifest.model_validate(document["gpu"])
    if observed_policy != policy:
        raise ValueError("GPU active profile/shape differs from the signed manifest")
    binding = document["placement_binding"]
    _validate_placement_binding(binding, spki)
    uuids = document["gpu_uuids"]
    if (
        not isinstance(uuids, list)
        or any(not isinstance(item, str) for item in uuids)
        or len(uuids) != policy.count
        or uuids != sorted(set(uuids))
    ):
        raise ValueError("GPU owner evidence device UUID inventory differs")
    evidence = document["evidence"]
    if not isinstance(evidence, list) or len(evidence) != policy.count:
        raise ValueError("GPU evidence does not cover the signed device count")
    gpus = evidence_identities(evidence)
    # The manifest names identifiers as a sorted unique set (no per-device order), so the
    # per-device comparison is set-based: every device's architecture is one the identifiers pin
    # and every pinned architecture is some device's. NRAS then authenticates these evidence values.
    if {item["architecture"] for item in gpus} != manifest_architectures(policy):
        raise ValueError(
            "GPU evidence architecture differs from the architecture of the signed "
            "manifest's GPU identifiers"
        )
    # The required switch list of the same fabric run ([] without switch evidence).
    switches = switch_evidence_identities(document["nvswitch_evidence"])
    if {item["attestation_certificate_sha256"] for item in gpus} & {
        item["attestation_certificate_sha256"] for item in switches
    }:
        raise ValueError("NVSwitch evidence repeats a GPU certificate")
    return binding


def evidence_identities(evidence):
    result = []
    for item in evidence:
        if not isinstance(item, dict) or set(item) != {
            "certificate",
            "evidence",
            "arch",
        }:
            raise ValueError("GPU evidence item is not canonical")
        if any(not isinstance(value, str) for value in item.values()):
            raise ValueError("GPU evidence values must be strings")
        cert = base64.b64decode(item["certificate"], validate=True)
        signed = base64.b64decode(item["evidence"], validate=True)
        if not cert or not signed or not 1 <= len(item["arch"]) <= 64:
            raise ValueError("GPU evidence item is incomplete")
        result.append(
            {
                "attestation_certificate_sha256": hashlib.sha256(cert).hexdigest(),
                "evidence_sha256": hashlib.sha256(signed).hexdigest(),
                "architecture": item["arch"],
            }
        )
    result.sort(key=lambda value: value["attestation_certificate_sha256"])
    if len({value["attestation_certificate_sha256"] for value in result}) != len(
        result
    ):
        raise ValueError("GPU evidence repeats a device certificate")
    return result


def switch_evidence_identities(items):
    """The TD's NVSwitch items: at most 64 canonical ``{certificate, evidence}`` items (no
    ``arch``), no repeated certificate or report; ``[]`` without a fabric.
    """
    if not isinstance(items, (list, tuple)) or len(items) > MAX_NVSWITCH_ITEMS:
        raise ValueError("NVSwitch evidence is not a list of at most 64 items")
    result = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"certificate", "evidence"}:
            raise ValueError("NVSwitch evidence item is not canonical")
        if any(not isinstance(value, str) for value in item.values()):
            raise ValueError("NVSwitch evidence values must be strings")
        cert = base64.b64decode(item["certificate"], validate=True)
        signed = base64.b64decode(item["evidence"], validate=True)
        if not cert or not signed:
            raise ValueError("NVSwitch evidence item is incomplete")
        result.append(
            {
                "attestation_certificate_sha256": hashlib.sha256(cert).hexdigest(),
                "evidence_sha256": hashlib.sha256(signed).hexdigest(),
            }
        )
    result.sort(key=lambda value: value["attestation_certificate_sha256"])
    if len({value["attestation_certificate_sha256"] for value in result}) != len(
        result
    ) or len({value["evidence_sha256"] for value in result}) != len(result):
        raise ValueError("NVSwitch evidence repeats a certificate or report")
    return result


async def verify_nvidia(
    evidence, nonce, timeout, *, gpu_count, nvswitch_evidence=()
):
    """NVIDIA's verdict on the TD's evidence under ``nonce``; returns the attested multi-GPU mode
    (``none``, ``nvle`` or ``protected-pcie``, the last exactly with NVSwitch evidence).

    ``gpu_count`` is the number of GPUs ordered or signed for, an ``int``: any other number is
    refused. One Hopper GPU passes only in mode ``none``, and eight only in ``protected-pcie`` with the
    evidence of all four NVSwitches; any other number of Hopper GPUs is refused. What is a Hopper GPU
    is read from its certificate.

    ``ValueError`` is a refusal, ``VerifierUnavailable`` no verdict (``gpu_nras``)."""
    return await nvidia_verdict(
        evidence, nonce, timeout, gpu_count=gpu_count, nvswitch_evidence=nvswitch_evidence
    )
