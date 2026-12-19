"""What an inference instance's REPORTDATA must be (checks I4 and I5).

REPORTDATA[32:64] is the sha256 of the evidence certificate's DER SubjectPublicKeyInfo (I5).
REPORTDATA[0:32] depends on the VM image of the measurement row the quote matched (I6), as the
Chutes API decides it:

    row version < 1.6.0 (unbound):  n
    row version >= 1.6.0 (bound):   sha256(n ‖ image digest (32 bytes) ‖ sha256(chute_id)
                                           ‖ sha256(config_id) ‖ sha256(gpu_evidence_raw)
                                           ‖ sha256(nvswitch_evidence_raw))

where ``n = sha256(nonce + e2e_pubkey)`` (``common.key_binding``), the image digest is the 32
bytes of the workload's ``sha256:`` digest, ``chute_id`` and ``config_id`` are the workload's,
hashed as UTF-8, and the evidence hashes are over the two evidence texts exactly as the evidence
document gives them. A bound quote's NVSwitch evidence must also be a JSON list of exactly the
row's ``nvswitch_count`` entries (a row that does not record the count admits no bound quote).

The version comparison is the API's: the leading ``major.minor.patch`` of the row's version, or
``0.0.0`` when it has none, compared numerically with ``1.6.0``.
"""

from __future__ import annotations

import hashlib
import re
from typing import Optional, Tuple

from chutes_attest.inference_evidence.evidence import Workload

WORKLOAD_ATTESTATION_MIN_VERSION = "1.6.0"
UNBOUND = "unbound"
BOUND = "bound"
_VERSION = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)")


def version_tuple(version: Optional[str]) -> Tuple[int, int, int]:
    """The API's reading of a version: its leading ``major.minor.patch``, else ``0.0.0``."""
    match = _VERSION.match(version or "")
    if match is None:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def layout(version: Optional[str]) -> str:
    """``BOUND`` from ``WORKLOAD_ATTESTATION_MIN_VERSION`` on, else ``UNBOUND``."""
    bound = version_tuple(version) >= version_tuple(WORKLOAD_ATTESTATION_MIN_VERSION)
    return BOUND if bound else UNBOUND


def bound_value(
    n: bytes, workload: Workload, gpu_evidence_raw: str, nvswitch_evidence_raw: str
) -> bytes:
    """REPORTDATA[0:32] of a bound quote (module docstring). The evidence texts must be UTF-8
    (``evidence.parse_evidence`` refuses any other)."""
    if len(n) != 32:
        raise ValueError("the key binding is 32 bytes")
    return hashlib.sha256(
        n
        + workload.image_digest_bytes
        + hashlib.sha256(workload.chute_id.encode("utf-8")).digest()
        + hashlib.sha256(workload.config_id.encode("utf-8")).digest()
        + hashlib.sha256(gpu_evidence_raw.encode("utf-8")).digest()
        + hashlib.sha256(nvswitch_evidence_raw.encode("utf-8")).digest()
    ).digest()
