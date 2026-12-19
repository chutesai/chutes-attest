"""The inference-evidence profile: verify a Chutes inference instance's evidence, as the Chutes
API serves it, before encrypting to the instance's end-to-end (E2E) key.

A Chutes TEE model's instance holds an ML-KEM-768 key generated inside its Intel TDX TD, and E2E
clients encrypt each request to that key. Encryption alone proves nothing about where the key
lives: the key comes from ``GET /e2e/instances/{chute_id}``. The instance's evidence
(``GET /chutes/{chute_id}/evidence?nonce=`` for every instance of a chute, or
``GET /instances/{instance_id}/evidence?nonce=`` for one) carries a TDX quote whose report data
binds ``sha256(nonce + e2e_pubkey)``, directly before VM image 1.6.0 and together with the
chute's workload and the GPU and NVSwitch evidence from 1.6.0. This package checks that evidence
(``checks.verify_inference_instance``: I1-I7 and P8) and returns a verdict a caller can record.

- ``common``: the refusal type, strict JSON and base64, the nonce and the key binding;
- ``evidence``: the evidence document, its signed attested body and the TDX quote's fields;
- ``chute_evidence``: the chute-wide evidence answer and how its entries map to instances;
- ``measurements``: the TDX measurement list (the API's live list or a pinned file) and the
  chutes' image-digest list;
- ``report_data``: the two report-data layouts and how the matched row's version chooses one;
- ``nras``: NVIDIA's verdict on the GPUs, asked of NVIDIA's Remote Attestation Service and
  checked here with the Chutes API's own appraisal code (``nvattest``);
- ``checks``: the checks and the per-instance verdict.

Nothing here opens a connection: the caller fetches the bytes and passes them in. Intel TDX only:
evidence of any other TEE type is refused (request it with ``include_amd=false``).

Ported from chutesai/chutes-sandboxes 0.8.4 (``src/chutes_sandboxes/e2ee/``, MIT; ``NOTICE``),
with the report-data layout of VM images from 1.6.0 and the workload check added.
"""

from chutes_attest.inference_evidence.checks import (
    CHECKS,
    CODES,
    PROFILE,
    InferenceVerdict,
    nvidia_may_be_asked,
    verify_inference_instance,
)
from chutes_attest.inference_evidence.common import InferenceEvidenceError, key_binding

__all__ = [
    "CHECKS",
    "CODES",
    "PROFILE",
    "InferenceEvidenceError",
    "InferenceVerdict",
    "key_binding",
    "nvidia_may_be_asked",
    "verify_inference_instance",
]
