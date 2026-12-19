# Inference-evidence vectors

Real evidence of Chutes inference instances, as `api.chutes.ai` served it, with the Intel DCAP
collateral and NVIDIA NRAS answers recorded for it. `tests/unit/test_inference_evidence_*.py`
verify them offline (no network) and mutate them one field at a time.

| Path | What |
|---|---|
| `tdx-measurements.json` | `GET https://api.chutes.ai/servers/tdx/measurements`, 2026-12-18 (67 rows: 1.4.0 x5, 1.4.1 x15, 1.5.0 x23, 1.6.0 x24) |
| `image-digests.json` | `GET https://api.chutes.ai/chutes/image_digests?limit=5000`, 2026-12-18 |
| `h200-1.5.0/` | an 8x H200 instance on a 1.5.0 VM image (unbound report data), recorded 2026-11-29 with its `/e2e/instances` listing |
| `h200-1.6.0/` | an 8x H200 instance with 4 NVSwitches on a 1.6.0 VM image (bound report data and workload), 2026-12-18 |
| `pro6000-1.5.0-one-gpu/` | a one-GPU RTX PRO 6000 (Blackwell, SPT) pod on an 8-GPU 1.5.0 VM, 2026-12-18 |
| `gpu-models.json` | GPU 0's evidence entry (certificate chain and report, as served) of an 8x B200 and an 8x B300 instance, from the chute-wide evidence of 2026-12-19: the device models the GPU model check reads |

Each case directory holds:

- `chute-evidence.json.gz`: the `GET /chutes/{chute_id}/evidence?nonce=` answer (gzip, `mtime`
  0). For the two 2026-12-18 cases, the answer reduced to the one entry used and written again as
  JSON (every value as served); the 2026-11-29 answer is whole and byte for byte.
- `collateral.json`: Intel's DCAP collateral for the quote, dcap-qvl 0.5.3's `QuoteCollateralV3`
  JSON as `get_collateral_from_pcs` fetched it from Intel PCS.
- `nras-answer.json`: NVIDIA's answer to `POST https://nras.attestation.nvidia.com/v4/attest/gpu`
  for the instance's GPU evidence under the key binding `n` (`case.json` `nras_request_sha256` is
  the sha256 of the request body, `nras.gpu_request`).
- `nras-jwks.json`: the keys of `https://nras.attestation.nvidia.com/.well-known/jwks.json`,
  fetched right after the answer, reduced to the key that signed it.
- `listing.json` (`h200-1.5.0` only): the `/e2e/instances/{chute_id}` answer, with its
  single-use invocation nonces (long expired) replaced by placeholders.
- `case.json`: the chute, instance and evidence nonce; the times of the evidence, the collateral
  fetch and NVIDIA's answer; the matched measurement row; for the bound case its `config_id`
  (from the attested workload) and the chute's published `version`.

The two 2026-12-18 cases were captured without an `/e2e/instances` listing, so their listed
E2E key is not recorded. Their `case.json` carries `gpu_challenge`: the key binding
`n = sha256(nonce + e2e_pubkey)` that every GPU report's SPDM request carries and NVIDIA's tokens
name. Tests of those cases supply `n` in place of computing it from a key; every other check
runs on the recorded bytes. The `h200-1.5.0` case covers `n` computed from the listed key.

The quotes and GPU evidence were produced by Chutes' instances; the collateral and the NRAS
tokens and keys are Intel's and NVIDIA's (`NOTICE`).
