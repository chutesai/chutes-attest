"""The Chutes API's GPU appraisal (its ``chutes-nvattest`` verifier), copied for check I7.

The files here are the copies chutesai/chutes-sandboxes 0.8.4 (commit b56e7bb6) carries in
``src/chutes_sandboxes/e2ee/nvattest/``, with that package name replaced by this one and nothing
else changed (``NOTICE``; MIT License, Copyright (c) 2024 Jon Durbin):

- ``jwks``: ``verify_token``, NRAS's tokens verified with PyJWT and ``cryptography`` only (no
  NVIDIA SDK) through each key's ``x5c`` up to a pinned anchor, at a given time. Its
  ``fetch_jwks`` is not used: the caller fetches the key set;
- ``policy`` and ``policy/gpu_claims_v3.json``: the appraisal policy (version 3, claims version
  3.0, NRAS's intermediates 004 and 005 as the pinned anchors, the ``ppcie-per-gpu`` and ``nvle``
  modes), ``appraise_eat`` and the multi-GPU mode rules;
- ``spdm`` and ``chain``: the device-signed report parser and the device identity of a GPU's
  certificate chain; ``topology`` (Protected-PCIe with switch evidence; not used by the
  ``ppcie-per-gpu`` or ``nvle`` check);
- ``environment``: ``MisconfiguredError`` only, the one name ``policy`` imports from it.

``tests/unit/test_inference_evidence_nvattest_copies.py`` pins each file's sha256 with the
package name put back, so a change here is a deliberate one. The copies' own comments name the
places they were written for (chutes-sandboxes' ``tools/sync_shared.py``, its runner VM and its
re-check steps); here they are read as the verifier's code only. ``jwks`` imports PyJWT, so nothing
imports this package at module load: ``inference_evidence.nras`` imports it when it appraises.
"""
