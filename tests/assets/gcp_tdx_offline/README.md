# A stored GCP TDX quote and its collateral

Evidence stored for a GCP TDX instance (c3-standard-4), byte for byte:

- `quote.bin`: the TD's quote (sha256
  `39715f74ab52e076ecdbc6a01ac5e16150df75e33072d21181abf4b63862b2cb`, fetched
  2026-10-17T01:31:56.315273Z);
- `collateral.json` and `documents.json`: the DCAP collateral fetched from Intel PCS when the
  quote was verified (2026-10-17T01:31:56.990854Z; `documents.dcap` is dcap-qvl's collateral JSON)
  and the Google launch endorsement for the quote's MRTD (the May build);
- `pin-set.json`: the expected measurements published for the image (RTMR1-3, and the firmware
  policy for MRTD and RTMR0; sha256
  `63325a82d0789f5a1e4e1d76063cb1aed4b1a60746d71a6fdd5326da4c4efa17`), whose RTMR0 template,
  evaluated with the May build's CFV, equals the quote's RTMR0.

`tests/unit/test_chutes_attest_offline.py` verifies the quote offline over this collateral at its
fetch time (dcap-qvl 0.5.3, the pinned Intel root) and checks the firmware chain end to end.
