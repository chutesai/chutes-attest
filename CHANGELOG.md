# Changelog

Releases before 0.11.0 are described in their GitHub release notes.

## Unreleased

### Added

- **Web: the TDX VM endpoint check** (#13). `verifyVmEndpointInstance` checks an instance of a
  bring-your-own Intel TDX VM endpoint before a page encrypts to the E2E key its listing names: the
  listing (of the endpoint the page asked for) and `/attest` readers, Intel DCAP and the TDX policy
  (the inference profile's I3) over collateral fetched through the page's fetcher, REPORTDATA over
  the page's nonce and the key (chutes-vm-endpoint-gate's specification 4.1), a pinned machine type
  and, when the page pins images, image, and the quote's registers against the exact entries of
  measurement documents signed by a pinned Ed25519 key (4.2). It is the exact-entry subset of
  chutes-vm-sdk's `vm_verify`, without firmware admission or Google's provenance of the instance.
  `parseVmListing`, `readVmAttest` and `vmReportData` are exported with it. Its tests run the
  gate's and chutes-tdx-measure's vectors (copied into
  `web/test/vm-endpoint/`), and `web/test/vmcrosscheck.test.ts` requires the same outcome as a
  Python reference built on chutes-vm-sdk's `vm_verify` (a pinned commit, checked out in CI) on
  every scenario, and the same quote, binding and measurements rows as the SDK's own
  `vm_verify.evaluate` where the two are comparable.
- **The attested workload** (#12): the `e2e-verifier` answer's `workload` and the verdict record's
  `attested_workload` are `{chute_id, config_id, image_digest}` as the TD attested them (the quote
  binds them and the attestation service signed them), for a passed verdict of a quote that binds
  its workload (VM image 1.6.0 and later); null otherwise.

### Changed

- **Web `details.workload`** (#12): null unless the verdict passed and its quote binds the
  workload, as the `e2e-verifier` answer's `workload`. It used to show the evidence's workload for
  any verdict of a bound layout, including one that did not pass.

## 0.11.0

### Added

- **`web/`: chutes-attest-web** (#9). The inference-evidence profile as a TypeScript package for a
  web page: Intel DCAP by dcap-qvl 0.5.3 compiled to WebAssembly, every request made through a
  fetcher the page supplies, the `e2e-verifier` codes and a level (`strong` or `vm`). Its tests run
  the Python profile and the package on the recorded evidence, the Python tests' one-field changes
  and the scenarios of `web/tools/reference.py`, and require the same verdicts
  (`web/test/crosscheck.test.ts`). The package's own version is 0.1.0.
- **What NVIDIA's verdict covers** (#10): `InferenceVerdict.gpu_attested`, the record's
  `gpu_attested`, the `e2e-verifier` answer's `gpu` and the web answer's `details.gpu` are
  `{attested, of, mode, one_gpu}`: n GPUs attested of the matched measurement row's N (1 of 8 for
  a pod on one GPU of a shared VM), under the rule `mode`. In the verdict and its record it is
  null unless I7 passed; in the sidecar and web answers, unless the whole verdict passed.
- **`checks.nvidia_may_be_asked`** (#10): whether a caller may ask NVIDIA, given the verdict
  computed without an answer (I1-I6 pass). The `e2e-verifier` sidecar and the web package ask
  NVIDIA only then.
- **Code `clock`** (#11): no decision because NVIDIA's answer is dated after the local clock by
  more than 60 s, and nothing else is undecided or refused. The verdict, the sidecar answer and
  the web answer name it, so a client can ask for the clock to be set instead of reporting an
  attestation failure.

### Changed

- **X.509 versions** (#8): a certificate of an X.509 version other than v1 or v3 is a refusal, not
  an exception, in I5 (the evidence certificate), I7 (the GPU certificate chains and NVIDIA's key
  set) and the TDX collateral signer rule.
- **Receipt mode** (#10):
  - an `expected_measurements` row may carry only the fields a signed payload covers
    (`receipt.RECEIPT_PIN_KEYS`); `verify_receipt` refuses any other key, and
    `runtime_verifier.measurement_manifest` reads only the row's own top-level values;
  - a row's `runtime_events` must be the known protocol, and the pin and the statement's event log
    must agree (a log under a pin naming no protocol is refused);
  - an SNP row's VMPL and ID-key digest equal the signed launch contract's; a VMPL no signed
    payload covers must be 0.
- **Served platform-contract pins** (#10): `runtime_events` is compared with the signed row, and a
  pin may carry only the signed row's values and the serving labels (`SERVED_PIN_LABELS`).
- **Pinned TLS context** (#10): every handshake requires the peer's leaf to hold the pinned
  certificate's own public key; renegotiation is off. Direct quote and report reads are bounded
  and ignore proxy settings.
- **Inference profile, I7** (#10):
  - each GPU is of the model of one of the matched row's GPU types (its identity certificate's chip
    and, from Blackwell on, its report's `CHIP_INFO`), and NVIDIA's token names that model
    (`hwmodel`) and the GPU's leaf certificate (`ueid`);
  - each report's SPDM request carries the key binding (checked locally);
  - NVIDIA's tokens and signing certificates are valid at the time of the answer;
  - Hopper takes a whole Protected-PCIe board: a row of 8 GPUs, each signing links to the same 4
    NVSwitches; a row of another Hopper count is refused before NVIDIA is asked;
  - the NRAS request is bounded.
- **Manifests** (#10): one `tee_type` rule for the validator and the verifier's dispatcher (an
  explicit `tee_type` must name the manifest's TEE); unknown keys in the SNP and TDX measurement
  blocks are refused.
- **`e2e-verifier`** (#10): answers are kept per caller (the API key's SHA-256).
- **`e2e-keys`** (#10): an entry lasts `--max-age` from the request for its evidence; the
  `--serve` socket is created with mode 0600.
- **TDX quote v5** (#10): the QE ISVSVN of the module-identity fallback is read at a v5 quote's
  offsets; other versions are refused.

### Verdicts that can change

- Refused where 0.10.0 passed:
  - inference profile: Hopper instances on a row of other than 8 GPUs, or whose 8 GPUs do not all
    sign links to the same 4 NVSwitches; GPUs of another model than the row's types; NVIDIA tokens
    whose `ueid` or `hwmodel` do not name their GPU; an NVIDIA signing certificate no longer valid
    at the time of the answer;
  - receipt mode: rows or served pins with fields no signed payload covers; an SNP row whose VMPL
    or ID-key digest differs from the signed launch contract, or that names a nonzero VMPL no signed
    payload covers; a statement event log under a pin that names no runtime-event protocol;
  - manifests with unknown keys in their measurement blocks; an explicit `tee_type` that
    contradicts the manifest.
- No decision (`clock`) where 0.10.0 passed: a clock more than 60 s behind NVIDIA's.
- Either way: the module-identity fallback reads a TDX v5 quote's QE ISVSVN at the v5 offsets
  (0.10.0 read v4 offsets).
