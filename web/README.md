# chutes-attest-web

The browser verifier of a Chutes inference instance: whether an instance's listed end-to-end (E2E)
key is attested, before a page encrypts to it. It runs chutes-attest's inference-evidence profile
(`chutes_attest/inference_evidence`, checks I1-I7 and P8; see the main README, "Inference
evidence") in TypeScript, with Intel's DCAP quote verification done by dcap-qvl 0.5.3, the release
the Python verifier pins, compiled to WebAssembly. The two verifiers are tested against each other
on the same recorded production evidence and the same changes to it (`test/crosscheck.test.ts`).
It also checks an instance of a bring-your-own Intel TDX VM endpoint ("A TDX VM endpoint" below),
tested against its Python reference the same way (`test/vmcrosscheck.test.ts`).

## Use

```ts
import { createVerifierCache, loadDcap, verifyInstance } from "chutes-attest-web";
import dcapUrl from "chutes-attest-web/dcap.wasm?url"; // or any way to get the module's bytes

await loadDcap(fetch(dcapUrl)); // checks the bytes' sha256 (DCAP_WASM_SHA256)
const cache = createVerifierCache();

const result = await verifyInstance(
  {
    chuteId, instanceId, configId, version,  // the instance's /e2e/instances listing entry
    chuteEvidence,                           // GET /chutes/{chute_id}/evidence?nonce= bytes
    fetchedAt,                               // when that evidence was fetched
  },
  {
    nonce,                                   // the nonce the evidence was requested with
    e2ePubkey,                               // the listed key, exactly as listed
    measurements,                            // GET /servers/tdx/measurements bytes
    imageDigests,                            // GET /chutes/image_digests bytes
    fetcher: (url, init) => fetch(relay(url), init),
    cache,
  },
);
if (result.verified) {
  // encrypt to e2ePubkey until result.validUntil; result.level is "strong" or "vm"
}
```

`verifyInstance` never throws for what the evidence or the services supply. Its answer:

| Field | Meaning |
|---|---|
| `verified` | true only with `code` `ok`: encrypt to the key, and only until `validUntil` |
| `level` | `strong`: VM image 1.6.0 or later, the key bound with the workload (chute, launch config and image digest, pinned to the listed version's digest); `vm`: the key is bound to an attested VM (an image before 1.6.0, or a bound quote checked without an image-digest list); null when not verified |
| `code` | the `e2e-verifier` sidecar's codes: `ok`, `not_listed`, `quote_invalid`, `debug`, `tcb`, `measurement`, `key_binding`, `responder`, `gpu`, `workload`, `unavailable`, `timeout`, and `clock`: no decision, and the only cause is that NVIDIA's answer is dated after the device's clock by more than 60 s (ask the user to set the clock, then retry) |
| `reason` | the checks that failed or could not be decided, one line each |
| `validUntil` | the earliest of the verdict time plus `maxAge` (900 s), the collateral's next update and the expiry of NVIDIA's token |
| `details` | layout, matched measurement row, GPU mode and its scope text, `gpu` (on a pass: `{attested, of, mode, one_gpu}`, n GPUs attested of the row's N, 1 of 8 for a pod on one GPU of a shared VM), `workload` (on a pass of a quote that binds it, VM image 1.6.0 and later: `{chute_id, config_id, image_digest}` as the TD attested them; else null. To pin image digests, compare them with it, count a pass with null as a pin failure, and read it rather than `record.workload`), TCB status, every check's result, and the verdict record of the Python profile |

`requireWorkloadBinding: true` refuses instances on VM images before 1.6.0. Hopper passes only as a
whole 8-GPU board (a row of another count of Hopper GPUs never passes), and a GPU must be of the
model of one of the matched row's GPU types, as in the Python profile.

## A TDX VM endpoint

`verifyVmEndpointInstance` checks an instance of a bring-your-own Intel TDX VM endpoint before a
page encrypts to the E2E key the endpoint's listing names for it. The wire formats are
chutes-vm-endpoint-gate's specification (`/attest` and REPORTDATA in 4.1, the signed measurement
document in 4.2), and the check is the exact-entry subset of chutes-vm-sdk's
`chutes/endpoint/vm_verify.py`.

```ts
import { loadDcap, parseVmListing, verifyVmEndpointInstance } from "chutes-attest-web";
import dcapUrl from "chutes-attest-web/dcap.wasm?url"; // or any way to get the module's bytes

await loadDcap(fetch(dcapUrl)); // once; Intel DCAP runs in this module
// The validator's GET /endpoints/{id}/instances for the endpoint the page asked for, relayed byte
// for byte (throws VmEndpointError when it is refused or names another endpoint).
const listing = parseVmListing(listingBytes, endpointId);
const nonce = crypto.getRandomValues(new Uint8Array(32));
// The VM's /attest body for that nonce (64 lower-case hex), relayed byte for byte.
const attest = await fetchEvidence(instanceId, nonceHex(nonce));
const result = await verifyVmEndpointInstance(
  { listing, endpointId, instanceId, attest, nonce, fetchedAt },
  { measurementKeys: [PINNED_KEY_B64], machineTypes: ["c3-standard-4"], imageSha256s: [PINNED_IMAGE], fetcher, cache },
);
if (result.verified) {
  // encrypt to the listed e2e_pubkey of instanceId until result.validUntil
}
```

`measurementKeys` are the Ed25519 public keys of the measurement documents' signer that the page
pins (base64 of the 32 raw bytes), and `machineTypes` the machine types it allows. `imageSha256s`
optionally pins the images (the listing's `vm.image_sha256`, lower-case hex): absent, any image a
pinned key signed a document for passes; an empty list refuses every listing. Documents do not
expire, so without an image pin, retiring an image means rotating the measurement key. `endpointId`
is the endpoint the page asked for: the listing must name it, and a listing passed already read must
have been read for it. The rows, in the order that decides the code (the first failing row's code
is the answer's):

| Row | What passes | Code when it fails |
|---|---|---|
| `listing` | the instance is in the listing; `parseVmListing` reads the listing as `validate_listing` does (at most 4 MiB of strict JSON; the endpoint id; `kind` `tdx_vm`; owner, mode, routes and callers; the `vm` block; up to 16 documents in canonical base64 with their sha256; 1 to 16 instances with their GCE ids, zone, 1184-byte E2E key and nonces; `nonce_expires_in`) | `not_listed` (`listing_invalid` when the listing is refused or is another endpoint's) |
| `evidence` | the `/attest` reader rules: at most 65,536 bytes of strict JSON, exactly `quote` and `public_key`, canonical base64, a quote of 1 to 32,768 bytes and a 1184-byte key; the key is the listed `e2e_pubkey` | `attest_invalid`; `not_listed` for another key |
| `quote` | a TDX quote v4 with DEBUG clear, Intel DCAP over the collateral fetched through `fetcher` under the pinned Intel root, and the TDX policy (TCB status, advisories, TD attributes): the inference profile's I3 | `quote_invalid`, `debug`, `tcb` (no verdict: `unavailable`, including before `loadDcap`) |
| `binding` | REPORTDATA = SHA-512(`"chutes-tdx-endpoint-attest-v1"` ‖ 0x00 ‖ the page's 32-byte nonce ‖ the key) | `binding` |
| `vm` | the listing's `vm.machine_type` is a pinned one, and its `vm.image_sha256` too when the page pins images | `machine_type`, `image` |
| `measurements` | spec 4.2 steps 1-5 for each listed document under any pinned key (the size; Ed25519 over the exact bytes, nothing parsed before it verifies; strict JSON of exactly `type`, `image_sha256`, `accept`; 1 to 32 entries of either form, none with an all-zero RTMR2; `image_sha256` the listing's `vm.image_sha256`; a document that fails is skipped), then, documents in listing order and entries in document order, the first exact entry of the listing's machine type whose `mrtd`, `rtmr0`, `rtmr1` and `rtmr2` equal the quote's, and `rtmr3` too unless it is null | `measurements_unsigned` (no document verifies), `measurements_unmatched` |

The answer: `verified` (only with `code` `ok`), `code` (one of `ok`, `listing_invalid`,
`not_listed`, `attest_invalid`, `quote_invalid`, `debug`, `tcb`, `binding`, `machine_type`, `image`,
`measurements_unsigned`, `measurements_unmatched`, `unavailable`, `timeout`; `clock` is in the type
and never given by this check), `reason` (the rows that failed or could not be decided, one line
each), `validUntil` (Unix milliseconds: the earliest of the fetch time plus `maxAgeSeconds`, at
most 900, and the collateral's next update), and `details`: the VM's key as presented, the quote's
registers, the TCB status and advisory ids, the matched document and entry
(`{documentIndex, documentSha256, entryIndex, machineType, imageSha256}`), and every row's result.
It never throws for what the listing, the VM or Intel's service supply; a configuration it cannot
use (no key or machine type pinned, image pins that are not lower-case sha256 hex, a nonce that is
not 32 bytes, a maximum age above 900 s) is `unavailable`. Intel's PCS is asked only for a TDX quote
v4 without DEBUG whose evidence reads and carries the listed key, and the check makes no other
request. Its signatures and hashes are WebCrypto's Ed25519, SHA-512 and SHA-256; where WebCrypto
has no Ed25519 the answer is `unavailable`.

What this check does not establish:

- **No firmware admission.** A firmware-following entry (`mrtd` `gce-endorsed` with an RTMR0
  template) never matches here, and an exact entry's MRTD is taken as the document states it.
  chutes-vm-sdk and the validator also require the MRTD to be a Google-endorsed TDVF build at or
  above the firmware floor; here that rests on the document's signer, who puts only admitted MRTDs
  into exact entries.
- **No Google provenance of the instance** (the SDK's `provider_root` row). The project number,
  zone and instance id are the listing's, not checked with Google's host registry, and
  `MR_CONFIG_ID` and `MR_OWNER_CONFIG` are not read.
- **The page's pins are the trust anchors.** A document counts only under a pinned key; the
  listing's `measurement_key_sha256` is not relied on (a reason names it when it is not a pinned
  key's fingerprint). Without an image pin, the image is the listing's `vm.image_sha256`, which the
  signed document must name. The owner, mode, routes and callers are read and returned, not
  compared with anything.

The tests (`test/vmEndpoint.test.ts`) run the specification's vectors, copied into
`test/vm-endpoint/` (`SOURCES` names their repositories, commits and sha256): REPORTDATA and the
`/attest` answers the gate refuses, the 17 document cases and 17 match cases, and the quote layout.
The passing case uses the vectors' synthetic quote, which binds a known nonce and key and carries the
vectors' registers but has no Intel signature, so Intel's verifier is a stand-in there (the rest of
I3 runs). Intel DCAP itself runs on a genuine GCP TDX quote with its stored collateral, served
through the fetcher as Intel's PCS serves it: its quote row passes, and its binding fails, since its
REPORTDATA was made for another purpose. `test/vmcrosscheck.test.ts` runs `tools/vm_reference.py`
(chutes-vm-sdk's `vm_verify` for the listing, the reader rules, REPORTDATA, the documents and the
match, and chutes-attest's I3 for the quote) and this package on the same scenarios and requires
the same code, rows, registers, matched entry and expiry; the reference refuses a JSON `null` caller,
which the SDK's listing reader accepts. Where the two compositions are comparable, the SDK's own
`vm_verify.evaluate` also runs on each scenario (an admission that admits exact entries only,
Google's provenance stubbed), and its quote, binding and measurements rows must agree with this
check's.

## The network

Every request goes through `fetcher`, a `fetch`-compatible function the page supplies, and goes to
one of: Intel's PCS for the quote's collateral (PCK CRL, TCB Info and QE Identity under `pccsUrl`,
default `https://api.trustedservices.intel.com`, and the root CA CRL from
`https://certificates.trustedservices.intel.com/`), and NVIDIA's Remote Attestation Service
(`nrasAttestUrl`, `nrasJwksUrl`). The requests carry the quote's platform (FMSPC, CA type) and the
GPU evidence with its challenge; no content. NVIDIA is asked only after every other check of the
TD passed (I1-I6: the GPU evidence is what a verified TD signed under the key binding), as the
Python sidecar does. Answers are read up to a bound. The package calls no
other network API and never fetches its own WebAssembly: the page passes the bytes to `loadDcap`.

Intel's and NVIDIA's answers are signed and checked here, so a relay in between can't forge them,
but it can serve older genuine collateral: TCB Info and QE Identity issued up to 30 days before the
verification (with `tcbEvaluationDataNumber` at least 19), and CRLs before their `nextUpdate`. Set
`minTcbEvaluationDataNumber` to raise the floor, or use the Python verifier, which fetches from
Intel directly.

`fetchedAt` dates the verdict: it expires `maxAge` after the evidence was fetched (and never later
than the collateral's next update or NVIDIA's token), a `fetchedAt` later than now counts as now,
and evidence past its validity is `unavailable`.

## Content-Security-Policy

Compiling the module needs `'wasm-unsafe-eval'` in `script-src` of the page or worker that loads it;
`'unsafe-eval'` is not needed (`test/csp.test.ts` runs the recorded cases in Chromium under
`script-src 'self' 'wasm-unsafe-eval'`, in a page and in a module worker).

## dcap-qvl in WebAssembly

`dcap-wasm/` wraps dcap-qvl 0.5.3 in a plain C ABI with no imports (no wasm-bindgen); `build.sh`
writes `dcap/dcap.wasm` and its pin `src/dcap/pin.ts`. The build is reproducible: the toolchain
is `rust-toolchain.toml`'s, the dependency versions are dcap-qvl 0.5.3's own lock file
(`Cargo.lock`, built with `--locked`), ring's C parts are compiled by clang 18, and build paths
are mapped to fixed prefixes. CI rebuilds the module and compares the bytes
(`dcap-wasm/build.sh --check`, which stops with the expected and found compiler versions when the
runner's clang-18 is not the 18.1.3 the module was built with).

The verification is dcap-qvl's own `QuoteVerifier::verify` under its `DefaultConfig` (the `ring`
backend), the call its Python binding makes, with every check it makes natively: the PCK chain to
the pinned Intel SGX root with the PCK and root CA CRLs (revocation, unknown status denied,
expired CRLs refused), the TCB Info and QE Identity signatures and validity windows, the QE report
signature and hash, the QE identity policy, the quote signature, the platform and TDX module TCB
levels, and the TD attributes. The TypeScript side then applies chutes-attest's TDX policy as the
Python verifier does: collateral freshness, the TCB Signing certificate rule for the collateral's
signers, the module-identity TCB fallback for dcap-qvl 0.5.3's one known error, and the policy
checks.

`THIRD_PARTY_LICENSES` (in the package and in `dist/`) carries the licence texts, copyright lines
and authors of every crate compiled into the module and of the Rust standard library. It is
generated from `dcap-wasm/Cargo.lock` by cargo-about 0.9.3 (`dcap-wasm/licenses.sh`), and CI
regenerates it and requires the same bytes.

How the module differs from the Python wheel's build: it has no collateral fetching (dcap-qvl's
`report` feature; the same request and assembly code runs split around the page's fetcher,
`src/tdx/collateral.ts`), and it has only the `ring` crypto backend, where the wheel also carries
dcap-qvl's `rustcrypto` one, which certificate checks try after `ring`'s for the same algorithm.

## Build and test

```sh
npm ci
npm run typecheck
npm test            # needs ../.venv (make venv) for the cross-checks, Playwright's Chromium, and
                    # CHUTES_VM_SDK: a checkout of chutesai/chutes-vm-sdk at the commit
                    # tools/vm_reference.py pins (the VM endpoint check's reference)
npm run build       # dist/
npm run size
dcap-wasm/build.sh  # rebuild dcap/dcap.wasm (Rust 1.100.1, clang 18)
dcap-wasm/licenses.sh  # regenerate THIRD_PARTY_LICENSES (cargo-about 0.9.3, after build.sh)
npm run pack-check  # the tarball carries the module, the licences and THIRD_PARTY_LICENSES
```
