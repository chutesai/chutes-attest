# chutes-attest-web

The browser verifier of a Chutes inference instance: whether an instance's listed end-to-end (E2E)
key is attested, before a page encrypts to it. It runs chutes-attest's inference-evidence profile
(`chutes_attest/inference_evidence`, checks I1-I7 and P8; see the main README, "Inference
evidence") in TypeScript, with Intel's DCAP quote verification done by dcap-qvl 0.5.3, the release
the Python verifier pins, compiled to WebAssembly. The two verifiers are tested against each other
on the same recorded production evidence and the same changes to it (`test/crosscheck.test.ts`).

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
| `details` | layout, matched measurement row, GPU mode and what its check does not cover, `gpu` (on a pass: `{attested, of, mode, one_gpu}`, n GPUs attested of the row's N, 1 of 8 for a pod on one GPU of a shared VM), `workload` (on a pass of a quote that binds it, VM image 1.6.0 and later: `{chute_id, config_id, image_digest}` as the TD attested them, never the listing's; else null; a page that pins image digests counts a pass with null as a pin failure, and never reads `record.workload`), TCB status, every check's result, and the verdict record of the Python profile |

`requireWorkloadBinding: true` refuses instances on VM images before 1.6.0. Hopper passes only as a
whole 8-GPU board (a row of another count of Hopper GPUs never passes), and a GPU must be of the
model of one of the matched row's GPU types, as in the Python profile.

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

Intel's and NVIDIA's answers are signed and checked here, so a relay in between cannot forge them.
It can withhold them, and it can serve older genuine collateral: TCB Info and QE Identity issued up
to 30 days before the verification (with `tcbEvaluationDataNumber` at least 19), and CRLs before
their `nextUpdate`, which can hide a TCB recovery or a revocation published since. The Python
verifier fetching from Intel directly does not have that exposure; `minTcbEvaluationDataNumber`
raises the floor.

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
npm test            # needs ../.venv (make venv) for the cross-check, and Playwright's Chromium
npm run build       # dist/
npm run size
dcap-wasm/build.sh  # rebuild dcap/dcap.wasm (Rust 1.100.1, clang 18)
dcap-wasm/licenses.sh  # regenerate THIRD_PARTY_LICENSES (cargo-about 0.9.3, after build.sh)
npm run pack-check  # the tarball carries the module, the licences and THIRD_PARTY_LICENSES
```
