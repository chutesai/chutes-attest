# Building and testing chutes-attest

chutes-attest is a pure-Python package (`chutes_attest/`) built with `poetry-core`. It needs
CPython 3.10 to 3.12; the test lock targets CPython 3.12 on x86_64 Linux.

## Test

```
make test
```

`make test` creates `.venv`, installs `requirements-test.txt` with `pip --require-hashes` (every
package and its sha256 digests: the runtime dependencies, `poetry-core` and the test runner),
installs this package into it without fetching anything else, and runs `pytest` over `tests/`.
`scripts/no_skips.py` then reads the JUnit report and fails the run when any test was skipped or
none ran. The tests make no connection beyond the loopback interface;
`tests/unit/test_chutes_attest_offline.py` denies the network outright.

CI (`.github/workflows/ci.yml`) runs `make test` on `ubuntu-24.04` with its CPython 3.12, with
`permissions: contents: read`, no secrets and `actions/checkout` pinned by commit.

## Test data

- `tests/assets/`: real evidence. Intel TDX quotes with DCAP collateral, AMD SEV-SNP reports with
  their VCEKs and AMD KDS chains and CRLs (Milan, Genoa, Turin, Siena), Google's EK/AK CA
  intermediates and firmware launch endorsements, and the GCE confidential-computing TCB root.
  `tests/assets/README.md` and the README in each subdirectory name the files.
- `tests/vectors/`: the TDX and SNP policy vectors, each file pinned by sha256 in its
  `index.json`.
- `tests/assets/inference/`: real evidence of Chutes inference instances as `api.chutes.ai` served
  it, with the Intel DCAP collateral and NVIDIA Remote Attestation Service answers and keys
  recorded for it (`tests/assets/inference/README.md`).
- `tests/fixtures/`: deterministic synthetic builders (an SEV-SNP chain and report, a TDX v4
  quote, a TDVF firmware layout), the report_data tag vectors and a sample `e2e-keys` document
  (`e2e_verified_keys_v1.json`). `tests/unit/runtime_bundle_kit.py` builds a signed evidence-v2
  bundle (statement, agent certificate, delegation leaf) from test keys for the `e2e-keys` tests.
  The synthetic SEV-SNP chain's RSA key is a test key embedded in `snp_synthetic.py`; it signs
  nothing outside these tests. `nvidia_synthetic.py` makes GPU and NVSwitch evidence and NVIDIA
  answers from keys made at run time.

## Dependencies

`requirements-test.in` lists the direct requirements; `make lock` re-resolves
`requirements-test.txt` with `uv`. `dcap-qvl` is pinned exactly to 0.5.3, the only version the
module-identity fallback in `chutes_attest/tdx_policy.py` applies to; `chutes_attest/tdx_verify.py`
refuses any other installed version.

GPU verification (`chutes_attest/gpu_nras.py` in manifest and receipt mode,
`chutes_attest/inference_evidence/nras.py` in the inference-evidence profile) asks NVIDIA's Remote
Attestation Service at run time. Its tests run offline: on recorded evidence with NVIDIA's recorded
answers, and on evidence and answers signed by test keys. Manifest verification calls `cosign` on PATH; the
tests replace it with stubs.

## Install

```
pip install .
```

installs the `chutes-attest` command (`chutes_attest.cli:main`).
