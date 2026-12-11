# chutes-attest

chutes-attest lets the user of a Chutes confidential instance (Intel TDX or AMD SEV-SNP) verify it
independently. It checks the hardware vendor's signature over the instance's attestation evidence,
binds that evidence to the TLS session it is talking over, and compares the measurements with a
signed manifest. It trusts neither the host running the instance nor the Chutes validator (the
Chutes service that places instances and relays their evidence).

## What a pass means

When `chutes-attest verify` exits 0:

- the evidence is signed by genuine Intel TDX or AMD SEV-SNP hardware. TDX quotes are checked with
  `dcap-qvl` 0.5.3 against the pinned Intel SGX Root CA on fresh Intel collateral; SEV-SNP reports
  against the pinned AMD root of the expected processor model, including AMD's CRL;
- the platform meets policy: on TDX the TCB status is `UpToDate` (Intel's "Needed" statuses only
  with `--allow-advisories`) and every Intel advisory is one you accepted; on SEV-SNP the
  reported, committed, current and launch TCB values each meet the floor below; the guest is not
  in debug mode;
- the evidence is fresh (bound to a new nonce) and bound to the public key of the exact TLS
  certificate the instance presented, so the TLS session ends inside the TEE;
- the measurements equal a manifest whose signature verified before any connection.

Limits:

- The SEV-SNP TCB floor is, per component, the highest of a built-in floor for the processor
  model, the manifest's `snp.platform_baseline` and its `snp.min_tcb`. The built-in floors are
  low: Genoa bootloader 7, tee 0, snp 23, microcode 72, below the levels AMD's current security
  bulletins name, and 0 for every component on Milan, Siena and Turin. The manifest therefore sets
  the real floor: read its `min_tcb` and `platform_baseline` before relying on a pass. AMD
  mitigation-vector bits and PLATFORM_INFO bits are required only when `snp.platform_baseline`
  names them.
- On GCP, Google joins the trust base. For SEV-SNP the SNP report measures only Google's
  firmware; the image identity comes from the GCE vTPM measured boot (the manifest's
  `vtpm_pcrs`), rooted in Google's EK/AK CA. Which OS the guest runs therefore rests on Google's software vTPM, not on AMD
  hardware. For TDX, Google's host VMM sets MR_OWNER, so which instance a quote comes from rests
  on Google's VMM; the TD's measurements are checked against Intel's signature either way. Google's
  host registry vouches that the instance runs on a Google host; the registry document is
  unsigned, so that check trusts TLS to storage.googleapis.com (see GCP).
- A manifest-mode pass proves the image, not which instance you reached. On GCP the instance is
  bound: `--gcp-identity` for SEV-SNP, the identity token and Google's provenance for TDX. On bare
  metal the evidence binds only your nonce and the TLS key, so another genuine instance of the
  same image passes too, and `--save-cert` pins that instance. The Chutes client from
  vms.chutes.ai binds the instance: for containers it checks the instance's signed runtime
  statement (owner, job and placement), and for SEV-SNP owner VMs on bare metal it checks
  HOST_DATA against your claim keys, the VM and its launch.
- A key-mode signature (`--manifest-key`) proves that the key holder signed the manifest, not that
  the manifest was published: it is not checked against the Rekor transparency log. The trust
  catalog serves the key beside the manifest, so keep the key you first trusted and compare it on
  later fetches.
- SEV-SNP launch measurements do not cover host-generated ACPI, SMBIOS or PCI tables; TDX measures
  them in RTMR0.
- A pass covers the attestation endpoint. Data-plane connections are covered only when pinned to
  the attested serving certificate (see Serving certificate).
- GPU instances also need NVIDIA verification through a verifier that is not published (see GPU
  instances).
- Side channels are outside the threat model.

## Install

chutes-attest is not published on PyPI. Install a release tag of this repository:

```
git clone --branch v0.9.0 https://github.com/chutesai/chutes-attest
pip install ./chutes-attest
```

It needs Python 3.10 to 3.12 and installs `dcap-qvl` 0.5.3. Manifest verification calls `cosign`
([installation](https://docs.sigstore.dev/cosign/system_config/installation/)), which must be on
`PATH`.

## Get the manifest

Chutes publishes the signed manifests of the images it offers on vms.chutes.ai in a trust catalog,
`https://vms.chutes.ai/api/compute/trust-catalog`. Each entry holds a manifest (base64), its
signature (base64) and the public key that signed it. To list the images and save one image's
files:

```
curl -s https://vms.chutes.ai/api/compute/trust-catalog | jq -r .payload | base64 -d > catalog.json
jq -r '.entries[].selector | select(.runtime == "job") | .image' catalog.json
IMAGE='<an image name from the list>'
jq --arg image "$IMAGE" '.entries[] | select(.selector.image == $image)' catalog.json > entry.json
jq -r .manifest entry.json | base64 -d > measurements.json
jq -r .manifest_signature entry.json > measurements.json.sig
jq -r .manifest_key entry.json > publisher.pem
```

Entries for VMs select by `artifact_id`, `vcpus` and `memory_mib` instead of `image`.

## Verify an instance

Use the instance's address and attestation port (`host` and `attest_port` in the connection
details Chutes gives you for it):

```
chutes-attest verify --host <instance-address> --port <attestation-port> \
  --manifest measurements.json \
  --manifest-signature measurements.json.sig --manifest-key publisher.pem \
  --save-cert attested.pem
```

The manifest signature is checked first, and an unsigned manifest is refused. A manifest signed
with cosign keyless signing is verified with `--manifest-bundle`, `--manifest-identity` (the
signing certificate's identity) and `--manifest-oidc-issuer` instead; that mode also checks the
signature's Rekor entry. The transcript lists every check as a named row with PASS, FAIL or
SKIPPED.

| Exit | Meaning |
|---|---|
| 0 | VERIFIED: every check passed |
| 1 | NOT VERIFIED: a check failed |
| 2 | verification could not complete (bad input, stale or unreachable collateral, no answer from a required service) |

`attested.pem` is the certificate whose key the evidence binds. Pin it for anything you send next,
for example the first push of an SSH key. The certificate names the guest as `attestation-service`
(and its local addresses), not the public address you reach it at, so connect by that name:

```
curl --cacert attested.pem --resolve attestation-service:<port>:<instance-address> \
  https://attestation-service:<port>/...
```

Run `chutes-attest verify --help` for every option, including TDX advisory handling
(`--allow-advisories`, `--accept-advisory-id`) and the collateral source
(`--tdx-collateral-source`).

## GCP

- SEV-SNP: pass the exact GCE instance you expect with `--gcp-identity identity.json`
  (`expected_project_id`, `expected_zone`, `expected_instance_id`). The Google-signed attestation
  key must name that instance.
- TDX: Chutes runs its GCP TDX instances in its own Google Cloud project, a deployment it calls
  Model A. Pass the identity token the Chutes validator signs for the instance (the
  `model_a_identity` field of its connection details) with `--model-a-identity token.jws`. The
  token must be signed by a key the manifest lists in `gcp_tdx.identity_key_ids`, and it only
  names the instance. chutes-attest then requires Google's provenance of it ([Verify an Intel TDX
  VM instance runs on Google
  Cloud](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/tdx-provenance)):
  MR_OWNER, which Google's host VMM sets, must be SHA-384 of the instance's PZID, and the quote's
  platform must be listed in Google's host registry in the instance's region. The registry document is unsigned: it is read
  from `https://storage.googleapis.com/confidential-host-registry/<ppid>` and trusted only through
  TLS (certifi's CA roots unless `SSL_CERT_FILE` or `SSL_CERT_DIR` name others). When the
  registry does not answer, the run exits 2.

## Receipt mode

Instead of a manifest, `verify` can check a release receipt: Chutes' signed record of one release,
with its source, build provenance, reproducible-build results, expected measurements, how each
measurement was confirmed (its qualification records, for example a capture on real hardware) and
the L0 publication, the signed manifest of the host image that boots a bare-metal host. You pass
the receipt, your intent (what you require: image digest, code hash, validator, isolation,
encrypted-image state and more) and the keys you trust (`--receipt`, `--intent`, `--receipt-key`,
`--provenance-key`, `--l0-publisher-keys`). The instance's signed runtime statement is then
checked against the intent.

Evidence comes from the instance, or from the validator's relay with `--evidence-url`. The relay
needs a Chutes API key: `--evidence-api-key-env NAME` reads it from environment variable NAME,
sends it only to the relay and never prints it.

**A caller must require `key_state: "applied"`.** An awaiting statement is not a running image.
It is signed and quoted, but no container exists yet; it lets the owner check the machine before
releasing the image key. `intent_checks` refuses an awaiting statement, and an independent
verifier must refuse it too.

What a receipt-mode pass proves depends on the intent:

- Reproduction and hardware capture are required by default. An intent that sets
  `require_reproduced: false` or `require_hardware_qualified: false` accepts a receipt without
  them; the transcript's `Reproduced bare-metal guest` line says whether anything was reproduced.
- A receipt published under transparency mode `none` is refused unless the intent sets
  `require_transparency: false`; its `receipt_transparency` row is then SKIPPED and the
  `chutes_receipt` trust root `partial`. A SKIPPED row checked nothing.
- `release_active` passes a `superseded` release, naming its successor, unless the intent sets
  `require_active_release: true`; a `retired` release always fails.
- Each pin (`code_sha256`, `validator_ss58`, `min_image_version`, `image_config_digest` and the
  others) fails its row when the statement does not carry or satisfy it. Without a pin, a field
  such as `code_sha256` or `validator_ss58` is not checked.
- Isolation is checked only when pinned. `isolated_netuid` in the intent, or
  `--require-isolated N`, fails `isolation_intent` unless the statement names exactly that subnet;
  `--require-isolated` exits 2 before connecting when the intent pins another netuid, and in
  manifest mode. `endpoint_callers_sha256` requires the statement to state an isolated endpoint
  for exactly that caller set with every restriction; without it a stated isolation is only
  reported. Who may call an isolated endpoint is still decided by the Chutes validator.

## Runtime events

A manifest with a `runtime_events` block (`{"protocol": "chutes-runtime-events/v1"}`) describes an
image whose guest records what it serves in a runtime register: the agent's start, an operator
`guest_ops` login, each placement (account, job, image digest, code hash, isolation, the encrypted
image's key and the volumes), each key that reached the placement (kind and volume, no key
material) and each teardown, each recorded before the step takes effect. The register is RTMR3 on
TDX (the manifest's `rtmr3` is then its value at boot) and the GCE vTPM's PCR15 on Google Cloud
SEV-SNP. `chutes_attest/runtime_events.py` is the protocol.

Under such a manifest a pass also means:

- the guest's event log replays from the boot value to the register in the evidence (manifest mode
  fetches `/runtime-events/event-log` after the quote and replays the prefix the quote holds;
  receipt mode replays the log in the signed runtime statement), so no event can be left out or
  changed;
- no operator `guest_ops` login was granted in the guest this boot (rows `runtime_events`);
- in receipt mode, the open placement in the log is the workload the statement names (row
  `runtime_events_placement`).

Limits:

- Bare-metal SEV-SNP has no runtime register. There the log is bound only by the agent's signed
  statement and the report's REPORT_DATA: it shows what the measured agent recorded, and nothing
  about a guest whose root is compromised by another route.
- A register shows what was recorded, not that nothing else ran: anything with root in the guest
  can add events, but it cannot remove one.
- A verifier that does not know the block ignores it: on TDX it then refuses the extended RTMR3; on
  SEV-SNP it checks nothing of the log.

## Owner-held volume keys

A runtime statement may carry `member_volume_key` when the placement has an owner-held volume open:
the volume's `storage_uuid`, the `key_check` of the key that opened it, whether this boot formatted
the volume (`initialized_this_boot`) and how the key arrived (`key_source`: `prompt` or `posted`).
chutes-attest checks its exact shape as part of the signed statement. Comparing `key_check` with the
key the owner holds is the owner's client's step: a volume opened with another key is not the
owner's.

## Serving certificate

In receipt mode the workload's data plane is a separate TLS endpoint, whose certificate the
attested agent key issues. `--serving-port <port>` requires that port's certificate to carry the
attested serving key (`serving_tls`), `--save-serving-cert serving.pem` saves it, and the
transcript prints its key's SPKI sha256 (`serving_spki_sha256`). The certificate names only
`chute-<config_id>`, no IP address, so connect by that name:

```
curl --cacert serving.pem --resolve chute-<config_id>:<port>:<instance-address> \
  https://chute-<config_id>:<port>/...
```

The transcript prints this command only when the name is a plain DNS name equal to
`chute-<config_id>` of the verified statement. Otherwise it prints a warning: do not paste that
name into a command (it can carry shell syntax), treat the placement as suspect, and if you still
connect, pin `serving_spki_sha256` with a client that checks the key rather than the name. Never
disable certificate verification (`--insecure`) to reach the bare address; that drops the pin.

## GPU instances

A GPU manifest (one with a `gpu` block), or a GPU instance in receipt mode, also requires NVIDIA
GPU verification, which runs the external `chutes-nvattest` verifier. chutes-nvattest is not
published, so chutes-attest cannot verify a GPU instance on its own: without it on `PATH`,
verification fails (NOT VERIFIED). The GPU options of `verify` (`--require-gpu`,
`--expected-binding`, `--owner-token-env`) apply only to GPU instances.

## Other commands

- `chutes-attest e2e-keys` verifies a chute's instances through the validator's evidence relay
  and writes only their attested E2E keys for
  [e2ee-proxy](https://github.com/chutesai/e2ee-proxy) (`--serve` runs it as a sidecar on a Unix
  socket).
- `chutes-attest verify-platform-contract` checks a platform contract, the platform measurements
  Chutes serves for VM images that customers bring themselves: it verifies the release receipt the
  contract embeds and requires every served measurement pin to equal exactly one entry of the
  receipt's signed `expected_measurements`.

## Library

```python
import asyncio
from chutes_attest import verify_instance
from chutes_attest.manifest import load_verified_manifest

manifest = load_verified_manifest(
    "measurements.json",
    signature_path="measurements.json.sig",
    public_key_path="publisher.pem",
)
result = asyncio.run(verify_instance(host="203.0.113.10", port=8443, manifest=manifest))
assert result.passed
print(result.pinned_cert_pem)
```

`chutes_attest.offline` re-verifies stored evidence (TDX with its DCAP collateral, SEV-SNP with
its certificate chain and CRL, GCE vTPM quotes) at a caller-chosen instant without network
access.

## Build and test

```
make test
```

builds a virtual environment from the hash-locked `requirements-test.txt`, installs the package
and runs the suite; a skipped test fails the run. See `BUILD.md`.

## Layout

| Path | Contents |
|---|---|
| `chutes_attest/` | the package: `cli.py` (command line), `verifier.py` (manifest mode), `runtime_verifier.py` (receipt mode), `tdx_*`, `snp_*`, `gcp_*` (per-platform verification), `offline.py` |
| `tests/unit/` | the test suite |
| `tests/assets/` | real evidence: TDX quotes and Intel collateral, SEV-SNP reports, AMD and Google certificates |
| `tests/vectors/` | TDX and SEV-SNP policy vectors, pinned by sha256 |
| `tests/fixtures/` | deterministic synthetic evidence builders |

## Licence

[PolyForm Shield 1.0.0](https://polyformproject.org/licenses/shield/1.0.0) (`LICENSE`): any use,
including commercial, except providing a product that competes with Chutes. The certificates and
collateral published by Intel, AMD and Google that it pins or tests with are theirs (`NOTICE`).
