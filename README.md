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

On SEV-SNP the manifest sets the TCB floor (`snp.min_tcb` and `snp.platform_baseline`). The
built-in floors are low, so read those fields before relying on a pass.

A manifest-mode pass identifies the image. On bare metal, save the attested certificate with
`--save-cert` and pin it to stay on the instance you reached; on GCP, the identity options bind the
instance (see GCP). Pin data-plane connections to the attested certificate (see Serving
certificate).

## Install

chutes-attest is not published on PyPI. Install a release tag of this repository:

```
git clone --branch v0.13.0 https://github.com/chutesai/chutes-attest
pip install ./chutes-attest
```

or the wheel attached to the tag's GitHub release, after checking it against the release's
`SHA256SUMS`. `chutes-attest --version` prints the installed version.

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

Entries for VMs select by `artifact_id`, `vcpus` and `memory_mib` instead of `image`. The catalog
serves the key beside the manifest, so keep the key you first trusted and compare it on later
fetches.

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

On GCP, Google is part of the trust base: for SEV-SNP the image identity comes from the GCE vTPM's
measured boot (the manifest's `vtpm_pcrs`), and for TDX Google's host VMM sets MR_OWNER.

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

The intent decides what a pass requires:

- Reproduction, hardware capture and transparency are required unless the intent sets
  `require_reproduced`, `require_hardware_qualified` or `require_transparency` to false. The
  transcript's `Reproduced bare-metal guest` line says whether anything was reproduced, and a
  SKIPPED row checked nothing.
- `release_active` passes a `superseded` release and names its successor; set
  `require_active_release: true` to refuse it. A `retired` release always fails.
- Each pin (`code_sha256`, `validator_ss58`, `min_image_version`, `image_config_digest` and the
  others) fails its row when the statement does not carry or satisfy it. Fields without a pin are
  not checked.
- `isolated_netuid` in the intent, or `--require-isolated N`, requires the statement to name
  exactly that subnet. `endpoint_callers_sha256` requires an isolated endpoint for exactly that
  caller set, with every restriction.

## Runtime events

A manifest with a `runtime_events` block (`{"protocol": "chutes-runtime-events/v1"}`) describes an
image whose guest records what it serves in a runtime register: the agent's start, an operator
`guest_ops` login, each placement (account, job, image digest, code hash, isolation, the encrypted
image's key and the volumes), each key that reached the placement (kind and volume, no key
material), each model the signed launch declares once its files matched the declared digest, and each
teardown, each recorded before the step takes effect. The register is RTMR3 on TDX (the manifest's
`rtmr3` is then its value at boot) and the GCE vTPM's PCR15 on Google Cloud SEV-SNP.
`chutes_attest/runtime_events.py` is the protocol.

A model is named by its Hugging Face repository, the commit and a `chutes-model-manifest/v1`
digest: SHA-256 over the repository, the commit and the path, size and SHA-256 of every file the agent
checked, sorted by path. The repository and the commit are the launch's own words; only the digest
binds the files. Compute it yourself from the repository, or take it from somebody you trust.
`chutes_attest/model_manifest.py` computes it from a downloaded snapshot (`compute_manifest`) or a
published manifest (`manifest_digest`).

Under such a manifest a pass also means:

- the guest's event log replays from the boot value to the register in the evidence (manifest mode
  fetches `/runtime-events/event-log` after the quote and replays the prefix the quote holds;
  receipt mode replays the log in the signed runtime statement), so no event can be left out or
  changed;
- no operator `guest_ops` login was granted in the guest this boot (rows `runtime_events`);
- in receipt mode, the open placement in the log is the workload the statement names (row
  `runtime_events_placement`).

The row `runtime_events` names the models recorded for the open placement: the agent compared the
files of each with that digest before the workload started. To accept only the models you expect, pass
`--expected-models models.json`, a JSON list of `repo_id`, `revision` and `manifest_sha256`: an
instance whose log records others, or none, is NOT VERIFIED. From Python, use
`runtime_verifier.expected_models_check` on the result; its row fails for a result that did not pass.

This says which files were checked. Which model answers is decided by the image and code of the
placement, so compare those too: manifest mode prints them beside the models, and in receipt mode your
intent pins them.

Bare-metal SEV-SNP has no runtime register; there the log is bound by the agent's signed statement
and the report's REPORT_DATA.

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

A GPU manifest (one with a `gpu` block), or a GPU instance in receipt mode, also requires NVIDIA's
verdict on the GPUs. Once the machine's own checks have passed (the hardware, the measurements and, in
receipt mode, the release receipt and your intent), chutes-attest reads the evidence of the GPUs and
NVSwitches, which answers your nonce and the attested TLS key, and checks that every report is signed
by an NVIDIA device. It then sends the evidence to NVIDIA's Remote Attestation Service and checks the
signatures of the answer against pinned NVIDIA certificates. This needs outbound HTTPS to
`nras.attestation.nvidia.com` and no GPU or other program on your computer. A pass means:

- the evidence covers exactly the GPUs the manifest names, by number and architecture (`h100` and
  `h200` are both Hopper);
- NVIDIA confirms every GPU: it states that the certificate is valid and its revocation status good,
  secure boot is on, debug is off, and the measurements match the reference values NVIDIA signs for
  the driver and VBIOS;
- the GPUs' signed reports state one multi-GPU mode, which the result names:

| Mode | What the devices sign |
|---|---|
| `none` | a GPU passed through on its own. Several Hopper GPUs in one instance are refused in this mode |
| `protected-pcie` | a whole board of 8 Hopper GPUs in NVIDIA's Protected PCIe mode, each linked to exactly the 4 attested NVSwitches; every NVSwitch signs lock status `01` and links to 8 GPUs, and is confirmed by NVIDIA with its BIOS |
| `nvle` | Blackwell GPUs with NVLink encryption on |

Reports whose additional data starts with a header (`NVDAOD`), as newer NVIDIA drivers write it, are
judged in NVIDIA's claims version 4.0, all others in 3.0. In 4.0 NVIDIA must also state that the answers
it got on revocation are signed and fresh. A header of an unknown version is no verdict, and NVIDIA is
not asked.

NVIDIA receives the reports and certificates, which identify the devices, the nonce they answer and
your IP address. When its service gives no answer, or one this version cannot check, there is no
verdict, and the instance is not verified. In manifest mode `verify` then says that verification could
not complete; in receipt mode the row `runtime_evidence` names the reason.

The GPU options of `verify` (`--require-gpu`, `--expected-binding`, `--owner-token-env`) apply only
to GPU instances.

## Inference evidence

`chutes_attest.inference_evidence` verifies the evidence `api.chutes.ai` serves for the instances
of a Chutes TEE model, the instances an end-to-end (E2E) encrypted request goes to:
`GET /chutes/{chute_id}/evidence?nonce=` (every instance of a chute; no key for a public chute) or
`GET /instances/{instance_id}/evidence?nonce=` (one instance; needs an API key). Each instance's
TDX quote binds `n = sha256(nonce + e2e_pubkey)`, where `e2e_pubkey` is the instance's ML-KEM-768
key as `GET /e2e/instances/{chute_id}` lists it: directly before VM image 1.6.0, and from 1.6.0
hashed together with the chute, launch config and image the instance runs and its GPU and
NVSwitch evidence.

```python
from chutes_attest.inference_evidence import verify_inference_instance

verdict = verify_inference_instance(
    evidence_bytes,            # the per-instance answer's bytes, or an entry of
                               # chute_evidence.parse_chute_evidence(...) with chute_id_asked=
    nonce=nonce,               # the 64-hex nonce you sent
    chute_id=chute_id, instance_id=instance_id, e2e_pubkey=listed_key,
    config_id=listed_config_id, version=listed_version,
    measurements=measurement_list,   # inference_evidence.measurements.parse_measurements(...)
    collateral=dcap_collateral,      # Intel DCAP collateral for the quote (dcap-qvl JSON)
    gpu=nvidia_answer,               # inference_evidence.nras.GpuAnswer
    at=evidence_time,
)
assert verdict.admitted, verdict.detail
```

The library opens no connection: the caller fetches the evidence, the measurement list, Intel's
collateral and NVIDIA's answer and passes the bytes in. A caller that asks NVIDIA computes the
verdict without an answer (`gpu=None`) first and asks only when `nvidia_may_be_asked(verdict)` is
true (I1-I6 pass: NVIDIA is sent only GPU evidence a verified TD signed), then computes it again
with the answer. A verdict is `pass` only when every check passes:

| Check | What it verifies |
|---|---|
| I1 listing | the listed key is a 1,184-byte ML-KEM-768 key; evidence that names an instance names the listed one (the name is the API's label; I4 is what ties the evidence to the key) |
| I2 nonce | the evidence answers your nonce |
| I3 hardware | Intel DCAP verifies the TDX quote (a TD 1.0 report) to the pinned Intel root on fresh collateral; TCB `UpToDate`, no unaccepted advisory, DEBUG clear |
| I6 measurement | MRTD and RTMR0-3 equal a row of the measurement list |
| I4 key binding | REPORTDATA[0:32] binds `n` in the layout of the matched row's VM image version |
| I5 responder | REPORTDATA[32:64] binds the attestation service's RSA key, whose signature covers the nonce, the quote, the GPU evidence and (from 1.6.0) the workload |
| I7 GPU | every GPU is of the model of one of the row's GPU types (its identity certificate's chip, and from Blackwell on its report's `CHIP_INFO`) and its report's SPDM request carries `n`; NVIDIA's Remote Attestation Service verdict on every GPU under `n`, its tokens checked against NVIDIA's keys and valid at the time of the answer, each GPU token naming that GPU's leaf certificate (`ueid`) and model (`hwmodel`); and the confidential-computing mode rule for the GPUs' architecture and the row's GPU count (Hopper: a whole Protected-PCIe board, 8 GPUs each signing links to the same 4 NVSwitches; or, on a row of one GPU, that GPU signing single-GPU passthrough, without NVSwitches) |
| P8 workload | from VM image 1.6.0: the attested chute is the one you asked for, the launch config is the listed one, and optionally the image digest is the one `GET /chutes/image_digests` lists for the listed version |

What a pass means: the key was bound, for your nonce, into a quote by the attestation service of
a TD on genuine Intel TDX hardware, running a VM image whose measurements are a row of the list you
chose, with NVIDIA's verdict on its GPUs; for VM images from 1.6.0, the attestation service also
named this chute, launch config and image. `verdict.gpu_attested` (and the record's
`gpu_attested`) says what NVIDIA's verdict covers: `{"attested": n, "of": N, "mode", "one_gpu"}`,
n GPUs of the matched row's N (1 of 8 for a pod on one GPU of a shared VM), so a client can set its
own policy on it.

To decide yourself which VM images count, pass a pinned measurement list file in the format of
`GET /servers/tdx/measurements` instead of the live list. Instances on VM images before 1.6.0 bind
no workload (P8 is `not_applicable`); `require_workload_binding=True` refuses them. The profile
verifies Intel TDX evidence: request evidence with `include_amd=false`.

## In the browser

`web/` is the same profile for a web page: a TypeScript package (`chutes-attest-web`) that
verifies an instance's evidence in the browser before the page encrypts to its key, with Intel
DCAP done by dcap-qvl 0.5.3 compiled to WebAssembly and every request (Intel's collateral,
NVIDIA's verdict) made through a fetcher the page supplies. It answers with the `e2e-verifier`
codes and a level, `strong` (VM image 1.6.0 or later, workload bound and image digest pinned) or
`vm`. Its tests run both verifiers on the recorded evidence and every change the Python tests make,
and require the same verdicts. See `web/README.md`.

## e2e-verifier

`chutes-attest e2e-verifier` runs the inference-evidence checks as a local sidecar for an E2E
client (an E2E proxy, for example). The client lists a chute's instances itself
(`GET /e2e/instances/{chute_id}`) and, before it encrypts to a listed key, asks the sidecar over a
Unix socket whether that instance's key is attested.

```
chutes-attest e2e-verifier --socket /run/e2e-verifier/verifier.sock
```

The sidecar fetches the chute's evidence anonymously (`GET /chutes/{chute_id}/evidence`, no key for
a public chute, at most once a minute per chute or as long as the API's `Retry-After` says; the
API counts anonymous callers by IP, so sidecars behind one IP share that minute), or an
instance's own evidence with an API key when the chute's answer does not name it; Intel's
DCAP collateral from Intel PCS; the measurement list (`--measurements live`, or a pinned file); and
NVIDIA's verdict from NVIDIA's Remote Attestation Service (`--gpu nras`, the default; `--gpu off`
skips the GPU check and every answer says so). It needs outbound HTTPS to the evidence origin
(`--evidence-base`, default `https://api.chutes.ai`), `api.trustedservices.intel.com` and
`certificates.trustedservices.intel.com` (or the `--collateral-source`), and
`nras.attestation.nvidia.com`. `--profile evidence-v2` checks a validator's evidence-v2 relay with
the receipt-mode trust inputs instead (the same inputs as `e2e-keys`).

### Socket API, v1

HTTP/1.1 over the Unix socket, one request per connection (`Connection: close`).

`GET /v1/verify?chute_id=&instance_id=&e2e_pubkey=&config_id=&version=`

- Query values are percent-encoded; `+` is read as `+`, never as a space. `e2e_pubkey` is the key
  exactly as the listing gives it (canonical base64 of 1,184 bytes); `config_id` and `version` are
  the listing entry's. `config_id` is needed to admit an instance whose VM image binds its
  workload (1.6.0 and later); `version` only with `--pin-image-digests`.
- An optional `Authorization: Bearer <API key>` header is sent only on that request's fetch of the
  instance's own evidence (`GET /instances/{id}/evidence`), when the chute's answer does not name
  the instance; never on the chute-wide route, never logged or stored (answers are kept per caller,
  by the key's SHA-256, so one caller's answer never answers another). Without it the sidecar
  uses its own key (`--api-key-env`), if it has one. An instance the chute's answer names as
  failed or excluded is `unavailable`.
- The answer is HTTP 200:

  ```
  {"api": "chutes.e2e-verifier.v1", "verified": true, "code": "ok", "reason": "...",
   "valid_until": "2026-12-18T23:42:54Z", "verified_at": "2026-12-18T23:27:54Z",
   "profile": "inference-v1", "measurement": {"name": "...", "version": "1.6.0"},
   "gpu_mode": "ppcie-per-gpu",
   "gpu": {"attested": 8, "of": 8, "mode": "ppcie-per-gpu", "one_gpu": false},
   "workload": {"chute_id": "...", "config_id": "...", "image_digest": "sha256:..."},
   "layout": "bound", "cached": false}
  ```

  `gpu` (a pass with the GPU check on; else null) says what NVIDIA's verdict covers: `attested`
  GPUs of the matched measurement row's `of` (1 of 8 for a pod on one GPU of a shared VM), under
  the rule `mode`; a client may set its own policy on it.

  `workload` (a pass of a quote that binds its workload, VM image 1.6.0 and later; else null) is
  the chute, launch config and image digest the TD attested: the values the quote's REPORTDATA
  binds and the attestation service signed. To pin image digests, compare them with this field
  and count a pass with `workload: null` (an image before 1.6.0, or the `evidence-v2` profile) as
  a pin failure. Read `workload` (web: `details.workload`) rather than the verdict record's
  `workload`, which holds the evidence's values for inspection.

  Encrypt to the key only when `verified` is true, and only until `valid_until`. `code` is `ok`
  or the reason it is not: `not_listed`, `quote_invalid`, `debug`, `tcb`, `measurement`,
  `key_binding`, `responder`, `gpu`, `workload` (the evidence was refused by that check),
  `unavailable` (no decision: evidence, collateral, the measurement list or NVIDIA's answer
  could not be had, or the sidecar is busy), `clock` (no decision, and the only cause: NVIDIA's
  answer is dated after this host's clock by more than 60 s; set the clock and retry),
  `timeout`, `not_served` (`--chute-id` names another chute) or `refused` (evidence-v2: the trust
  policy refused it). `reason` is text for logs.
- A malformed request answers 400 (`bad_request`), another path 404 (`not_found`), another method
  405 (`method_not_allowed`), with the same body and `verified` false.

`GET /v1/health` answers 200 with the API name, the profile and the settings, among them
`timeout_seconds` (a client waits at least that long, plus a margin, for `/v1/verify`),
`refusal_seconds`, `max_age_seconds`, `measurements`, `gpu` and `codes`.

Stability: within `chutes.e2e-verifier.v1` the paths, parameters and fields above keep their
meaning. Fields and codes may be added; a client ignores fields it does not know and treats a
code it does not know as not verified. An incompatible change gets new paths (`/v2/...`).

Behaviour: a pass is kept until its `valid_until` (at most `--max-age`, 900 s by default, from
the time its evidence was fetched, and never past the collateral's next update or NVIDIA's
token) and only for the same listed key, `config_id` and `version`; any other answer except
`timeout` is kept for `--refusal-seconds` (60). One verification per instance runs at a time; at
most `--max-concurrency` (8) run at once and `--max-pending` (256) requests are in progress
(running or waiting); a request's waiting and verification take at most `--timeout` (30 s), or it
answers `timeout`. A request head must arrive within 5 s. The socket is created with mode
`--socket-mode` (660): put it in a directory only the client's group can reach.

## Other commands

- `chutes-attest e2e-verifier` (above) answers E2E clients over a Unix socket.
- `chutes-attest e2e-keys` verifies a chute's instances through a validator's evidence-v2 relay
  (the runtime statement the guest agent signs, in receipt mode) and writes only their attested
  E2E keys to a file (`--serve` answers on a Unix socket instead, with an unversioned
  `GET /verify`; the socket is created with mode 0600, for its owner only). An entry is valid for
  `--max-age` seconds from the request for its evidence. It needs a validator that serves
  evidence v2; for `api.chutes.ai` use `e2e-verifier`.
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

A result whose `passed` is false is a refusal: the instance failed a check. Without a verdict (Intel's
collateral or NVIDIA's service could not be had, for example) `verify_instance` raises
`chutes_attest.tdx_verify.VerifierUnavailable`, and the same call may be tried again. Its subclass
`UpdateRequired` means that trying again does not help until this package or the machine's NVIDIA driver
is updated; the message names which. For a GPU instance pass `owner_token`.

`chutes_attest.offline` re-verifies stored evidence (TDX with its DCAP collateral, SEV-SNP with
its certificate chain and CRL, GCE vTPM quotes) at a caller-chosen instant without network
access.

## Build and test

```
make test
```

builds a virtual environment from the hash-locked `requirements-test.txt`, installs the package
and runs the suite; a skipped test fails the run. See `BUILD.md`. The browser package's build and
tests are in `web/README.md`.

## Layout

| Path | Contents |
|---|---|
| `chutes_attest/` | the package: `cli.py` (command line), `verifier.py` (manifest mode), `runtime_verifier.py` (receipt mode), `runtime_events.py` and `model_manifest.py` (runtime events, model digests), `tdx_*`, `snp_*`, `gcp_*` (per-platform verification), `gpu_verify.py` and `gpu_nras.py` (GPU instances), `offline.py`, `inference_evidence/` (inference instances' evidence), `e2e_verifier.py` (the e2e-verifier sidecar) |
| `tests/unit/` | the test suite |
| `tests/assets/` | real evidence: TDX quotes and Intel collateral, SEV-SNP reports, AMD and Google certificates; `inference/`: inference instances' evidence with Intel collateral and NVIDIA answers |
| `tests/vectors/` | TDX and SEV-SNP policy vectors, pinned by sha256 |
| `tests/fixtures/` | deterministic synthetic evidence builders |
| `web/` | the browser verifier: `src/` (TypeScript), `dcap-wasm/` (dcap-qvl to WebAssembly), `dcap/dcap.wasm` (its pinned build), `test/` |

## Licence

[PolyForm Shield 1.0.0](https://polyformproject.org/licenses/shield/1.0.0) (`LICENSE`): any use,
including commercial, except providing a product that competes with Chutes.
`chutes_attest/inference_evidence/`, its TypeScript port in `web/` and `chutes_attest/policy/` are
under the MIT License (`NOTICE`); `web/dcap/dcap.wasm` is compiled from dcap-qvl (MIT) and the crates its `Cargo.lock`
names, each under its own licence (`NOTICE`). The certificates,
collateral and attestation answers published by Intel, AMD, Google and NVIDIA that it pins or
tests with are theirs (`NOTICE`).
