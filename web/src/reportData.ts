// What an inference instance's REPORTDATA must be (checks I4 and I5)
// (chutes_attest/inference_evidence/report_data.py).

import { concat, utf8Encode } from "./bytes.js";
import { imageDigestBytes, type Workload } from "./evidence.js";
import { sha256 } from "./sha256.js";

export const WORKLOAD_ATTESTATION_MIN_VERSION = "1.6.0";
export const UNBOUND = "unbound";
export const BOUND = "bound";
export type Layout = typeof UNBOUND | typeof BOUND;

const VERSION = /^([0-9]+)\.([0-9]+)\.([0-9]+)/;

/** The API's reading of a version: its leading ``major.minor.patch``, else ``0.0.0``. */
export function versionTuple(version: string | null | undefined): [bigint, bigint, bigint] {
  const match = VERSION.exec(version ?? "");
  if (match === null) return [0n, 0n, 0n];
  return [BigInt(match[1]!), BigInt(match[2]!), BigInt(match[3]!)];
}

function atLeast(a: [bigint, bigint, bigint], b: [bigint, bigint, bigint]): boolean {
  for (let i = 0; i < 3; i++) {
    if (a[i]! !== b[i]!) return a[i]! > b[i]!;
  }
  return true;
}

export function layout(version: string | null | undefined): Layout {
  return atLeast(versionTuple(version), versionTuple(WORKLOAD_ATTESTATION_MIN_VERSION)) ? BOUND : UNBOUND;
}

/** REPORTDATA[0:32] of a bound quote. */
export function boundValue(n: Uint8Array, workload: Workload, gpuEvidenceRaw: string, nvswitchEvidenceRaw: string): Uint8Array {
  if (n.length !== 32) throw new Error("the key binding is 32 bytes");
  return sha256(
    concat(
      n,
      imageDigestBytes(workload),
      sha256(utf8Encode(workload.chuteId)),
      sha256(utf8Encode(workload.configId)),
      sha256(utf8Encode(gpuEvidenceRaw)),
      sha256(utf8Encode(nvswitchEvidenceRaw)),
    ),
  );
}
