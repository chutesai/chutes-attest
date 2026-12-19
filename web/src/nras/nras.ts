// NVIDIA's verdict on an inference instance's GPUs: the NRAS request, NVIDIA's answer and key set,
// and their appraisal (chutes_attest/inference_evidence/nras.py).

import { b64decodeLenient, b64decodeValidate, b64encode } from "../b64.js";
import { asciiBytes, isAscii, toHex, utf8Encode } from "../bytes.js";
import { InferenceEvidenceError, loadJson } from "../common.js";
import { dumps, isList, isObject, obj, parseBytes, pyEquals, type JsonObject, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import { CertificateError } from "../x509.js";
import { chainIdentity, ChainError, type ChainIdentity } from "./chain.js";
import { certificatesOf, keyFor, TokenError, Unreadable, verifyToken } from "./jwks.js";
import {
  appraiseEat,
  applyCountRules,
  applyGpuModeRules,
  applySwitchModeRules,
  CLAIMS_VERSION,
  loadPolicy,
  MisconfiguredError,
  nrasTokens,
  policyAnchors,
  PolicyError,
  policyMode,
  requiresExpectedGpuCount,
  validExpectedGpuCount,
  type LegAppraisal,
  type Policy,
} from "./policy.js";
import { POLICY_TEXT } from "./policyText.js";
import { chipName, featureFlag, parseGpuReport, SpdmError, switchPdiSet, type GpuReport } from "./spdm.js";

export const NRAS_ORIGIN = "https://nras.attestation.nvidia.com";
export const NRAS_ATTEST_URL = `${NRAS_ORIGIN}/v4/attest/gpu`;
export const NRAS_JWKS_URL = `${NRAS_ORIGIN}/.well-known/jwks.json`;
export const NRAS_ISSUER = NRAS_ORIGIN;
export const PPCIE_PER_GPU_MODE = "ppcie-per-gpu";
export const NVLE_MODE = "nvle";
export const GPU_MODE_BY_ARCHITECTURE: Record<string, string> = { HOPPER: PPCIE_PER_GPU_MODE, BLACKWELL: NVLE_MODE };
const COUNT_RULES = obj([
  ["gpu_count", "expected"],
  ["distinct_device_certificates", true],
]);
export const VERIFIER = "nras";
export const SWITCH_EVIDENCE = "not appraised";
export const POLICY_SHA256 = "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e";
const MAX_GPUS = 64;
const MAX_ARCHITECTURE = 64;
export const MAX_REQUEST_BYTES = 4 * 1024 * 1024;
export const MAX_ANSWER_BYTES = 4 * 1024 * 1024;
export const MAX_KEYS_BYTES = 4 * 1024 * 1024;
const MAX_DETAIL = 1500;
const NONCE_HEX = /^[0-9a-f]{64}$/;
export const LABEL = "GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set";
export const SPT = "SPT";
const SINGLE_GPU_RULES = obj([
  ["architecture", "BLACKWELL"],
  ["min_opaque_data_version", 1],
  ["feature_flag", SPT],
  ["refuse_protected_pcie_status", ["aa"]],
  ["switch_evidence", "forbidden"],
  ["gpu_count", "expected"],
  ["distinct_device_certificates", true],
]);
export const ONE_GPU_LABEL = `${NVLE_MODE} (one GPU, ${SPT})`;
/** ``GPU_MODELS``: each Chutes GPU type's device model, the chip its identity certificate names
 * (NRAS's ``hwmodel``) and, from Blackwell on, its report's ``CHIP_INFO`` (null: Hopper). */
export const GPU_MODELS: Record<string, [string, string | null]> = {
  h100: ["GH100", null],
  h100_nvl: ["GH100", null],
  h100_sxm: ["GH100", null],
  h800: ["GH100", null],
  h200: ["GH100", null],
  h20: ["GH100", null],
  b200: ["GB100", "GB100"],
  b300: ["GB110", "GB110"],
  pro_6000: ["GB20X", "GB202"],
  "5090": ["GB20X", "GB202"],
};
export const HOPPER_FABRIC_GPUS = 8;
export const HOPPER_FABRIC_SWITCHES = 4;
const SPDM_NONCE_START = 4;
const SPDM_NONCE_END = 36;
export const CLOCK_SKEW_SECONDS = 60;
export const NVLE_ONE_GPU = "nvle-one-gpu";
export const SCOPE_TEXTS: Record<string, string> = {
  [PPCIE_PER_GPU_MODE]:
    "NVIDIA's verdict on each of its GPUs. The GPUs run in NVIDIA's Protected-PCIe multi-GPU " +
    "mode; the NVSwitches and the Protected-PCIe setup between the GPUs were not checked.",
  [NVLE_MODE]:
    "NVIDIA's verdict on each of its GPUs. The GPUs are Blackwell GPUs whose signed reports " +
    "name NVIDIA's multi-GPU passthrough mode (MPT), exactly the matched measurement's GPU " +
    "count, each with its own device certificate; the NVLink encryption between the GPUs, " +
    "the NVSwitches and the host's NVLink fabric management were not checked.",
  [NVLE_ONE_GPU]:
    "This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured " +
    "image) and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and " +
    "the other chutes' pods that share the VM are not checked.",
};

export class GpuVerdictError extends InferenceEvidenceError {
  constructor(message: string, code = "gpu_verdict_refused") {
    super(message, code);
  }
}

let packaged: Policy | null = null;

/** The packaged appraisal policy; its sha256 must be ``POLICY_SHA256``. */
export function packagedPolicy(): Policy {
  if (packaged === null) {
    const policy = loadPolicy(POLICY_TEXT);
    if (policy.sha256 !== POLICY_SHA256) throw new Error(`the packaged GPU appraisal policy is ${policy.sha256}, not the pinned ${POLICY_SHA256}`);
    packaged = policy;
  }
  return packaged;
}

export function sharedVm(gpuCount: unknown, expectedGpuCount: unknown): string | null {
  if (gpuCount === 1 && (typeof expectedGpuCount === "number" || typeof expectedGpuCount === "bigint") && expectedGpuCount > 1) {
    return `shared VM: 1 of ${expectedGpuCount} GPUs attested`;
  }
  return null;
}

export interface GpuKeys {
  raw: Uint8Array;
  sha256: string;
  document: JsonObject;
}

/** NRAS's key set (``gpu_keys``): strict JSON, an object with a non-empty ``keys`` list. */
export function parseGpuKeys(body: Uint8Array): GpuKeys {
  const value = loadJson(body, "NRAS's key set", MAX_KEYS_BYTES, GpuVerdictError);
  const keys = isObject(value) ? value.get("keys") : undefined;
  if (!isObject(value) || !isList(keys) || keys.length === 0) throw new GpuVerdictError("NRAS's key set is not an object with a non-empty keys list");
  return { raw: body.slice(), sha256: sha256Hex(body), document: value };
}

/** One NRAS call as recorded: the request sent, NVIDIA's status (null: no answer) and body, the
 * time of the answer (Unix seconds) and the key set (null: none recorded). */
export interface GpuAnswer {
  request: Uint8Array;
  status: number | null;
  body: Uint8Array;
  answeredAt: number;
  keys: GpuKeys | null;
  error?: string | null;
}

export interface GpuVerdict {
  result: "pass" | "fail" | "unavailable";
  detail: string;
  nonce: string;
  gpuCount: number;
  evidenceSha256s: string[];
  expectedGpuCount: number | bigint | null;
  policySha256: string | null;
  tokenKid: string | null;
  answerSha256: string | null;
  keysSha256: string | null;
  appraised: boolean;
  mode: string | null;
  oneGpu: boolean;
  /** ``unavailable`` because a token or signing certificate was not yet valid at the time of the
   * answer: the local clock is behind NVIDIA's. */
  clockBehind: boolean;
}

export function gpuVerdictSharedVm(verdict: GpuVerdict): string | null {
  if (verdict.result !== "pass" || !verdict.oneGpu) return null;
  return sharedVm(verdict.gpuCount, verdict.expectedGpuCount);
}

export function gpuScopeText(verdict: GpuVerdict): string | null {
  if (verdict.mode === null) return null;
  if (verdict.oneGpu) return verdict.result === "pass" ? SCOPE_TEXTS[NVLE_ONE_GPU]! : null;
  return SCOPE_TEXTS[verdict.mode] ?? null;
}

/** ``GpuVerdict.attested``: for a passed verdict, n GPUs attested of the row's N, the rule and the
 * one-GPU form; null otherwise. */
export function gpuAttested(verdict: GpuVerdict): { attested: number; of: number | bigint | null; mode: string; one_gpu: boolean } | null {
  if (verdict.result !== "pass" || verdict.mode === null) return null;
  return { attested: verdict.gpuCount, of: verdict.expectedGpuCount, mode: verdict.mode, one_gpu: verdict.oneGpu };
}

export function gpuRecord(verdict: GpuVerdict): Record<string, unknown> | null {
  if (!verdict.appraised || verdict.mode === null) return null;
  return {
    verifier: VERIFIER,
    mode: verdict.mode,
    expected_gpu_count: verdict.expectedGpuCount,
    switch_evidence: SWITCH_EVIDENCE,
    claims_version: CLAIMS_VERSION,
    policy_sha256: verdict.policySha256,
    token_kid: verdict.tokenKid,
  };
}

function canonicalBase64(value: JsonValue | undefined, what: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || !isAscii(value)) throw new GpuVerdictError(`${what} is not base64 text`);
  let data: Uint8Array;
  try {
    data = b64decodeValidate(value);
  } catch {
    throw new GpuVerdictError(`${what} is not base64`);
  }
  if (data.length === 0 || b64encode(data) !== value) throw new GpuVerdictError(`${what} is not canonical base64`);
  return data;
}

const ITEM_KEYS = new Set(["certificate", "evidence", "arch"]);

function entries(gpuEvidence: unknown): JsonObject[] {
  if (!Array.isArray(gpuEvidence) || gpuEvidence.length < 1 || gpuEvidence.length > MAX_GPUS) {
    throw new GpuVerdictError(`the GPU evidence is not a list of 1..${MAX_GPUS} entries`);
  }
  let architecture: string | null = null;
  gpuEvidence.forEach((entry: unknown, index) => {
    if (!isObject(entry) || entry.size !== 3 || ![...entry.keys()].every((k) => ITEM_KEYS.has(k))) {
      throw new GpuVerdictError(`GPU ${index}'s entry is not exactly certificate, evidence and arch`);
    }
    canonicalBase64(entry.get("certificate"), `GPU ${index}'s certificate`);
    canonicalBase64(entry.get("evidence"), `GPU ${index}'s report`);
    const arch = entry.get("arch");
    if (typeof arch !== "string" || arch.length < 1 || [...arch].length > MAX_ARCHITECTURE) throw new GpuVerdictError(`GPU ${index} names no architecture`);
    if (architecture === null) architecture = arch;
    else if (arch !== architecture) throw new GpuVerdictError("the GPU entries name different architectures");
  });
  return gpuEvidence as JsonObject[];
}

/** ``gpu_request``: the NRAS request body for these GPU entries under ``nonce`` (``n``, hex). */
export function gpuRequest(gpuEvidence: unknown, nonce: string): Uint8Array {
  if (typeof nonce !== "string" || !NONCE_HEX.test(nonce)) throw new GpuVerdictError("the GPU nonce is not 64 lower-case hex characters");
  const list = entries(gpuEvidence);
  const payload = obj([
    ["nonce", nonce],
    [
      "evidence_list",
      list.map((entry) =>
        obj([
          ["evidence", entry.get("evidence")!],
          ["certificate", entry.get("certificate")!],
        ]),
      ),
    ],
    ["arch", list[0]!.get("arch")!],
    ["claims_version", CLAIMS_VERSION],
  ]);
  const body = utf8Encode(dumps(payload));
  if (body.length > MAX_REQUEST_BYTES) throw new GpuVerdictError(`the NRAS request would exceed ${MAX_REQUEST_BYTES} bytes`);
  return body;
}

/** ``report_nonce_refusal``: why the GPU reports do not answer ``nonce`` (each report's SPDM
 * request carries it at bytes 4-35), or null. */
export function reportNonceRefusal(gpuEvidence: JsonObject[], nonce: string): string | null {
  if (typeof nonce !== "string" || !NONCE_HEX.test(nonce)) return "the GPU nonce is not 64 lower-case hex characters";
  for (let index = 0; index < gpuEvidence.length; index++) {
    let report: Uint8Array;
    try {
      const text = gpuEvidence[index]!.get("evidence");
      if (typeof text !== "string") throw new Error("no report");
      report = b64decodeValidate(text);
    } catch {
      return `GPU ${index} carries no base64 report`;
    }
    if (report.length < SPDM_NONCE_END || toHex(report.subarray(SPDM_NONCE_START, SPDM_NONCE_END)) !== nonce) {
      return `GPU ${index}'s report does not answer the key binding (SPDM request nonce)`;
    }
  }
  return null;
}

function identityChip(identity: ChainIdentity): string {
  const words = identity.identityCertificateCn.split(/\s+/).filter((w) => w.length > 0);
  return words.length ? words[0]! : "";
}

/** ``gpu_model_refusal``: why these GPUs are not of the row's GPU types, or null. */
export function gpuModelRefusal(gpuEvidence: JsonObject[], gpuTypes: string[]): string | null {
  const wanted = gpuTypes.map((name) => (Object.hasOwn(GPU_MODELS, name.toLowerCase()) ? GPU_MODELS[name.toLowerCase()]! : null));
  for (let index = 0; index < gpuEvidence.length; index++) {
    const entry = gpuEvidence[index]!;
    let model: string;
    let chip: string | null;
    try {
      model = identityChip(chainIdentity(b64decodeValidate(entry.get("certificate") as string)));
      chip = chipName(parseGpuReport(b64decodeValidate(entry.get("evidence") as string)));
    } catch (error) {
      return `GPU ${index}'s certificate chain or report cannot be read: ${String((error as Error)?.message ?? error).slice(0, 200)}`;
    }
    if (!wanted.some((known) => known !== null && known[0] === model && (known[1] === null || known[1] === chip))) {
      return `GPU ${index} is a ${JSON.stringify(model).slice(0, 40)} (CHIP_INFO ${JSON.stringify(chip).slice(0, 40)}), not a GPU of the row's types ${JSON.stringify([...gpuTypes].sort())}`;
    }
  }
  return null;
}

/** ``time_refusal``: ``[result, why]`` when NVIDIA's verified tokens were not valid at ``at`` (Unix
 * seconds), or null. No longer valid, or a malformed time, is ``fail``; otherwise not yet valid
 * (the local clock is behind NVIDIA's) is ``unavailable``. Every token and certificate is read, so
 * a ``fail`` is never hidden by an ``unavailable``. */
export function timeRefusal(tokens: string[], jwks: JsonValue, kids: string[], at: number): ["fail" | "unavailable", string] | null {
  const limit = BigInt(at) + BigInt(CLOCK_SKEW_SECONDS);
  let behind: string | null = null;
  for (const token of tokens) {
    const claims = tokenClaims(token);
    for (const name of ["iat", "nbf"]) {
      const value = claims.get(name);
      if (name === "nbf" && (value === undefined || value === null)) continue;
      const integral = typeof value === "bigint" ? value : typeof value === "number" && Number.isInteger(value) ? BigInt(value) : null;
      if (integral === null) return ["fail", `an NRAS token's ${name} is not an integer`];
      if (integral > limit && behind === null) behind = `an NRAS token's ${name} is after the time of its answer: the local clock is behind NVIDIA's`;
    }
  }
  for (const kid of kids) {
    let certificates;
    try {
      [certificates] = certificatesOf(keyFor(jwks, kid), kid);
    } catch (error) {
      if (error instanceof TokenError) return ["fail", `the key of an NRAS token cannot be read again: ${error.message}`];
      throw error;
    }
    for (let position = 0; position < certificates.length; position++) {
      const certificate = certificates[position]!;
      const where = `x5c[${position}] of NRAS key ${JSON.stringify(kid).slice(0, 40)}`;
      if (at > certificate.notAfter + CLOCK_SKEW_SECONDS) return ["fail", `${where} is no longer valid at the time of the answer`];
      if (at < certificate.notBefore - CLOCK_SKEW_SECONDS && behind === null) {
        behind = `${where} is not yet valid at the time of the answer: the local clock is behind NVIDIA's`;
      }
    }
  }
  return behind === null ? null : ["unavailable", behind];
}

/** ``device_binding_refusal``: why a GPU's verified token does not name that GPU (``ueid`` its
 * leaf certificate's serial, ``hwmodel`` its identity certificate's chip), or null. */
export function deviceBindingRefusal(claims: Map<string, JsonValue>[], identities: ChainIdentity[]): string | null {
  for (let index = 0; index < Math.min(claims.length, identities.length); index++) {
    const device = claims[index]!;
    const identity = identities[index]!;
    const ueid = device.get("ueid");
    if (ueid === undefined || ueid === null || !pyEquals(ueid, identity.leafCertificateSerial)) return `GPU ${index}'s token does not name its leaf certificate (ueid)`;
    const hwmodel = device.get("hwmodel") ?? null;
    if (!pyEquals(hwmodel, identityChip(identity))) {
      return `GPU ${index}'s token names model ${JSON.stringify(hwmodel).slice(0, 40)}, not its identity certificate's ${JSON.stringify(identityChip(identity)).slice(0, 40)}`;
    }
  }
  return null;
}

/** ``hopper_fabric_refusal``: why these Hopper GPU reports are not one Protected-PCIe board, or null. */
export function hopperFabricRefusal(reports: GpuReport[]): string | null {
  const fabrics = new Set(reports.map((report) => switchPdiSet(report).join(",")));
  if (fabrics.size !== 1 || reports.length === 0 || switchPdiSet(reports[0]!).length !== HOPPER_FABRIC_SWITCHES) {
    return `the ${reports.length} HOPPER GPUs do not each sign links to the same ${HOPPER_FABRIC_SWITCHES} NVSwitches (SWITCH_PDI): not one Protected-PCIe board`;
  }
  return null;
}

/** ``_token_claims``: a verified token's claims, read again (base64url, lenient). */
function tokenClaims(token: string): JsonObject {
  const payload = token.split(".")[1] ?? "";
  const padded = payload + "=".repeat((4 - (payload.length % 4)) % 4);
  const value = parseBytes(b64decodeLenient(padded.replace(/-/g, "+").replace(/_/g, "/")));
  return isObject(value) ? value : obj([]);
}

/** ``token_expiry``: the overall token's ``exp`` (Unix seconds) of an answer, or null. */
export function tokenExpiry(body: Uint8Array): number | null {
  try {
    const value = loadJson(body, "NRAS's answer", MAX_ANSWER_BYTES, GpuVerdictError);
    if (!isList(value) || !isList(value[0])) return null;
    const token = value[0][1];
    if (typeof token !== "string") return null;
    const expiry = tokenClaims(token).get("exp");
    if (typeof expiry === "number" && Number.isInteger(expiry)) return expiry;
    if (typeof expiry === "bigint") return Number(expiry);
    return null;
  } catch {
    return null;
  }
}

function digestOf(token: string): JsonValue {
  return ["DIGEST", ["SHA-256", sha256Hex(asciiBytes(token))]];
}

export function oneGpuForm(mode: string | null, reports: GpuReport[], expectedGpuCount: unknown): boolean {
  return mode === NVLE_MODE && reports.length === 1 && (!pyEquals(expectedGpuCount as JsonValue, 1) || featureFlag(reports[0]!) === SPT);
}

/** ``apply_gpu_rule`` (step 6). Returns whether the one-GPU form applied. Throws ``PolicyError``
 * or ``MisconfiguredError``. */
export function applyGpuRule(
  mode: string,
  architectures: string[],
  reports: GpuReport[],
  expectedGpuCount: number | bigint,
  certificateSha256s: string[],
  policy: Policy = packagedPolicy(),
): boolean {
  if (oneGpuForm(mode, reports, expectedGpuCount)) {
    applyGpuModeRules(SINGLE_GPU_RULES, ONE_GPU_LABEL, architectures, reports, 1, certificateSha256s);
    applySwitchModeRules(SINGLE_GPU_RULES, ONE_GPU_LABEL, reports);
    return true;
  }
  if (mode === NVLE_MODE) applyCountRules(COUNT_RULES, mode, reports, expectedGpuCount, certificateSha256s);
  const rules = policyMode(policy, mode);
  applyGpuModeRules(rules, mode, architectures, reports, requiresExpectedGpuCount(policy, mode) ? expectedGpuCount : null, certificateSha256s);
  applySwitchModeRules(rules, mode, reports);
  return false;
}

class Refused extends Error {
  constructor(
    readonly result: "fail" | "unavailable",
    readonly detail: string,
    readonly clockBehind = false,
  ) {
    super(detail);
  }
}

function unreadable(error: unknown): boolean {
  return error instanceof Unreadable || error instanceof CertificateError || error instanceof ChainError || error instanceof TokenError || error instanceof TypeError;
}

/**
 * ``appraise``: NVIDIA's verdict on these GPU entries under ``nonce`` (``n``, hex), checked.
 * Never throws for what NVIDIA, Chutes or the record supplied: every outcome is a verdict.
 */
export async function appraise(
  gpuEvidence: JsonObject[],
  nonce: string,
  answer: GpuAnswer,
  expectedGpuCount: number | bigint,
  policy: Policy = packagedPolicy(),
): Promise<GpuVerdict> {
  let reports: Uint8Array[] = [];
  for (const entry of gpuEvidence) {
    try {
      const evidence = isObject(entry) ? entry.get("evidence") : undefined;
      if (typeof evidence !== "string") throw new Error("no report");
      reports.push(b64decodeValidate(evidence));
    } catch {
      reports = [];
      break;
    }
  }
  const digests = reports.map((report) => sha256Hex(report));
  const count = gpuEvidence.length;
  const state: { kid: string | null; appraised: boolean; mode: string | null; oneGpu: boolean } = { kid: null, appraised: false, mode: null, oneGpu: false };
  const verdict = (result: GpuVerdict["result"], detail: string, clockBehind = false): GpuVerdict => ({
    result,
    detail: detail.slice(0, MAX_DETAIL),
    nonce,
    gpuCount: count,
    evidenceSha256s: digests,
    expectedGpuCount,
    policySha256: policy.sha256,
    tokenKid: state.kid,
    answerSha256: answer.status !== null ? sha256Hex(answer.body) : null,
    keysSha256: answer.keys !== null ? answer.keys.sha256 : null,
    appraised: state.appraised,
    mode: state.mode,
    oneGpu: state.oneGpu,
    clockBehind,
  });
  let appraisal: LegAppraisal;
  try {
    let expected: Uint8Array;
    try {
      expected = gpuRequest(gpuEvidence, nonce);
    } catch (error) {
      if (error instanceof GpuVerdictError) throw new Refused("fail", `the GPU evidence is refused: ${error.message}`);
      throw error;
    }
    const identities: ChainIdentity[] = [];
    const certificates: string[] = [];
    gpuEvidence.forEach((entry, index) => {
      const pem = b64decodeValidate(entry.get("certificate") as string);
      certificates.push(b64encode(pem));
      try {
        identities.push(chainIdentity(pem));
      } catch (error) {
        if (unreadable(error)) throw new Refused("fail", `GPU ${index}'s certificate chain names no device identity: ${(error as Error).message}`);
        throw error;
      }
    });
    if (new Set(certificates).size !== certificates.length) throw new Refused("fail", "the GPU evidence repeats a device certificate");
    const refusedNonce = reportNonceRefusal(gpuEvidence, nonce);
    if (refusedNonce !== null) throw new Refused("fail", refusedNonce);
    if (answer.request.length !== expected.length || answer.request.some((b, i) => b !== expected[i])) {
      throw new Refused("fail", "the recorded NRAS request is not these GPUs' evidence under the key binding (nv-attest's request form, claims version 3.0)");
    }
    const architecture = gpuEvidence[0]!.get("arch") as string;
    const mode = Object.hasOwn(GPU_MODE_BY_ARCHITECTURE, architecture) ? GPU_MODE_BY_ARCHITECTURE[architecture]! : undefined;
    if (mode === undefined) {
      throw new Refused("fail", `no GPU rule takes architecture ${JSON.stringify(architecture).slice(0, 40)} (HOPPER: ${PPCIE_PER_GPU_MODE}, BLACKWELL: ${NVLE_MODE})`);
    }
    state.mode = mode;
    if (mode === PPCIE_PER_GPU_MODE && !pyEquals(expectedGpuCount as JsonValue, HOPPER_FABRIC_GPUS)) {
      throw new Refused("fail", `mode ${mode} takes a whole Protected-PCIe board of ${HOPPER_FABRIC_GPUS} Hopper GPUs; the row's GPU count is ${expectedGpuCount}`);
    }
    if (answer.status === null) throw new Refused("unavailable", `NRAS gave no answer (${answer.error || "no detail"})`);
    if (answer.status !== 200) throw new Refused("unavailable", `NRAS answered HTTP ${answer.status}`);
    if (answer.keys === null) throw new Refused("unavailable", "no NRAS key set is recorded to verify the answer with");
    if (!validExpectedGpuCount(expectedGpuCount)) throw new Refused("unavailable", `the row's GPU count ${expectedGpuCount} is not one mode ${mode} can take`);
    let value: JsonValue;
    try {
      value = loadJson(answer.body, "NRAS's answer", MAX_ANSWER_BYTES, GpuVerdictError);
    } catch (error) {
      throw new Refused("fail", (error as Error).message);
    }
    state.appraised = true;
    let overall: string;
    let detached: Map<string, string>;
    try {
      [overall, detached] = nrasTokens(value);
    } catch (error) {
      if (error instanceof PolicyError) throw new Refused("fail", `NRAS's answer is not its token list: ${error.message}`);
      throw error;
    }
    try {
      state.kid = (await verifyToken(overall, answer.keys.document, policyAnchors(policy), answer.answeredAt)).kid;
    } catch (error) {
      if (!unreadable(error)) throw error;
    }
    try {
      appraisal = await appraiseEat({ overall, detached, nonce, identities, policy, jwks: answer.keys.document, now: answer.answeredAt });
    } catch (error) {
      if (error instanceof PolicyError) throw new Refused("fail", `NVIDIA's answer fails the appraisal: ${error.message}`);
      if (unreadable(error)) throw new Refused("fail", `NVIDIA's answer cannot be verified: ${(error as Error).message}`);
      throw error;
    }
    const top = tokenClaims(overall);
    if (top.get("iss") !== NRAS_ISSUER || appraisal.iss !== NRAS_ISSUER) throw new Refused("fail", `the overall token's issuer is not ${NRAS_ISSUER}`);
    const submods = top.get("submods");
    for (const name of [...detached.keys()].sort()) {
      if (!isObject(submods) || !pyEquals(submods.get(name), digestOf(detached.get(name)!))) {
        throw new Refused("fail", `the overall token's digest of ${name} is not its token's`);
      }
    }
    const refusedTime = timeRefusal([overall, ...[...detached.keys()].sort().map((name) => detached.get(name)!)], answer.keys.document, appraisal.kids, answer.answeredAt);
    if (refusedTime !== null && refusedTime[0] === "fail") throw new Refused(refusedTime[0], refusedTime[1]);
    // A clock behind NVIDIA's gives no verdict, but only once every later rule passed: a decided
    // failure is never reported as a clock to set.
    const clockBehind = refusedTime !== null ? refusedTime[1] : null;
    const refusedBinding = deviceBindingRefusal(
      appraisal.devices.map((device) => device.claims),
      identities,
    );
    if (refusedBinding !== null) throw new Refused("fail", refusedBinding);
    let parsed: GpuReport[];
    try {
      parsed = reports.map((report) => parseGpuReport(report));
    } catch (error) {
      if (error instanceof SpdmError) throw new Refused("fail", `a GPU report is refused: ${error.message}`);
      throw error;
    }
    state.oneGpu = oneGpuForm(mode, parsed, expectedGpuCount);
    try {
      applyGpuRule(mode, gpuEvidence.map((e) => e.get("arch") as string), parsed, expectedGpuCount, identities.map((i) => i.deviceCertificateSha256), policy);
    } catch (error) {
      if (error instanceof PolicyError) throw new Refused("fail", error.message);
      if (error instanceof MisconfiguredError) throw new Refused("unavailable", error.message);
      throw error;
    }
    const refusedFabric = mode === PPCIE_PER_GPU_MODE ? hopperFabricRefusal(parsed) : null;
    if (refusedFabric !== null) throw new Refused("fail", refusedFabric);
    if (clockBehind !== null) throw new Refused("unavailable", clockBehind, true);
  } catch (error) {
    if (error instanceof Refused) return verdict(error.result, error.detail, error.clockBehind);
    throw error;
  }
  const drivers = [...new Set(appraisal.devices.map((d) => pyText(d.claims.get("driver_version"))))].sort();
  const vbioses = [...new Set(appraisal.devices.map((d) => pyText(d.claims.get("vbios_version"))))].sort();
  const verified =
    `NRAS's verdict on ${count} GPUs verifies (claims ${CLAIMS_VERSION}, overall true, ` +
    `${appraisal.kids.length} signing key(s), each up to a pinned anchor, measres ` +
    `success, driver ${drivers.join(", ")}, VBIOS ${vbioses.join(", ")}); mode ${state.mode}: `;
  if (state.oneGpu) {
    const shared = sharedVm(count, expectedGpuCount);
    const head = shared ? `${verified.slice(0, -2)}, ${shared} (SPT): ` : verified;
    const counted = shared ? "" : `the row's ${expectedGpuCount}, `;
    return verdict("pass", `${head}1 BLACKWELL GPU signing single-GPU passthrough mode SPT (not 0xaa), ${counted}its own device certificate, switch evidence absent`);
  }
  const signed =
    state.mode === PPCIE_PER_GPU_MODE
      ? `${count} HOPPER GPUs signing PPCIE and 0xaa and links to the same ${HOPPER_FABRIC_SWITCHES} NVSwitches`
      : `${count} BLACKWELL GPUs signing MPT (not 0xaa)`;
  return verdict("pass", `${verified}${signed}, the row's ${expectedGpuCount}, distinct device certificates, switch evidence absent`);
}

function pyText(value: JsonValue | undefined): string {
  if (typeof value === "string") return value;
  if (value === undefined || value === null) return "None";
  return dumps(value);
}
