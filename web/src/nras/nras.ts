// NVIDIA's verdict on an inference instance's GPUs: the NRAS request, NVIDIA's answer and key set,
// and their appraisal (chutes_attest/inference_evidence/nras.py).

import { b64decodeLenient, b64decodeValidate, b64encode } from "../b64.js";
import { asciiBytes, isAscii, utf8Encode } from "../bytes.js";
import { InferenceEvidenceError, loadJson } from "../common.js";
import { dumps, isList, isObject, obj, parseBytes, pyEquals, type JsonObject, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import { CertificateError } from "../x509.js";
import { chainIdentity, ChainError, type ChainIdentity } from "./chain.js";
import { TokenError, Unreadable, verifyToken } from "./jwks.js";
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
import { featureFlag, parseGpuReport, SpdmError, type GpuReport } from "./spdm.js";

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
  return utf8Encode(dumps(payload));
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
  const verdict = (result: GpuVerdict["result"], detail: string): GpuVerdict => ({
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
    if (answer.request.length !== expected.length || answer.request.some((b, i) => b !== expected[i])) {
      throw new Refused("fail", "the recorded NRAS request is not these GPUs' evidence under the key binding (nv-attest's request form, claims version 3.0)");
    }
    const architecture = gpuEvidence[0]!.get("arch") as string;
    const mode = Object.hasOwn(GPU_MODE_BY_ARCHITECTURE, architecture) ? GPU_MODE_BY_ARCHITECTURE[architecture]! : undefined;
    if (mode === undefined) {
      throw new Refused("fail", `no GPU rule takes architecture ${JSON.stringify(architecture).slice(0, 40)} (HOPPER: ${PPCIE_PER_GPU_MODE}, BLACKWELL: ${NVLE_MODE})`);
    }
    state.mode = mode;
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
  } catch (error) {
    if (error instanceof Refused) return verdict(error.result, error.detail);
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
  const signed = state.mode === PPCIE_PER_GPU_MODE ? `${count} HOPPER GPUs signing PPCIE and 0xaa` : `${count} BLACKWELL GPUs signing MPT (not 0xaa)`;
  return verdict("pass", `${verified}${signed}, the row's ${expectedGpuCount}, distinct device certificates, switch evidence absent`);
}

function pyText(value: JsonValue | undefined): string {
  if (typeof value === "string") return value;
  if (value === undefined || value === null) return "None";
  return dumps(value);
}
