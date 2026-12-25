// The GPU appraisal policy and the relying-party appraisal of NRAS tokens (nvattest/policy.py:
// ``load_policy``, ``appraise_eat`` and the multi-GPU mode rules).

import { utf8Encode } from "../bytes.js";
import { isInt, isList, isObject, JsonObject, parse, pyEquals, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import type { ChainIdentity } from "./chain.js";
import { TokenError, verifyToken } from "./jwks.js";
import { chipName, describeReport, featureFlag, FEATURE_FLAG_NAMES, protectedPcieStatus, statusHex, type GpuReport } from "./spdm.js";

const POLICY_SCHEMA = "chutes.nvattest-appraisal-policy";
const POLICY_VERSION = 3;
/** The claims version asked for: 3.0, or 4.0 for reports whose opaque data has a header
 * (``hasHeader``). */
export const CLAIMS_VERSION = "3.0";
export const CLAIMS_VERSION_4 = "4.0";
const MAX_ISSUER_LENGTH = 256;
const MAX_VERSION_LENGTH = 64;
const MAX_RECORDED_LENGTH = 128;
const MAX_KIDS = 16;
const BINDING_MODES = new Set(["record", "require"]);
const BINDING_NAMES = ["hwmodel_matches_identity_cn", "ueid_matches_leaf_serial"];
const IDENTITY_CLAIMS = ["hwmodel", "ueid", "oemid"];
const CERT_CHAIN_FIELDS = ["x-nvidia-cert-status", "x-nvidia-cert-ocsp-status", "x-nvidia-cert-revocation-reason", "x-nvidia-cert-expiration-date"];
const WARNING_CLAIM = "x-nvidia-attestation-warning";
const POLICY_MODES = new Set(["none", "protected-pcie", "nvle", "ppcie-per-gpu"]);
const EXPLICIT_ONLY_MODES = new Set(["protected-pcie", "ppcie-per-gpu"]);
const POLICY_MODE_RULE_KEYS = new Set([
  "architecture",
  "min_opaque_data_version",
  "feature_flag",
  "refuse_feature_flags",
  "protected_pcie_status",
  "refuse_protected_pcie_status",
  "switch_evidence",
  "switch_protected_pcie_status",
  "switch_lock_status",
  "unless_pcie_only",
  "pcie_only_chips",
  "gpu_count",
  "distinct_device_certificates",
]);
export const GPU_COUNT_EXPECTED = "expected";
export const MAX_EXPECTED_GPU_COUNT = 64;
const UNLESS_PCIE_ONLY_RULE_KEYS = new Set(["min_opaque_data_version", "feature_flag"]);
const PCIE_ONLY_CHIP_KEYS = new Set(["architecture", "chip_info"]);
const MAX_CHIP_FIELD_LENGTH = 64;
const POLICY_TOP_LEVEL_KEYS = new Set([
  "schema",
  "version",
  "claims_version",
  "overall_required",
  "require_eat_nonce",
  "require_iss_consistency",
  "expected_issuer",
  "device_required",
  "device_required_present",
  "device_recorded",
  "refuse_warnings",
  "device_bindings",
  "signer",
  "switch_required",
  "switch_required_present",
  "switch_recorded",
  "switch_bindings",
  "modes",
  "from_evidence",
  "topology",
]);

/** The tokens or device reports miss the policy (a decided negative). */
export class PolicyError extends Error {}
/** The policy or the caller's settings are not the audited ones (no verdict). */
export class MisconfiguredError extends Error {}

export interface LegSpec {
  name: string;
  verifierName: string;
  keyPrefix: string;
  required: string;
  requiredPresent: string;
  recorded: string;
  bindings: string;
  presentResults: Record<string, string>;
  chainResults: Record<string, string>;
}

export const GPU_LEG: LegSpec = {
  name: "gpu",
  verifierName: "REMOTE_GPU_CLAIMS",
  keyPrefix: "GPU-",
  required: "device_required",
  requiredPresent: "device_required_present",
  recorded: "device_recorded",
  bindings: "device_bindings",
  presentResults: { "x-nvidia-gpu-driver-version": "driver_version", "x-nvidia-gpu-vbios-version": "vbios_version" },
  chainResults: {
    "x-nvidia-gpu-attestation-report-cert-chain": "report",
    "x-nvidia-gpu-driver-rim-cert-chain": "driver_rim",
    "x-nvidia-gpu-vbios-rim-cert-chain": "vbios_rim",
  },
};
const SWITCH_LEG: LegSpec = {
  name: "switch",
  verifierName: "REMOTE_SWITCH_CLAIMS",
  keyPrefix: "SWITCH-",
  required: "switch_required",
  requiredPresent: "switch_required_present",
  recorded: "switch_recorded",
  bindings: "switch_bindings",
  presentResults: { "x-nvidia-switch-bios-version": "bios_version" },
  chainResults: {
    "x-nvidia-switch-attestation-report-cert-chain": "report",
    "x-nvidia-switch-bios-rim-cert-chain": "bios_rim",
  },
};

export interface Policy {
  document: JsonObject;
  sha256: string;
}

export function policyAnchors(policy: Policy): Set<string> {
  return new Set(((policy.document.get("signer") as JsonObject).get("x5c_anchor_sha256s") as string[]).slice());
}

export function policyMode(policy: Policy, name: string): JsonObject {
  return (policy.document.get("modes") as JsonObject).get(name) as JsonObject;
}

export function requiresExpectedGpuCount(policy: Policy, mode: string): boolean {
  const rules = (policy.document.get("modes") as JsonObject).get(mode);
  return isObject(rules) && rules.get("gpu_count") === GPU_COUNT_EXPECTED;
}

const misconfigured = (why: string) => new MisconfiguredError(`packaged appraisal policy is invalid: ${why}`);
const keySet = (o: JsonObject) => new Set(o.keys());
const sameSet = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((x) => b.has(x));
const subset = (a: Iterable<string>, b: Set<string>) => [...a].every((x) => b.has(x));
const shortString = (value: JsonValue | undefined, limit: number): value is string =>
  typeof value === "string" && value.length >= 1 && [...value].length <= limit;

function validateLegSections(document: JsonObject, leg: LegSpec): void {
  const required = document.get(leg.required);
  if (!isObject(required) || required.size === 0) throw misconfigured(`${leg.required} is not a non-empty object`);
  const present = document.get(leg.requiredPresent);
  if (!isList(present) || !sameSet(new Set(present as string[]), new Set(Object.keys(leg.presentResults)))) {
    throw misconfigured(`${leg.requiredPresent} names claims this build does not emit`);
  }
  const recorded = document.get(leg.recorded);
  if (!isList(recorded) || !subset(recorded as string[], new Set([...IDENTITY_CLAIMS, ...Object.keys(leg.chainResults)]))) {
    throw misconfigured(`${leg.recorded} names claims this build does not record`);
  }
  const bindings = document.get(leg.bindings);
  if (!isObject(bindings) || !sameSet(keySet(bindings), new Set(BINDING_NAMES)) || ![...bindings.values()].every((v) => typeof v === "string" && BINDING_MODES.has(v))) {
    throw misconfigured(`${leg.bindings} is not a binding-mode object`);
  }
}

function validatePcieOnlyRules(name: string, rules: JsonObject): void {
  if (rules.has("unless_pcie_only") !== rules.has("pcie_only_chips")) throw misconfigured(`mode ${name} states only half of its PCIe-only exemption`);
  if (!rules.has("unless_pcie_only")) return;
  const required = rules.get("unless_pcie_only");
  const flagNames = new Set(Object.values(FEATURE_FLAG_NAMES));
  if (
    !isObject(required) ||
    required.size === 0 ||
    !subset(required.keys(), UNLESS_PCIE_ONLY_RULE_KEYS) ||
    (required.has("feature_flag") && !(typeof required.get("feature_flag") === "string" && flagNames.has(required.get("feature_flag") as string))) ||
    (required.has("min_opaque_data_version") && !(isInt(required.get("min_opaque_data_version")) && (required.get("min_opaque_data_version") as number) >= 1))
  ) {
    throw misconfigured(`mode ${name} unless_pcie_only is not the audited rule shape`);
  }
  const chips = rules.get("pcie_only_chips");
  if (
    !isList(chips) ||
    !chips.every((entry) => isObject(entry) && sameSet(keySet(entry), PCIE_ONLY_CHIP_KEYS) && [...PCIE_ONLY_CHIP_KEYS].every((k) => shortString(entry.get(k), MAX_CHIP_FIELD_LENGTH))) ||
    new Set(chips.map((e) => JSON.stringify([(e as JsonObject).get("architecture"), (e as JsonObject).get("chip_info")]))).size !== chips.length
  ) {
    throw misconfigured(`mode ${name} pcie_only_chips is not a list of distinct architecture and chip pairs`);
  }
}

export function validatePolicyDocument(document: JsonValue): asserts document is JsonObject {
  if (!isObject(document) || !sameSet(keySet(document), POLICY_TOP_LEVEL_KEYS)) throw misconfigured("unexpected top-level keys");
  if (document.get("schema") !== POLICY_SCHEMA || !pyEquals(document.get("version"), POLICY_VERSION)) throw misconfigured("schema or version is not the audited one");
  if (document.get("claims_version") !== CLAIMS_VERSION) throw misconfigured("claims version is not 3.0");
  const overall = document.get("overall_required");
  if (!(isObject(overall) && overall.size === 1 && overall.get("x-nvidia-overall-att-result") === true)) throw misconfigured("overall_required is not the audited rule");
  for (const flag of ["require_eat_nonce", "require_iss_consistency", "refuse_warnings"]) {
    if (document.get(flag) !== true) throw misconfigured(`${flag} must be true`);
  }
  const issuer = document.get("expected_issuer");
  if (issuer !== null && (typeof issuer !== "string" || issuer.length === 0)) throw misconfigured("expected_issuer must be null or a non-empty string");
  const signer = document.get("signer");
  if (!isObject(signer) || !sameSet(keySet(signer), new Set(["jwks_origin", "kids", "x5c_anchor_sha256s"])) || !isList(signer.get("kids")) || !isList(signer.get("x5c_anchor_sha256s"))) {
    throw misconfigured("signer is not the audited shape");
  }
  const anchors = signer.get("x5c_anchor_sha256s") as JsonValue[];
  if (anchors.length === 0 || new Set(anchors.map(String)).size !== anchors.length || !anchors.every((a) => typeof a === "string" && /^[0-9a-f]{64}$/.test(a))) {
    throw misconfigured("signer.x5c_anchor_sha256s is not a non-empty list of distinct lowercase sha256 values");
  }
  validateLegSections(document, GPU_LEG);
  validateLegSections(document, SWITCH_LEG);
  const modes = document.get("modes");
  if (!isObject(modes) || !sameSet(keySet(modes), POLICY_MODES)) throw misconfigured("modes must define exactly none, protected-pcie, nvle and ppcie-per-gpu");
  for (const [name, rules] of modes) {
    if (!isObject(rules) || !subset(rules.keys(), POLICY_MODE_RULE_KEYS)) throw misconfigured(`mode ${name} carries unknown rules`);
    if (rules.get("switch_evidence") !== "required" && rules.get("switch_evidence") !== "forbidden") throw misconfigured(`mode ${name} does not state its switch evidence`);
    if (rules.has("gpu_count") && rules.get("gpu_count") !== GPU_COUNT_EXPECTED) throw misconfigured(`mode ${name} gpu_count is not "expected"`);
    if (rules.has("distinct_device_certificates") && rules.get("distinct_device_certificates") !== true) throw misconfigured(`mode ${name} distinct_device_certificates is not true`);
    validatePcieOnlyRules(name, rules);
  }
  const selection = document.get("from_evidence");
  const select = isObject(selection) ? selection.get("select") : undefined;
  if (
    !isObject(selection) ||
    !sameSet(keySet(selection), new Set(["refuse_feature_flags", "refuse_protected_pcie_status", "select", "refuse_mixed"])) ||
    selection.get("refuse_mixed") !== true ||
    !isObject(select) ||
    !sameSet(keySet(select), new Set(["MPT", "SPT", "absent"])) ||
    ![...select.values()].every((v) => typeof v === "string" && modes.has(v) && !EXPLICIT_ONLY_MODES.has(v))
  ) {
    throw misconfigured("from_evidence is not the audited selection");
  }
  const topology = document.get("topology");
  if (!(isObject(topology) && topology.size === 2 && topology.get("bijection") === true && topology.get("exclude_zero_pdis") === true)) {
    throw misconfigured("topology is not the audited rule");
  }
}

/** ``load_policy(data)``: the policy text, validated, with the sha256 of its bytes. */
export function loadPolicy(text: string): Policy {
  let document: JsonValue;
  try {
    document = parse(text);
  } catch {
    throw misconfigured("not JSON");
  }
  validatePolicyDocument(document);
  return { document, sha256: sha256Hex(utf8Encode(text)) };
}

/** The policy text as it is, for a text whose sha256 the caller pins. */
export function pinnedPolicy(text: string): Policy {
  return { document: parse(text) as JsonObject, sha256: sha256Hex(utf8Encode(text)) };
}

function matches(actual: JsonValue | undefined, expected: JsonValue): boolean {
  if (typeof expected === "boolean") return actual === expected;
  if (expected instanceof JsonObject) {
    return actual instanceof JsonObject && [...expected].every(([key, value]) => matches(actual.get(key) ?? null, value));
  }
  if (typeof expected === "string") return typeof actual === "string" && actual === expected;
  if (expected === null) return actual === null;
  if (isInt(expected)) return isInt(actual) && pyEquals(actual, expected);
  if (isList(expected)) return isList(actual) && pyEquals(actual, expected);
  return pyEquals(actual, expected) && !isInt(actual) && typeof actual !== "boolean";
}

/** ``parse_eat``: ``(overall, detached)`` of an NRAS answer value (``[["JWT", overall], {key: token}]``). */
export function nrasTokens(answer: JsonValue): [string, Map<string, string>] {
  if (!isList(answer) || answer.length !== 2) throw new PolicyError("the NRAS response is not a two-element list");
  const [head, detached] = answer;
  if (!(isList(head) && head.length === 2 && head[0] === "JWT" && typeof head[1] === "string")) throw new PolicyError("the NRAS response carries no overall JWT");
  if (!isObject(detached) || ![...detached.values()].every((v) => typeof v === "string")) throw new PolicyError("the NRAS detached tokens are not a string map");
  return [head[1], new Map(detached as Map<string, string>)];
}

export interface DeviceAppraisal {
  tokenKey: string;
  claims: Map<string, JsonValue>;
}

export interface LegAppraisal {
  iss: string;
  kids: string[];
  devices: DeviceAppraisal[];
}

async function verified(token: string, jwks: JsonValue, what: string, policy: Policy, now: number) {
  try {
    return await verifyToken(token, jwks, policyAnchors(policy), now);
  } catch (error) {
    if (error instanceof TokenError) throw new PolicyError(`${what}: ${error.message}`);
    throw error;
  }
}

function recordedClaims(claims: JsonObject, leg: LegSpec, policy: Policy, where: string): Map<string, JsonValue> {
  const recorded = new Set((policy.document.get(leg.recorded) as string[]).slice());
  const block = new Map<string, JsonValue>();
  for (const name of ["measres", "secboot", "dbgstat"]) block.set(name, claims.get(name) ?? null);
  for (const [claim, result] of Object.entries(leg.presentResults)) block.set(result, claims.get(claim)!);
  for (const name of IDENTITY_CLAIMS) {
    if (!recorded.has(name)) continue;
    const value = claims.get(name);
    if (value === undefined || value === null) continue;
    if (!shortString(value, MAX_RECORDED_LENGTH)) throw new PolicyError(`${where}: ${name} is not a string of at most ${MAX_RECORDED_LENGTH} characters`);
    block.set(name, value);
  }
  for (const claim of Object.keys(leg.chainResults)) {
    if (!recorded.has(claim)) continue;
    const chain = claims.get(claim);
    if (!isObject(chain)) throw new PolicyError(`${where}: ${claim} is not an object`);
    for (const field of CERT_CHAIN_FIELDS) {
      if (!chain.has(field)) continue;
      const value = chain.get(field)!;
      if (value !== null && !(typeof value === "string" && [...value].length <= MAX_RECORDED_LENGTH)) {
        throw new PolicyError(`${where}: ${claim}.${field} is not a short string`);
      }
    }
  }
  return block;
}

/** ``appraise_eat`` of the GPU leg: every token verified at ``now`` up to a pinned anchor and
 * appraised under the policy. Throws ``PolicyError`` (or ``Unreadable`` from the tokens). */
export async function appraiseEat(args: {
  overall: string;
  detached: Map<string, string>;
  nonce: string;
  identities: ChainIdentity[];
  policy: Policy;
  jwks: JsonValue;
  now: number;
}): Promise<LegAppraisal> {
  const { overall: overallToken, detached, nonce, identities, policy, jwks, now } = args;
  const leg = GPU_LEG;
  const document = policy.document;
  const overall = await verified(overallToken, jwks, `${leg.name} overall token`, policy, now);
  const claims = overall.claims;
  for (const [name, expected] of document.get("overall_required") as JsonObject) {
    if (!matches(claims.get(name) ?? null, expected)) throw new PolicyError(`${leg.name} overall token: ${name} is not ${JSON.stringify(expected)}`);
  }
  const claimsVersion = document.get("claims_version") as string;
  if (!pyEquals(claims.get("x-nvidia-ver") ?? null, claimsVersion)) throw new PolicyError(`${leg.name} overall token: x-nvidia-ver is not ${claimsVersion}`);
  if (document.get("require_eat_nonce") === true && !pyEquals(claims.get("eat_nonce") ?? null, nonce)) {
    throw new PolicyError(`${leg.name} overall token: eat_nonce is missing or foreign`);
  }
  const iss = claims.get("iss");
  if (!shortString(iss, MAX_ISSUER_LENGTH)) throw new PolicyError(`${leg.name} overall token: iss is not a non-empty string`);
  const expectedIssuer = document.get("expected_issuer");
  if (expectedIssuer !== null && iss !== expectedIssuer) throw new PolicyError(`${leg.name} overall token: iss is not the pinned issuer`);
  if (!isInt(claims.get("exp"))) throw new PolicyError(`${leg.name} overall token: exp is not an integer`);
  const submods = claims.get("submods");
  if (!isObject(submods)) throw new PolicyError(`${leg.name} overall token: submods is not an object`);
  const expectedKeys = new Set(identities.map((_, i) => `${leg.keyPrefix}${i}`));
  if (!sameSet(new Set(detached.keys()), expectedKeys)) throw new PolicyError(`${leg.name} detached token keys are not ${leg.keyPrefix}0..${identities.length - 1}`);
  if (!sameSet(keySet(submods), new Set(detached.keys()))) throw new PolicyError(`${leg.name} overall submods keys differ from the detached token keys`);
  const kids = new Set([overall.kid]);
  const devices: DeviceAppraisal[] = [];
  for (let index = 0; index < identities.length; index++) {
    const identity = identities[index]!;
    const key = `${leg.keyPrefix}${index}`;
    const token = await verified(detached.get(key)!, jwks, `${key} token`, policy, now);
    const device = token.claims;
    for (const [name, expected] of document.get(leg.required) as JsonObject) {
      if (!matches(device.get(name) ?? null, expected)) throw new PolicyError(`${key}: ${name} does not satisfy the appraisal policy`);
    }
    for (const name of document.get(leg.requiredPresent) as string[]) {
      if (!shortString(device.get(name), MAX_VERSION_LENGTH)) throw new PolicyError(`${key}: ${name} is missing or not a short string`);
    }
    if (document.get("require_eat_nonce") === true && !pyEquals(device.get("eat_nonce") ?? null, nonce)) throw new PolicyError(`${key}: eat_nonce is missing or foreign`);
    const warning = device.get(WARNING_CLAIM);
    if (document.get("refuse_warnings") === true && warning !== undefined && warning !== null) {
      throw new PolicyError(`${key}: NRAS attached an attestation warning`);
    }
    if (document.get("require_iss_consistency") === true && !pyEquals(device.get("iss") ?? null, iss)) throw new PolicyError(`${key}: iss differs from the overall token's`);
    const hwmodel = device.get("hwmodel") ?? null;
    const ueid = device.get("ueid") ?? null;
    const bindings: Record<string, boolean | null> = {
      hwmodel_matches_identity_cn: hwmodel === null ? null : pyEquals(hwmodel, identity.identityCertificateCn),
      ueid_matches_leaf_serial: ueid === null ? null : pyEquals(ueid, identity.leafCertificateSerial),
    };
    for (const [name, mode] of document.get(leg.bindings) as JsonObject) {
      if (mode === "require" && bindings[name] !== true) throw new PolicyError(`${key}: binding ${name} is required and does not hold`);
    }
    devices.push({ tokenKey: key, claims: recordedClaims(device, leg, policy, key) });
    kids.add(token.kid);
  }
  const pinnedKids = (document.get("signer") as JsonObject).get("kids") as string[];
  if (pinnedKids.length && ![...kids].every((k) => pinnedKids.includes(k))) throw new PolicyError(`${leg.name} tokens are signed by a kid outside the pinned set`);
  if (kids.size > MAX_KIDS) throw new PolicyError(`${leg.name} tokens name too many signing keys`);
  return { iss, kids: [...kids].sort(), devices };
}

// ------------------------------------------------------------------ the multi-GPU mode rules

function modeMiss(mode: string, why: string, reports: GpuReport[]): PolicyError {
  const devices = reports.map((r, i) => `GPU ${i} ${describeReport(r)}`).join("; ");
  return new PolicyError(`multi-GPU mode ${mode} refused: ${why}; devices: ${devices}`);
}

export function validExpectedGpuCount(value: unknown): boolean {
  return isInt(value) && value >= 1 && value <= MAX_EXPECTED_GPU_COUNT;
}

const statusInt = (value: JsonValue): bigint => BigInt(`0x${value as string}`);

export function applyCountRules(
  rules: JsonObject,
  mode: string,
  reports: GpuReport[],
  expectedGpuCount: number | bigint | null,
  certificateSha256s: string[] | null,
): void {
  if (rules.get("gpu_count") === GPU_COUNT_EXPECTED) {
    if (!validExpectedGpuCount(expectedGpuCount)) throw new MisconfiguredError(`multi-GPU mode ${mode} needs the expected GPU count (1..${MAX_EXPECTED_GPU_COUNT})`);
    if (BigInt(reports.length) !== BigInt(expectedGpuCount!)) {
      throw modeMiss(mode, `the evidence carries ${reports.length} GPUs, not the expected ${expectedGpuCount}`, reports);
    }
  } else if (expectedGpuCount !== null) {
    throw new MisconfiguredError(`multi-GPU mode ${mode} takes no expected GPU count`);
  }
  if (rules.get("distinct_device_certificates") === true) {
    if (certificateSha256s === null || certificateSha256s.length !== reports.length) {
      throw new MisconfiguredError(`multi-GPU mode ${mode} needs one device certificate digest per GPU`);
    }
    if (new Set(certificateSha256s).size !== certificateSha256s.length) throw modeMiss(mode, "two GPUs present the same device certificate", reports);
  }
}

function pcieOnlyGpu(rules: JsonObject, architecture: string, report: GpuReport): boolean {
  const chip = chipName(report);
  if (chip === null) return false;
  const chips = (rules.get("pcie_only_chips") ?? []) as JsonObject[];
  return chips.some((entry) => entry.get("architecture") === architecture && entry.get("chip_info") === chip);
}

/** ``apply_gpu_mode_rules`` over ``rules`` (a policy mode, or the one-GPU rules). */
export function applyGpuModeRules(
  rules: JsonObject,
  mode: string,
  architectures: string[],
  reports: GpuReport[],
  expectedGpuCount: number | bigint | null,
  certificateSha256s: string[] | null,
): void {
  applyCountRules(rules, mode, reports, expectedGpuCount, certificateSha256s);
  const refused = new Set(((rules.get("refuse_protected_pcie_status") ?? []) as JsonValue[]).map((v) => statusInt(v)));
  reports.forEach((report, index) => {
    const flag = featureFlag(report);
    const status = protectedPcieStatus(report);
    if (rules.has("architecture") && architectures[index] !== rules.get("architecture")) throw modeMiss(mode, `GPU ${index} is not ${rules.get("architecture")}`, reports);
    if (rules.has("min_opaque_data_version")) {
      const min = BigInt(rules.get("min_opaque_data_version") as number);
      if (report.opaqueDataVersion === null || report.opaqueDataVersion < min) throw modeMiss(mode, `GPU ${index} signs no OPAQUE_DATA_VERSION >= ${min}`, reports);
    }
    if (rules.has("feature_flag") && flag !== rules.get("feature_flag")) throw modeMiss(mode, `GPU ${index} does not sign FEATURE_FLAG ${rules.get("feature_flag")}`, reports);
    if (flag !== null && ((rules.get("refuse_feature_flags") ?? []) as string[]).includes(flag)) throw modeMiss(mode, `GPU ${index} signs FEATURE_FLAG ${flag}`, reports);
    if (rules.has("protected_pcie_status") && status !== statusInt(rules.get("protected_pcie_status")!)) {
      throw modeMiss(mode, `GPU ${index} does not sign PROTECTED_PCIE_STATUS ${rules.get("protected_pcie_status")}`, reports);
    }
    if (status !== null && refused.has(status)) throw modeMiss(mode, `GPU ${index} signs PROTECTED_PCIE_STATUS ${statusHex(report.protectedPcieStatusRaw)}`, reports);
    const required = rules.get("unless_pcie_only");
    if (!isObject(required) || pcieOnlyGpu(rules, architectures[index]!, report)) return;
    if (required.has("min_opaque_data_version")) {
      const min = BigInt(required.get("min_opaque_data_version") as number);
      if (report.opaqueDataVersion === null || report.opaqueDataVersion < min) throw modeMiss(mode, `GPU ${index} is not a PCIe-only GPU of the policy and signs no OPAQUE_DATA_VERSION >= ${min}`, reports);
    }
    if (required.has("feature_flag") && flag !== required.get("feature_flag")) {
      throw modeMiss(mode, `GPU ${index} is not a PCIe-only GPU of the policy and does not sign FEATURE_FLAG ${required.get("feature_flag")}`, reports);
    }
  });
}

/** ``apply_switch_mode_rules`` with no switch evidence (none is appraised here). */
export function applySwitchModeRules(rules: JsonObject, mode: string, reports: GpuReport[]): void {
  if (rules.get("switch_evidence") === "required") throw modeMiss(mode, "switch evidence is required", reports);
}
