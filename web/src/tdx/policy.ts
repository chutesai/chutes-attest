// The Intel TDX policy applied to dcap-qvl's verified report: the verdict checks, collateral
// freshness and the module-identity TCB fallback (chutes_attest/tdx_policy.py).

import { fromHex } from "../bytes.js";
import { get, intValue, isInt, isList, isObject, JsonObject, parse, pyEquals, type JsonValue } from "../json.js";

export const DCAP_QVL_AUDITED_VERSION = "0.5.3";
export const TCB_STATUS_SEVERITY: Record<string, number> = {
  UpToDate: 0,
  SWHardeningNeeded: 1,
  ConfigurationNeeded: 2,
  ConfigurationAndSWHardeningNeeded: 3,
  OutOfDate: 4,
  OutOfDateConfigurationNeeded: 5,
  Revoked: 6,
};
export const ADVISORY_TOLERANT_STATUSES = ["SWHardeningNeeded", "ConfigurationNeeded", "ConfigurationAndSWHardeningNeeded"];
const TD_ATTRIBUTES_REQUIRED = 1n << 28n;
const TD_ATTRIBUTES_ALLOWED = (1n << 0n) | (1n << 28n) | (1n << 30n) | (1n << 31n);
export const PLATFORM_TCB_ERROR = "No matching TCB level found";
const AUDITED_PLATFORM_TCB_MESSAGES = new Set([PLATFORM_TCB_ERROR, `Verification failed: ${PLATFORM_TCB_ERROR}`]);
export const TDX_TCB_EVALUATION_DATA_NUMBER_MIN = 19;
export const TDX_COLLATERAL_MAX_AGE_DAYS = 30;
const TDX_QUOTE_HEADER_LENGTH = 48;
const TDX_V4_AUTH_LENGTH_OFFSET = 632;
const TDX_V5_BODY_DESCRIPTOR_LENGTH = 6;
const TDX_V5_BODIES: Record<number, number> = { 2: 584, 3: 648 };
const ECDSA_SIGNATURE_AND_KEY_LENGTH = 128;
const CERTIFICATION_DATA_HEADER_LENGTH = 6;
const QE_REPORT_CERTIFICATION_DATA_TYPE = 6;
const QE_REPORT_LENGTH = 384;
const QE_REPORT_ISV_SVN_OFFSET = 258;

export class TdxPolicyError extends Error {}

export interface PolicyCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export const allPassed = (checks: PolicyCheck[]): boolean => checks.every((c) => c.passed);
export const failedChecks = (checks: PolicyCheck[]): PolicyCheck[] => checks.filter((c) => !c.passed);

/** Python's truthiness of a JSON value. */
function truthy(value: JsonValue | undefined): boolean {
  if (value === undefined || value === null || value === false || value === "" || value === 0 || value === 0n) return false;
  if (isList(value)) return value.length > 0;
  if (value instanceof JsonObject) return value.size > 0;
  if (typeof value === "object" && "value" in value) return value.value !== 0;
  return true;
}

function hexBytes(value: JsonValue | undefined): Uint8Array | null {
  if (typeof value !== "string") return null;
  try {
    return fromHex(value);
  } catch {
    return null;
  }
}

export function debugEnabled(tdAttributes: JsonValue | undefined): boolean {
  if (!truthy(tdAttributes)) return true;
  const raw = hexBytes(tdAttributes);
  if (raw === null) return true;
  return raw.length > 0 && (raw[0]! & 1) === 1;
}

export function tdAttributesValid(tdAttributes: JsonValue | undefined): boolean {
  const raw = hexBytes(tdAttributes);
  if (raw === null || raw.length !== 8) return false;
  let value = 0n;
  for (let i = 7; i >= 0; i--) value = (value << 8n) | BigInt(raw[i]!);
  return (value & TD_ATTRIBUTES_REQUIRED) !== 0n && (value & ~TD_ATTRIBUTES_ALLOWED) === 0n;
}

function td10Of(verified: JsonValue): JsonObject {
  const report = get(verified, "report");
  const td10 = get(report, "TD10");
  return isObject(td10) ? td10 : new JsonObject();
}

function pyStr(value: JsonValue | undefined): string {
  return typeof value === "string" ? value : JSON.stringify(value ?? null);
}

/** ``evaluate_tdx_verdict``: ``tcb_status``, ``advisories``, ``td_attributes``, ``not_debug``. */
export function evaluateTdxVerdict(
  verified: JsonValue,
  allowAdvisories = false,
  acceptedAdvisoryIds: readonly string[] = [],
): PolicyCheck[] {
  if (!isObject(verified)) throw new TdxPolicyError("verified report must be a JSON object");
  const accepted = new Set(acceptedAdvisoryIds);
  const checks: PolicyCheck[] = [];
  const status = verified.has("status") ? verified.get("status") : "Unknown";
  const acceptable = new Set(["UpToDate", ...(allowAdvisories ? ADVISORY_TOLERANT_STATUSES : [])]);
  if (typeof status === "string" && acceptable.has(status)) {
    checks.push({ name: "tcb_status", passed: true, detail: `TCB status=${status}` });
  } else {
    const required = "UpToDate" + (allowAdvisories ? " or an Intel 'Needed' status" : "");
    checks.push({ name: "tcb_status", passed: false, detail: `TCB status=${pyStr(status)} is not accepted (${required} required)` });
  }
  const advisoryValue = verified.get("advisory_ids");
  const advisoryIds = truthy(advisoryValue) ? advisoryValue! : [];
  if (!isList(advisoryIds) || advisoryIds.some((item) => typeof item !== "string")) {
    checks.push({ name: "advisories", passed: false, detail: "advisory_ids is not a list of ids" });
  } else if (advisoryIds.length === 0) {
    checks.push({ name: "advisories", passed: true, detail: "no Intel security advisories apply" });
  } else {
    const unaccepted = (advisoryIds as string[]).filter((item) => !accepted.has(item));
    checks.push(
      unaccepted.length
        ? { name: "advisories", passed: false, detail: "unaccepted Intel security advisories: " + unaccepted.join(", ") }
        : { name: "advisories", passed: true, detail: "every advisory is explicitly accepted: " + (advisoryIds as string[]).join(", ") },
    );
  }
  const td10 = td10Of(verified);
  const tdAttributes = td10.has("td_attributes") ? td10.get("td_attributes") : "";
  checks.push(
    tdAttributesValid(tdAttributes)
      ? { name: "td_attributes", passed: true, detail: `td_attributes=0x${tdAttributes as string}` }
      : {
          name: "td_attributes",
          passed: false,
          detail: `td_attributes=${pyStr(tdAttributes)} is not a production TD (SEPT_VE_DISABLE required; only DEBUG/SEPT_VE_DISABLE/PKS/KL allowed)`,
        },
  );
  const debug = debugEnabled(tdAttributes);
  checks.push({
    name: "not_debug",
    passed: !debug,
    detail: debug ? "the TD is a debug TD (or TDATTRIBUTES is missing)" : "DEBUG bit clear",
  });
  return checks;
}

// ------------------------------------------------------------------ the module-identity fallback

type Status = [string, JsonValue[]];

function mergeTcbStatus(platform: Status, module: Status | null): Status {
  if (module === null) return platform;
  const unknown = Math.max(...Object.values(TCB_STATUS_SEVERITY)) + 1;
  const severity = (s: string) => (Object.hasOwn(TCB_STATUS_SEVERITY, s) ? TCB_STATUS_SEVERITY[s]! : unknown);
  const status = severity(module[0]) > severity(platform[0]) ? module[0] : platform[0];
  const advisories = [...platform[1]];
  for (const item of module[1]) if (!advisories.some((a) => pyEquals(a, item))) advisories.push(item);
  return [status, advisories];
}

/** ``level[key]``, raising as Python's subscript would on a missing key or a non-object. */
function at(value: JsonValue | undefined, key: string): JsonValue {
  if (!isObject(value) || !value.has(key)) throw new TdxPolicyError(`missing ${key}`);
  return value.get(key)!;
}

function num(value: JsonValue | undefined): bigint {
  if (typeof value === "boolean") return value ? 1n : 0n;
  const v = intValue(value);
  if (v === null) throw new TdxPolicyError("not an integer");
  return v;
}

function advisoriesOf(level: JsonValue): JsonValue[] {
  const value = get(level, "advisoryIDs");
  if (!truthy(value)) return [];
  if (!isList(value)) throw new TdxPolicyError("advisoryIDs is not a list");
  return value;
}

function statusOf(level: JsonValue): string {
  const value = at(level, "tcbStatus");
  if (typeof value !== "string") throw new TdxPolicyError("tcbStatus is not text");
  return value;
}

export function matchPlatformTcbLevel(tcbInfo: JsonObject, teeTcbSvn: number[], sgxTcbComponents: number[], pceSvn: number): Status {
  const tdxStart = teeTcbSvn[1]! > 0 ? 2 : 0;
  const levels = tcbInfo.has("tcbLevels") ? tcbInfo.get("tcbLevels") : [];
  if (!isList(levels)) throw new TdxPolicyError("tcbLevels is not a list");
  for (const level of levels) {
    const tcb = at(level, "tcb");
    if (BigInt(pceSvn) < num(at(tcb, "pcesvn"))) continue;
    const sgxList = get(tcb, "sgxtcbcomponents") ?? [];
    if (!isList(sgxList)) throw new TdxPolicyError("sgxtcbcomponents is not a list");
    const sgx = sgxList.map((c) => num(at(c, "svn")));
    if (sgx.length !== sgxTcbComponents.length) throw new TdxPolicyError("SGX TCB component count mismatch in TCB Info");
    if (sgxTcbComponents.some((actual, i) => BigInt(actual) < sgx[i]!)) continue;
    const tdxList = get(tcb, "tdxtcbcomponents") ?? [];
    if (!isList(tdxList)) throw new TdxPolicyError("tdxtcbcomponents is not a list");
    const tdx = tdxList.map((c) => num(at(c, "svn")));
    if (tdx.length !== teeTcbSvn.length) throw new TdxPolicyError("TDX TCB component count mismatch in TCB Info");
    let below = false;
    for (let i = tdxStart; i < teeTcbSvn.length; i++) if (BigInt(teeTcbSvn[i]!) < tdx[i]!) below = true;
    if (below) continue;
    return [statusOf(level), advisoriesOf(level)];
  }
  throw new TdxPolicyError("No matching platform TCB level found");
}

function hexArg(value: JsonValue | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (typeof value === "string") {
    try {
      return fromHex(value);
    } catch {
      throw new TdxPolicyError("Invalid hex value in TDX module field");
    }
  }
  throw new TdxPolicyError("Cannot interpret the value as bytes");
}

export function verifyTdxModule(tcbInfo: JsonObject, teeTcbSvn: number[], mrSignerSeam: Uint8Array, seamAttributes: Uint8Array): Status | null {
  const minor = teeTcbSvn[0]!;
  const major = teeTcbSvn[1]!;
  const version = tcbInfo.has("version") ? tcbInfo.get("version") : 0;
  if (!pyEquals(tcbInfo.get("id") ?? null, "TDX") || num(version) < 3n) {
    if (major > 0) throw new TdxPolicyError("TDX TCB Info cannot authenticate a non-base module identity");
    return null;
  }
  const base = tcbInfo.get("tdxModule");
  if (base === undefined || base === null) throw new TdxPolicyError("TDX TCB Info is missing tdxModule field");
  let expectedMrsigner = at(base, "mrsigner");
  let expectedAttributes = at(base, "attributes");
  let mask = at(base, "attributesMask");
  let identityLevels: JsonValue[] | null = null;
  const identities = tcbInfo.get("tdxModuleIdentities");
  if (major > 0) {
    if (!isList(identities) || identities.length === 0) throw new TdxPolicyError("TDX TCB Info is missing tdxModuleIdentities for a non-base module");
    const wanted = `TDX_${major.toString(16).toUpperCase().padStart(2, "0")}`;
    const identity = identities.find((item) => {
      const id = get(item, "id") ?? "";
      if (typeof id !== "string") throw new TdxPolicyError("identity id is not text");
      return id.toUpperCase() === wanted.toUpperCase();
    });
    if (identity === undefined) throw new TdxPolicyError(`Unsupported TDX module major SVN: no identity '${wanted}' in TCB Info`);
    expectedMrsigner = at(identity, "mrsigner");
    expectedAttributes = at(identity, "attributes");
    mask = at(identity, "attributesMask");
    const levels = get(identity, "tcbLevels") ?? [];
    if (!isList(levels)) throw new TdxPolicyError("tcbLevels is not a list");
    identityLevels = levels;
  }
  const signer = hexArg(expectedMrsigner);
  if (signer.length !== mrSignerSeam.length || signer.some((b, i) => b !== mrSignerSeam[i])) throw new TdxPolicyError("TDX module MRSIGNER mismatch");
  const expected = hexArg(expectedAttributes);
  const maskBytes = hexArg(mask);
  if (!(expected.length === maskBytes.length && maskBytes.length === seamAttributes.length)) throw new TdxPolicyError("TDX module SEAMATTRIBUTES length mismatch");
  for (let i = 0; i < expected.length; i++) {
    const m = maskBytes[i]!;
    if ((expected[i]! & m) !== (seamAttributes[i]! & m) || (seamAttributes[i]! & (~m & 0xff)) !== 0) {
      throw new TdxPolicyError("TDX module SEAMATTRIBUTES mismatch");
    }
  }
  if (identityLevels !== null) {
    for (const level of identityLevels) {
      if (BigInt(minor) >= num(at(at(level, "tcb"), "isvsvn"))) return [statusOf(level), advisoriesOf(level)];
    }
    throw new TdxPolicyError(`TDX module minor SVN ${minor} below minimum in TDX module TCB levels`);
  }
  return null;
}

export function isAuditedPlatformTcbError(message: unknown, libraryVersion: unknown): boolean {
  return libraryVersion === DCAP_QVL_AUDITED_VERSION && typeof message === "string" && AUDITED_PLATFORM_TCB_MESSAGES.has(message);
}

/** ``_tdx_auth_length_offset``: after a v4 quote's TD 1.0 report, or after the body a v5 quote's
 * descriptor names (TD 1.0 or TD 1.5 report); any other version or body is refused. */
function tdxAuthLengthOffset(raw: Uint8Array, view: DataView): number {
  if (raw.length < 2) throw new TdxPolicyError("TDX quote is too short for its header");
  const version = view.getUint16(0, true);
  if (version === 4) return TDX_V4_AUTH_LENGTH_OFFSET;
  if (version !== 5) throw new TdxPolicyError(`TDX quote version ${version} is not read (only v4 and v5)`);
  if (raw.length < TDX_QUOTE_HEADER_LENGTH + TDX_V5_BODY_DESCRIPTOR_LENGTH) throw new TdxPolicyError("TDX quote v5 body descriptor is truncated");
  const bodyType = view.getUint16(TDX_QUOTE_HEADER_LENGTH, true);
  const bodySize = view.getUint32(TDX_QUOTE_HEADER_LENGTH + 2, true);
  if (TDX_V5_BODIES[bodyType] !== bodySize) throw new TdxPolicyError(`TDX quote v5 body is type ${bodyType} of ${bodySize} bytes, not a TD report`);
  return TDX_QUOTE_HEADER_LENGTH + TDX_V5_BODY_DESCRIPTOR_LENGTH + bodySize;
}

export function extractTdxV4QeIsvSvn(raw: Uint8Array): number {
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const lengthOffset = tdxAuthLengthOffset(raw, view);
  const authOffset = lengthOffset + 4;
  if (raw.length < lengthOffset + 4) throw new TdxPolicyError("TDX quote is too short for its authentication-data length");
  const authLength = view.getUint32(lengthOffset, true);
  const authEnd = authOffset + authLength;
  if (authEnd > raw.length) throw new TdxPolicyError("TDX quote authentication data is truncated");
  const outer = authOffset + ECDSA_SIGNATURE_AND_KEY_LENGTH;
  if (raw.length < outer + 6) throw new TdxPolicyError("TDX quote is missing QE report certification data");
  const certType = view.getUint16(outer, true);
  const bodyLength = view.getUint32(outer + 2, true);
  if (certType !== QE_REPORT_CERTIFICATION_DATA_TYPE) throw new TdxPolicyError(`TDX quote has unexpected outer certification data type ${certType}`);
  const qeReport = outer + CERTIFICATION_DATA_HEADER_LENGTH;
  if (qeReport + bodyLength > authEnd || bodyLength < QE_REPORT_LENGTH) throw new TdxPolicyError("TDX quote QE report certification data is truncated");
  if (raw.length < qeReport + QE_REPORT_ISV_SVN_OFFSET + 2) throw new TdxPolicyError("TDX quote QE report is truncated");
  return view.getUint16(qeReport + QE_REPORT_ISV_SVN_OFFSET, true);
}

export function resolveAuthenticatedQeTcbStatus(raw: Uint8Array, qeIdentityJson: string): Status {
  let identity: JsonValue;
  try {
    identity = parse(qeIdentityJson);
  } catch {
    throw new TdxPolicyError("Unable to parse authenticated QE Identity collateral");
  }
  if (!isObject(identity) || !pyEquals(identity.get("id") ?? null, "TD_QE") || ![2, 3].some((v) => pyEquals(identity.get("version") ?? null, v))) {
    throw new TdxPolicyError("Authenticated QE Identity has an unsupported id or version");
  }
  const isvSvn = extractTdxV4QeIsvSvn(raw);
  const levels = identity.get("tcbLevels");
  if (!isList(levels) || levels.length === 0) throw new TdxPolicyError("Authenticated QE Identity has no TCB levels");
  for (const level of levels) {
    let required: JsonValue | undefined;
    let status: JsonValue | undefined;
    let advisories: JsonValue | undefined;
    try {
      required = at(at(level, "tcb"), "isvsvn");
      status = at(level, "tcbStatus");
      const value = get(level, "advisoryIDs");
      advisories = truthy(value) ? value : [];
    } catch {
      throw new TdxPolicyError("Authenticated QE Identity TCB level is malformed");
    }
    if (
      !isInt(required) ||
      typeof status !== "string" ||
      !Object.hasOwn(TCB_STATUS_SEVERITY, status) ||
      !isList(advisories) ||
      advisories.some((item) => typeof item !== "string")
    ) {
      throw new TdxPolicyError("Authenticated QE Identity TCB level is malformed");
    }
    if (BigInt(isvSvn) >= BigInt(required)) return [status, advisories];
  }
  throw new TdxPolicyError(`QE ISVSVN ${isvSvn} is below every authenticated QE Identity TCB level`);
}

function jsonObject(value: string, what: string): JsonObject {
  let document: JsonValue;
  try {
    document = parse(value);
  } catch {
    throw new TdxPolicyError(`Unable to parse ${what}`);
  }
  if (!isObject(document)) throw new TdxPolicyError(`${what} is not a JSON object`);
  return document;
}

export function resolveTcbViaModuleIdentity(args: {
  tcbInfoJson: string;
  qeIdentityJson: string;
  teeTcbSvn: number[];
  cpuSvn: number[];
  pceSvn: number;
  mrSignerSeam: Uint8Array;
  seamAttributes: Uint8Array;
  rawQuote: Uint8Array;
}): Status {
  const tcbInfo = jsonObject(args.tcbInfoJson, "authenticated TCB Info collateral");
  if (args.teeTcbSvn.length < 2) throw new TdxPolicyError("TEE_TCB_SVN too short to resolve TDX TCB status");
  const platform = matchPlatformTcbLevel(tcbInfo, args.teeTcbSvn, args.cpuSvn, args.pceSvn);
  const module = verifyTdxModule(tcbInfo, args.teeTcbSvn, args.mrSignerSeam, args.seamAttributes);
  const merged = mergeTcbStatus(platform, module);
  return mergeTcbStatus(merged, resolveAuthenticatedQeTcbStatus(args.rawQuote, args.qeIdentityJson));
}

// ----------------------------------------------------------------------- collateral freshness

const ISO =
  /^(\d{4})-?(\d{2})-?(\d{2})(?:.(\d{2})(?::?(\d{2})(?::?(\d{2})(?:[.,](\d+))?)?)?(?:([+-])(\d{2})(?::?(\d{2})(?::?(\d{2})(?:[.,]\d+)?)?)?)?)?$/s;

/** ``datetime.fromisoformat(value.replace("Z", "+00:00"))`` as Unix milliseconds; null when the
 * text has no time zone (a naive datetime) or is not a date. */
export function isoInstant(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = ISO.exec(value.replace(/Z/g, "+00:00"));
  if (match === null || match[8] === undefined) return null;
  const [, y, mo, d, h, mi, s, f, sign, oh, om, os] = match;
  const date = new Date(0);
  date.setUTCFullYear(Number(y), Number(mo) - 1, Number(d));
  if (date.getUTCMonth() !== Number(mo) - 1 || date.getUTCDate() !== Number(d)) return null;
  if (Number(h ?? 0) > 23 || Number(mi ?? 0) > 59 || Number(s ?? 0) > 59) return null;
  if (Number(oh) > 23 || Number(om ?? 0) > 59 || Number(os ?? 0) > 59) return null;
  date.setUTCHours(Number(h ?? 0), Number(mi ?? 0), Number(s ?? 0), Math.floor(Number((f ?? "0").slice(0, 6).padEnd(6, "0")) / 1000));
  const offset = (Number(oh) * 3600 + Number(om ?? 0) * 60 + Number(os ?? 0)) * 1000;
  return date.getTime() - (sign === "-" ? -offset : offset);
}

export function checkCollateralFreshness(tcbInfoJson: string, qeIdentityJson: string, now: number, minimumEvaluationNumber?: number): PolicyCheck[] {
  if (minimumEvaluationNumber !== undefined && !Number.isInteger(minimumEvaluationNumber)) {
    throw new TdxPolicyError("the evaluation data number floor must be an integer");
  }
  // A caller may raise the floor, never lower it.
  const floor = Math.max(TDX_TCB_EVALUATION_DATA_NUMBER_MIN, minimumEvaluationNumber ?? TDX_TCB_EVALUATION_DATA_NUMBER_MIN);
  const evaluationProblems: string[] = [];
  const ageProblems: string[] = [];
  const numbers: string[] = [];
  const ages: string[] = [];
  for (const [label, value] of [
    ["TCB Info", tcbInfoJson],
    ["QE Identity", qeIdentityJson],
  ] as const) {
    let document: JsonObject;
    try {
      document = jsonObject(value, label);
    } catch {
      evaluationProblems.push(`${label} is not a JSON object`);
      ageProblems.push(`${label} is not a JSON object`);
      continue;
    }
    const number = document.get("tcbEvaluationDataNumber");
    if (!isInt(number)) evaluationProblems.push(`${label} carries no tcbEvaluationDataNumber`);
    else if (number < floor) evaluationProblems.push(`${label} tcbEvaluationDataNumber ${number} < ${floor}`);
    else numbers.push(`${label} ${number}`);
    const issueText = document.get("issueDate");
    const issued = isoInstant(issueText);
    if (issued === null) {
      ageProblems.push(`${label} carries no timezone-aware issueDate`);
      continue;
    }
    const age = (now * 1000 - issued) / 1000;
    if (age < 0) ageProblems.push(`${label} issueDate ${issueText as string} is after now`);
    else if (age > TDX_COLLATERAL_MAX_AGE_DAYS * 86400) ageProblems.push(`${label} issued ${issueText as string} is older than ${TDX_COLLATERAL_MAX_AGE_DAYS} days`);
    else ages.push(`${label} issued ${issueText as string}`);
  }
  return [
    {
      name: "collateral_evaluation_number",
      passed: evaluationProblems.length === 0,
      detail: evaluationProblems.length ? evaluationProblems.join("; ") : `evaluation data numbers meet floor ${floor}: ${numbers.join(", ")}`,
    },
    {
      name: "collateral_age",
      passed: ageProblems.length === 0,
      detail: ageProblems.length ? ageProblems.join("; ") : `issued within ${TDX_COLLATERAL_MAX_AGE_DAYS} days: ${ages.join(", ")}`,
    },
  ];
}
