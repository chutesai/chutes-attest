// The inference-evidence checks and the per-instance verdict
// (chutes_attest/inference_evidence/checks.py ``verify_inference_instance``).

import { b64decodeValidate } from "./b64.js";
import { equal, toHex } from "./bytes.js";
import { e2ePublicKey, InferenceEvidenceError, keyBinding, NONCE_HEX } from "./common.js";
import {
  nvswitchEntries,
  parseAttestedBody,
  parseEvidence,
  workloadRecord,
  workloadsEqual,
  type AttestedBody,
  type Evidence,
  type TdxQuote,
} from "./evidence.js";
import { pyEquals } from "./json.js";
import { listRecord, matchRow, rowIdentity, imageDigest, type ImageDigests, type MeasurementList, type MeasurementRow } from "./measurements.js";
import {
  appraise,
  gpuAttested,
  gpuModelRefusal,
  gpuRecord,
  gpuVerdictSharedVm,
  HOPPER_FABRIC_GPUS,
  reportNonceRefusal,
  tokenExpiry,
  type GpuAnswer,
  type GpuVerdict,
} from "./nras/nras.js";
import type { Policy } from "./nras/policy.js";
import { UnknownLayout } from "./nras/spdm.js";
import * as rd from "./reportData.js";
import { sha256, sha256Hex } from "./sha256.js";
import { collateralNextUpdates, TdxQuoteRejected, VerifierUnavailable, verifyTdxQuoteOffline, type TdxOptions, type TdxVerdict } from "./tdx/verify.js";
import { canonicalSpki, CertificateError, OID, parseCertificate, verifyRsaPkcs1 } from "./x509.js";

export const PASS = "pass";
export const FAIL = "fail";
export const UNPROVEN = "unproven";
export const NOT_APPLICABLE = "not_applicable";
export type CheckResult = typeof PASS | typeof FAIL | typeof UNPROVEN | typeof NOT_APPLICABLE;
export const CHECKS = ["I1", "I2", "I3", "I4", "I5", "I6", "I7", "P8"] as const;
export type CheckId = (typeof CHECKS)[number];
export const CHECK_NAMES: Record<CheckId, string> = {
  I1: "listing",
  I2: "nonce",
  I3: "hardware",
  I4: "key_binding",
  I5: "responder",
  I6: "measurement",
  I7: "gpu",
  P8: "workload",
};
export const PROFILE = "inference-v1";
export const DEFAULT_MAX_AGE = 900;
const MAX_DETAIL = 2000;
export const CODES = [
  "ok",
  "not_listed",
  "quote_invalid",
  "debug",
  "tcb",
  "measurement",
  "key_binding",
  "responder",
  "gpu",
  "workload",
  "unavailable",
  "timeout",
  "clock",
] as const;
export type Code = (typeof CODES)[number];
const FAIL_CODES: Record<CheckId, Code> = {
  I1: "not_listed",
  I2: "key_binding",
  I3: "quote_invalid",
  I4: "key_binding",
  I5: "responder",
  I6: "measurement",
  I7: "gpu",
  P8: "workload",
};
export const ARCHITECTURE_GPUS: Record<string, Set<string>> = {
  HOPPER: new Set(["h100", "h100_nvl", "h100_sxm", "h800", "h200", "h20"]),
  BLACKWELL: new Set(["b200", "b300", "pro_6000", "5090"]),
};
const DCAP_FIELDS: [string, keyof TdxQuote][] = [
  ["mr_td", "mrtd"],
  ["rt_mr0", "rtmr0"],
  ["rt_mr1", "rtmr1"],
  ["rt_mr2", "rtmr2"],
  ["rt_mr3", "rtmr3"],
];

export interface Check {
  id: CheckId;
  result: CheckResult;
  detail: string;
  code: Code | null;
}

const passed = (id: CheckId, detail: string): Check => ({ id, result: PASS, detail, code: null });
const failed = (id: CheckId, detail: string, code?: Code): Check => ({ id, result: FAIL, detail, code: code ?? FAIL_CODES[id] });
const unproven = (id: CheckId, detail: string): Check => ({ id, result: UNPROVEN, detail, code: null });

const iso = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

// --------------------------------------------------------------------------------- I1, I2

export function checkListing(args: { chuteId: string; instanceId: string; e2ePubkey: string; evidence: Evidence | null; chuteIdAsked: string | null }): Check {
  let key: Uint8Array;
  try {
    key = e2ePublicKey(args.e2ePubkey);
  } catch (error) {
    return failed("I1", `the listed key is refused: ${(error as Error).message}`);
  }
  const ev = args.evidence;
  if (ev !== null && ev.instanceId !== null && ev.instanceId !== args.instanceId) {
    return failed("I1", `the evidence names instance ${ev.instanceId}, not ${args.instanceId}`);
  }
  let route = "";
  if (args.chuteIdAsked !== null) {
    if (args.chuteIdAsked !== args.chuteId) return failed("I1", `the chute evidence was asked for chute ${args.chuteIdAsked}, not ${args.chuteId}`);
    if (ev !== null && ev.instanceId !== args.instanceId) return failed("I1", "the chute evidence's entry does not name the instance");
    route = ", by its entry in the chute's evidence";
  }
  return passed("I1", `instance ${args.instanceId} and its key (sha256 ${sha256Hex(key).slice(0, 16)}...) for chute ${args.chuteId}${route}`);
}

export function checkNonce(requested: string, nonce: string): Check {
  if (typeof nonce !== "string" || !NONCE_HEX.test(nonce)) return failed("I2", "the nonce is not 64 lowercase hex characters");
  if (requested !== nonce) return failed("I2", "the evidence was requested with another nonce than the caller's");
  return passed("I2", `the evidence was requested with the caller's nonce ${nonce.slice(0, 16)}...`);
}

// -------------------------------------------------------------------------------------- I3

/** ``verify(raw, collateral, now)``: throws ``VerifierUnavailable`` or ``TdxQuoteRejected``. */
export type QuoteVerifier = (raw: Uint8Array, collateral: unknown, nowSecs: number) => Promise<TdxVerdict>;

export function offlineQuoteVerifier(options: TdxOptions = {}): QuoteVerifier {
  return (raw, collateral, nowSecs) => verifyTdxQuoteOffline(raw, collateral, nowSecs, options);
}

function dcapMismatch(td10: TdxVerdict["td10"], quote: TdxQuote): string | null {
  for (const [dcapName, name] of DCAP_FIELDS) {
    const value = td10.get(dcapName);
    if (typeof value !== "string" || value.toUpperCase() !== quote[name]) return String(name).toUpperCase();
  }
  const reportData = td10.get("report_data");
  if (typeof reportData !== "string" || reportData.toLowerCase() !== toHex(quote.reportData)) return "REPORTDATA";
  const attributes = td10.get("td_attributes");
  if (typeof attributes !== "string" || attributes.toLowerCase() !== toHex(quote.tdAttributes)) return "TD attributes";
  return null;
}

export async function checkHardware(quote: TdxQuote, collateral: unknown, atMs: number, verifyQuote: QuoteVerifier): Promise<[Check, string | null]> {
  if (quote.debug) return [failed("I3", "the TD's attributes have DEBUG set", "debug"), null];
  if (collateral === null || collateral === undefined) return [unproven("I3", "no DCAP collateral is given for this quote"), null];
  const when = iso(atMs);
  let verdict: TdxVerdict;
  try {
    verdict = await verifyQuote(quote.raw, collateral, Math.floor(atMs / 1000));
  } catch (error) {
    if (error instanceof VerifierUnavailable) return [unproven("I3", `Intel DCAP could not judge the quote at ${when}: ${error.message}`), null];
    if (error instanceof TdxQuoteRejected) return [failed("I3", `Intel DCAP refuses the quote: ${error.message}`), null];
    throw error;
  }
  const status = verdict.status;
  if (!verdict.passed) {
    const failing = verdict.checks.filter((c) => !c.passed);
    const names = new Set(failing.map((c) => c.name));
    const code: Code = names.has("not_debug") ? "debug" : names.has("tcb_status") || names.has("advisories") ? "tcb" : "quote_invalid";
    return [failed("I3", `the TDX policy refuses the quote: ${failing.map((c) => `${c.name} (${c.detail})`).join("; ")}`, code), status];
  }
  const mismatch = dcapMismatch(verdict.td10, quote);
  if (mismatch !== null) return [failed("I3", `Intel DCAP's report differs from the quote's ${mismatch}`), status];
  return [
    passed("I3", `Intel DCAP verifies the TDX quote v${quote.version} over the collateral at ${when} (pinned Intel root); TCB status ${status}; DEBUG clear`),
    status,
  ];
}

// -------------------------------------------------------------------------------------- I6

export function checkMeasurement(quote: TdxQuote, measurements: MeasurementList | null): [Check, MeasurementRow | null] {
  if (measurements === null) return [unproven("I6", "no measurement list is given"), null];
  const row = matchRow(measurements, quote);
  if (row === null) {
    return [
      failed(
        "I6",
        `MRTD ${quote.mrtd.slice(0, 16)}... and RTMR0-3 match no row of the list (sha256 ${measurements.sha256.slice(0, 16)}..., ${measurements.rows.length} rows, ${measurements.source})`,
      ),
      null,
    ];
  }
  return [
    passed("I6", `MRTD and RTMR0-3 equal row '${row.name}' version '${row.version}' of the list (sha256 ${measurements.sha256.slice(0, 16)}..., ${measurements.source})`),
    row,
  ];
}

// ---------------------------------------------------------------------------------- I4, I5

export type Binding = (nonce: string, e2ePubkey: string) => Uint8Array;

export function checkKeyBinding(evidence: Evidence, row: MeasurementRow | null, nonce: string, e2ePubkey: string, binding: Binding): [Check, rd.Layout | null] {
  if (row === null) return [unproven("I4", "no measurement row matched (I6), so no report-data layout"), null];
  let n: Uint8Array;
  try {
    n = binding(nonce, e2ePubkey);
  } catch (error) {
    return [failed("I4", (error as Error).message), null];
  }
  const got = evidence.quote.reportData.subarray(0, 32);
  const form = rd.layout(row.version);
  if (form === rd.UNBOUND) {
    if (!equal(got, n)) {
      return [failed("I4", `REPORTDATA[0:32] ${toHex(got.subarray(0, 8))}... is not sha256(nonce + e2e_pubkey) ${toHex(n.subarray(0, 8))}... (row version ${row.version}, unbound layout)`), form];
    }
    return [passed("I4", `REPORTDATA[0:32] = sha256(nonce + e2e_pubkey) (row version ${row.version}, unbound layout)`), form];
  }
  if (evidence.workload === null) return [failed("I4", `row version ${row.version} binds a workload; the evidence has none`), form];
  if (evidence.gpuEvidenceRaw === null || evidence.nvswitchEvidenceRaw === null) {
    return [failed("I4", `row version ${row.version} binds the GPU and NVSwitch evidence texts; the evidence lacks one`), form];
  }
  const switches = nvswitchEntries(evidence.nvswitchEvidenceRaw);
  if (switches === null) return [failed("I4", "the NVSwitch evidence is not a JSON list"), form];
  if (row.nvswitchCount === null || BigInt(switches.length) !== BigInt(row.nvswitchCount)) {
    return [failed("I4", `the NVSwitch evidence has ${switches.length} entries; row '${row.name}' expects ${row.nvswitchCount === null ? "None" : row.nvswitchCount}`), form];
  }
  const expected = rd.boundValue(n, evidence.workload, evidence.gpuEvidenceRaw, evidence.nvswitchEvidenceRaw);
  if (!equal(got, expected)) {
    return [
      failed(
        "I4",
        `REPORTDATA[0:32] ${toHex(got.subarray(0, 8))}... is not the bound value ${toHex(expected.subarray(0, 8))}... over sha256(nonce + e2e_pubkey), the workload and the evidence (row version ${row.version})`,
      ),
      form,
    ];
  }
  return [
    passed("I4", `REPORTDATA[0:32] binds sha256(nonce + e2e_pubkey), the workload and the GPU and ${switches.length} NVSwitch evidence entries (row version ${row.version}, bound layout)`),
    form,
  ];
}

export async function checkResponder(evidence: Evidence, attested: AttestedBody | null, attestedError: string | null, nonce: string): Promise<Check> {
  let spki: Uint8Array;
  let rsa: boolean;
  try {
    const certificate = parseCertificate(evidence.certificate);
    spki = canonicalSpki(certificate);
    rsa = certificate.keyAlgorithm === OID.rsaEncryption;
  } catch (error) {
    if (error instanceof CertificateError) return failed("I5", `the evidence certificate's public key cannot be read: ${error.message.slice(0, 200)}`);
    throw error;
  }
  if (!equal(evidence.quote.reportData.subarray(32), sha256(spki))) {
    return failed("I5", "REPORTDATA[32:64] is not the sha256 of the certificate's public key");
  }
  if (evidence.signature === null || evidence.attestedBody === null) return failed("I5", "the evidence carries no key-possession signature (attested_body)");
  if (!rsa) return failed("I5", "the certificate's key is not RSA");
  let valid: boolean;
  try {
    valid = await verifyRsaPkcs1(spki, "SHA-256", evidence.attestedBody, evidence.signature);
  } catch {
    valid = false;
  }
  if (!valid) return failed("I5", "the signature over attested_body does not verify with the certificate");
  if (attested === null) return failed("I5", `the signed attested body is refused: ${attestedError}`);
  if (attested.nonce !== nonce) return failed("I5", `the signed attested body ${attested.nonce === null ? "names no nonce" : "names another nonce"}`);
  if (!equal(attested.quote, evidence.quote.raw)) return failed("I5", "the signed attested body carries another quote");
  if (!pyEquals(attested.gpuEvidence, evidence.gpuEvidence)) return failed("I5", "the signed attested body carries other GPU evidence");
  if (evidence.gpuEvidenceRaw !== null && attested.gpuText !== evidence.gpuEvidenceRaw) return failed("I5", "the signed GPU evidence text differs from gpu_evidence_raw");
  if (attested.nvswitchText !== evidence.nvswitchEvidenceRaw) return failed("I5", "the signed NVSwitch evidence text differs from nvswitch_evidence_raw");
  if (!workloadsEqual(attested.workload, evidence.workload)) return failed("I5", "the signed workload differs from the evidence's workload");
  return passed(
    "I5",
    "REPORTDATA[32:64] binds the certificate's RSA key, whose signature covers an attested " +
      `body naming the caller's nonce, with the same quote (as ${attested.quoteField}), GPU ` +
      `evidence (as ${attested.gpuField})` +
      (attested.workload !== null ? ", NVSwitch evidence and workload" : ""),
  );
}

// -------------------------------------------------------------------------------------- I7

function gpuReportsDecode(evidence: Evidence): boolean {
  for (const entry of evidence.gpuEvidence) {
    const report = entry.get("evidence");
    if (typeof report !== "string") return false;
    try {
      b64decodeValidate(report);
    } catch {
      return false;
    }
  }
  return true;
}

export async function checkGpu(
  evidence: Evidence,
  row: MeasurementRow | null,
  challenge: Uint8Array | null,
  answer: GpuAnswer | null,
  policy?: Policy,
): Promise<[Check, GpuVerdict | null]> {
  const count = evidence.gpuEvidence.length;
  if (row === null) return [unproven("I7", "no measurement row matched (I6), so no GPU rule to apply"), null];
  if (challenge === null) return [failed("I7", "no key binding to challenge the GPUs with"), null];
  if (count === 0) return [failed("I7", "the evidence carries no GPU: an inference instance runs on GPUs"), null];
  if (BigInt(count) > BigInt(row.gpuCount)) return [failed("I7", `the evidence has ${count} GPUs; row '${row.name}' has ${row.gpuCount}`), null];
  const expected = new Set(row.expectedGpus.map((g) => g.toLowerCase()));
  for (let index = 0; index < count; index++) {
    const architecture = evidence.gpuEvidence[index]!.get("arch");
    if (typeof architecture !== "string") return [failed("I7", `GPU ${index} names no architecture`), null];
    const upper = architecture.toUpperCase();
    const family = Object.hasOwn(ARCHITECTURE_GPUS, upper) ? ARCHITECTURE_GPUS[upper]! : undefined;
    if (family === undefined) {
      return [failed("I7", `GPU ${index}'s architecture ${JSON.stringify(architecture.slice(0, 40))} has no GPU rule (HOPPER: ppcie-per-gpu, BLACKWELL: nvle)`), null];
    }
    if (![...family].some((g) => expected.has(g))) {
      return [failed("I7", `GPU ${index} is ${JSON.stringify(architecture.slice(0, 40))}, none of the GPU types ${JSON.stringify([...expected].sort())} of row '${row.name}'`), null];
    }
  }
  const archs = evidence.gpuEvidence.map((e) => e.get("arch") ?? null);
  if (!archs.every((a) => pyEquals(a, archs[0]!))) return [failed("I7", "the GPU entries name more than one architecture"), null];
  const hopper = String(archs[0]).toUpperCase() === "HOPPER";
  const single = BigInt(row.gpuCount) === 1n;
  if (hopper && !single && BigInt(row.gpuCount) !== BigInt(HOPPER_FABRIC_GPUS)) {
    // Hopper passes only as a whole Protected-PCIe board or as the one GPU of a row of one: refused
    // here, so NVIDIA is never asked about GPUs that cannot pass.
    return [failed("I7", `row '${row.name}' has ${row.gpuCount} Hopper GPUs; Hopper passes only as a whole Protected-PCIe board of ${HOPPER_FABRIC_GPUS}, or as one GPU on a row of one`), null];
  }
  if (hopper && single) {
    const switches = nvswitchEntries(evidence.nvswitchEvidenceRaw);
    if ((row.nvswitchCount !== null && BigInt(row.nvswitchCount) !== 0n) || (evidence.nvswitchEvidenceRaw !== null && switches?.length !== 0)) {
      return [failed("I7", "one Hopper GPU comes without NVSwitches"), null];
    }
  }
  if (!gpuReportsDecode(evidence)) return [failed("I7", "a GPU entry carries no base64 report"), null];
  let wrongModel: string | null = null;
  let unknown: string | null = null;
  try {
    wrongModel = gpuModelRefusal(evidence.gpuEvidence, row.expectedGpus);
  } catch (error) {
    if (!(error instanceof UnknownLayout)) throw error;
    unknown = error.message;
  }
  if (wrongModel !== null) return [failed("I7", wrongModel), null];
  const wrongNonce = reportNonceRefusal(evidence.gpuEvidence, toHex(challenge));
  if (wrongNonce !== null) return [failed("I7", wrongNonce), null];
  if (unknown !== null) return [unproven("I7", unknown), null];
  if (answer === null) return [unproven("I7", `${count} GPUs and no NVIDIA answer for them`), null];
  const verdict = await appraise(evidence.gpuEvidence, toHex(challenge), answer, row.gpuCount, policy);
  const said = `GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set: ${verdict.detail.slice(0, 900)}`;
  if (verdict.result === "pass") return [passed("I7", `${count} GPUs (row '${row.name}' has ${row.gpuCount}); ${said}`), verdict];
  if (verdict.result === "fail") return [failed("I7", said), verdict];
  // No verdict because the local clock is behind NVIDIA's: code ``clock``, so a page can ask its
  // user to set the clock rather than report an attestation failure.
  return [{ ...unproven("I7", said), code: verdict.clockBehind ? "clock" : null }, verdict];
}

// -------------------------------------------------------------------------------------- P8

export function checkWorkload(
  evidence: Evidence,
  layout: rd.Layout | null,
  args: { chuteId: string; configId: string | null; version: string | null; imageDigests: ImageDigests | null; requireBinding: boolean },
): Check {
  if (layout === null) return unproven("P8", "no measurement row matched (I6), so no report-data layout");
  if (layout === rd.UNBOUND) {
    if (args.requireBinding) return failed("P8", "the quote's VM image binds no workload (before 1.6.0)");
    return { id: "P8", result: NOT_APPLICABLE, detail: "the quote's VM image binds no workload (before 1.6.0): chute, launch config and image are not attested", code: null };
  }
  const workload = evidence.workload;
  if (workload === null) return failed("P8", "a bound quote's evidence carries no workload");
  if (workload.chuteId !== args.chuteId) return failed("P8", `the attested workload names chute ${JSON.stringify(workload.chuteId.slice(0, 64))}, not ${args.chuteId}`);
  if (args.configId === null) return unproven("P8", "no listed config_id to compare the attested launch config with");
  if (workload.configId !== args.configId) {
    return failed("P8", `the attested workload names launch config ${JSON.stringify(workload.configId.slice(0, 64))}, not the listed ${JSON.stringify(args.configId.slice(0, 64))}`);
  }
  let pinned = "";
  if (args.imageDigests !== null) {
    if (args.version === null) return unproven("P8", "no listed version to look the image digest up by");
    const listed = imageDigest(args.imageDigests, args.chuteId, args.version);
    if (listed === null) return unproven("P8", `the image digest list has no digest for chute ${args.chuteId} version ${args.version.slice(0, 64)}`);
    if (listed !== workload.imageDigest) {
      return failed("P8", `the attested image ${workload.imageDigest.slice(0, 23)}... is not the listed ${listed.slice(0, 23)}... for version ${args.version.slice(0, 64)}`);
    }
    pinned = `, the digest listed for version ${args.version.slice(0, 64)}`;
  }
  return passed("P8", `the attested workload names chute ${args.chuteId}, launch config ${args.configId.slice(0, 64)} and image ${workload.imageDigest.slice(0, 23)}...${pinned}`);
}

// ----------------------------------------------------------------------------- the verdict

export interface InferenceVerdict {
  chuteId: string;
  instanceId: string;
  verdict: "pass" | "fail" | "unavailable";
  code: Code;
  checks: Record<CheckId, Check>;
  /** Unix milliseconds. */
  verifiedAt: number;
  validUntil: number;
  quoteSha256: string | null;
  evidenceSha256: string | null;
  tcbStatus: string | null;
  measurement: ReturnType<typeof rowIdentity> | null;
  measurementList: ReturnType<typeof listRecord> | null;
  layout: rd.Layout | null;
  workload: ReturnType<typeof workloadRecord> | null;
  gpu: GpuVerdict | null;
  detail: string;
  /** Whether an image-digest list pinned the workload's image (P8). */
  imageDigestPinned: boolean;
}

/** ``InferenceVerdict.record()``: the JSON-ready record, as the Python reference writes it. */
export function verdictRecord(v: InferenceVerdict): Record<string, unknown> {
  return {
    profile: PROFILE,
    chute_id: v.chuteId,
    instance_id: v.instanceId,
    verdict: v.verdict,
    code: v.code,
    checks: Object.fromEntries(CHECKS.map((id) => [id, v.checks[id].result])),
    verified_at: iso(v.verifiedAt),
    valid_until: iso(v.validUntil),
    quote_sha256: v.quoteSha256,
    evidence_sha256: v.evidenceSha256,
    tcb_status: v.tcbStatus,
    measurement: v.measurement,
    measurement_list: v.measurementList,
    layout: v.layout,
    workload: v.workload,
    gpu: v.gpu === null ? null : gpuRecord(v.gpu),
    gpu_mode: v.gpu?.mode ?? null,
    gpu_attested: verdictGpuAttested(v),
    attested_workload: verdictAttestedWorkload(v),
    detail: v.detail,
  };
}

/** ``InferenceVerdict.attested_workload``: the workload the TD attested (the quote binds it, I4,
 * and the attestation service signed it, I5) for a passed verdict of a bound layout; null for any
 * other verdict and for an unbound layout. Never a value of the listing or the API. */
export function verdictAttestedWorkload(v: InferenceVerdict): { chute_id: string; config_id: string; image_digest: string } | null {
  if (v.verdict !== "pass" || v.layout !== rd.BOUND || v.workload === null) return null;
  return { chute_id: v.workload.chute_id, config_id: v.workload.config_id, image_digest: v.workload.image_digest };
}

/** ``InferenceVerdict.gpu_attested``: what a passed I7 attests; null when I7 did not pass. */
export function verdictGpuAttested(v: InferenceVerdict): ReturnType<typeof gpuAttested> {
  if (v.checks.I7.result !== PASS || v.gpu === null) return null;
  return gpuAttested(v.gpu);
}

/** ``NVIDIA_PRECONDITION``: the checks that pass before NVIDIA is asked. */
export const NVIDIA_PRECONDITION: CheckId[] = ["I1", "I2", "I3", "I4", "I5", "I6"];

/**
 * ``nvidia_may_be_asked``: whether NVIDIA may now be asked about the instance's GPUs, given the
 * verdict computed without an answer. I1-I6 pass (the GPU evidence is what a verified TD signed,
 * under the key binding) and I7 is unproven only for want of an answer.
 */
export function nvidiaMayBeAsked(v: InferenceVerdict): boolean {
  return NVIDIA_PRECONDITION.every((id) => v.checks[id].result === PASS) && v.checks.I7.result === UNPROVEN && v.gpu === null;
}

function decide(checks: Record<CheckId, Check>): [InferenceVerdict["verdict"], string, Code] {
  const failing = CHECKS.map((id) => checks[id]).filter((c) => c.result === FAIL);
  const open = CHECKS.map((id) => checks[id]).filter((c) => c.result === UNPROVEN);
  let named: Check[];
  let verdict: InferenceVerdict["verdict"];
  let code: Code;
  if (failing.length) {
    [verdict, named, code] = ["fail", failing, failing[0]!.code ?? FAIL_CODES[failing[0]!.id]];
  } else if (open.length) {
    [verdict, named, code] = ["unavailable", open, open.every((c) => c.code === "clock") ? "clock" : "unavailable"];
  } else {
    const skipped = CHECKS.filter((id) => checks[id].result === NOT_APPLICABLE);
    let text = CHECKS.filter((id) => !skipped.includes(id)).join(", ") + " pass";
    if (skipped.length) text += "; " + skipped.map((id) => `${id} not applicable (${checks[id].detail})`).join(", ");
    return ["pass", text, "ok"];
  }
  return [verdict, named.map((c) => `${c.id}: ${c.detail}`).join("; ").slice(0, MAX_DETAIL), code];
}

export interface VerifyInferenceArgs {
  nonce: string;
  chuteId: string;
  instanceId: string;
  e2ePubkey: string;
  configId?: string | null;
  version?: string | null;
  measurements: MeasurementList | null;
  collateral: unknown;
  gpu: GpuAnswer | null;
  /** The evidence instant, Unix milliseconds (Intel's checks run at it). */
  at: number;
  /** The verdict time, Unix milliseconds (default ``at``). */
  now?: number;
  requestedNonce?: string;
  /** For an entry of a chute-wide answer: the chute that answer was asked for. */
  chuteIdAsked?: string | null;
  imageDigests?: ImageDigests | null;
  requireWorkloadBinding?: boolean;
  maxAge?: number;
  checkGpus?: boolean;
  verifyQuote?: QuoteVerifier;
  gpuPolicy?: Policy;
}

/**
 * Every check for one listed instance (``verify_inference_instance``). ``evidence`` is the
 * per-instance answer's exact bytes, or an ``Evidence`` entry of a chute-wide answer (with
 * ``chuteIdAsked``).
 */
export function verifyInferenceInstance(evidence: Uint8Array | Evidence, args: VerifyInferenceArgs): Promise<InferenceVerdict> {
  return verifyWithBinding(evidence, args, keyBinding);
}

/**
 * ``verifyInferenceInstance`` with the key binding ``binding`` in place of ``common.keyBinding``,
 * for the recorded cases whose listed key was not recorded (the Python tests patch
 * ``checks.key_binding`` the same way). Not part of the package's exports.
 */
export async function verifyWithBinding(
  evidence: Uint8Array | Evidence,
  args: VerifyInferenceArgs,
  binding: Binding,
): Promise<InferenceVerdict> {
  if (!Number.isFinite(args.at)) throw new Error("the evidence instant must be a time");
  const now = args.now ?? args.at;
  const maxAge = args.maxAge ?? DEFAULT_MAX_AGE;
  if (!Number.isInteger(maxAge) || maxAge < 1) throw new Error("max_age is a positive number of seconds");
  const chuteIdAsked = args.chuteIdAsked ?? null;
  if (evidence instanceof Uint8Array) {
    if (chuteIdAsked !== null) throw new Error("chuteIdAsked is for an entry of a chute-wide answer");
  } else if (chuteIdAsked === null) {
    throw new Error("an entry of a chute-wide answer needs chuteIdAsked (I1)");
  }
  const checks = {} as Record<CheckId, Check>;
  let parsed: Evidence | null;
  let refused = "";
  if (evidence instanceof Uint8Array) {
    try {
      parsed = parseEvidence(evidence);
    } catch (error) {
      if (!(error instanceof InferenceEvidenceError)) throw error;
      parsed = null;
      refused = `the evidence document is refused: ${error.message}`;
    }
  } else {
    parsed = evidence;
  }
  checks.I1 = checkListing({ chuteId: args.chuteId, instanceId: args.instanceId, e2ePubkey: args.e2ePubkey, evidence: parsed, chuteIdAsked });
  const base = {
    chuteId: args.chuteId,
    instanceId: args.instanceId,
    verifiedAt: now,
    imageDigestPinned: false,
  };
  if (parsed === null) {
    for (const id of CHECKS.slice(1)) checks[id] = failed(id, refused, "quote_invalid");
    const [verdict, detail, code] = decide(checks);
    return {
      ...base,
      verdict,
      code,
      checks,
      validUntil: now,
      quoteSha256: null,
      evidenceSha256: null,
      tcbStatus: null,
      measurement: null,
      measurementList: null,
      layout: null,
      workload: null,
      gpu: null,
      detail,
    };
  }
  let attested: AttestedBody | null = null;
  let attestedError: string | null = null;
  if (parsed.attestedBody !== null) {
    try {
      attested = parseAttestedBody(parsed.attestedBody);
    } catch (error) {
      if (!(error instanceof InferenceEvidenceError)) throw error;
      attestedError = error.message;
    }
  }
  checks.I2 = checkNonce(args.requestedNonce ?? args.nonce, args.nonce);
  const verifyQuote = args.verifyQuote ?? offlineQuoteVerifier();
  let tcbStatus: string | null;
  [checks.I3, tcbStatus] = await checkHardware(parsed.quote, args.collateral, args.at, verifyQuote);
  let row: MeasurementRow | null;
  [checks.I6, row] = checkMeasurement(parsed.quote, args.measurements);
  let layout: rd.Layout | null;
  [checks.I4, layout] = checkKeyBinding(parsed, row, args.nonce, args.e2ePubkey, binding);
  checks.I5 = await checkResponder(parsed, attested, attestedError, args.nonce);
  let challenge: Uint8Array | null;
  try {
    challenge = binding(args.nonce, args.e2ePubkey);
  } catch {
    challenge = null;
  }
  let gpuVerdict: GpuVerdict | null = null;
  if (args.checkGpus ?? true) {
    [checks.I7, gpuVerdict] = await checkGpu(parsed, row, challenge, args.gpu, args.gpuPolicy);
  } else {
    checks.I7 = { id: "I7", result: NOT_APPLICABLE, detail: "GPU attestation is turned off by the caller", code: null };
  }
  checks.P8 = checkWorkload(parsed, layout, {
    chuteId: args.chuteId,
    configId: args.configId ?? null,
    version: args.version ?? null,
    imageDigests: args.imageDigests ?? null,
    requireBinding: args.requireWorkloadBinding ?? false,
  });
  let [verdict, detail, code] = decide(checks);
  let validUntil = now;
  if (verdict === "pass") {
    const limits = [now + maxAge * 1000, ...collateralNextUpdates(args.collateral)];
    if (args.gpu !== null && gpuVerdict !== null && gpuVerdict.result === "pass") {
      const expiry = tokenExpiry(args.gpu.body);
      if (expiry !== null) limits.push(expiry * 1000);
    }
    validUntil = Math.min(...limits);
    const shared = gpuVerdict === null ? null : gpuVerdictSharedVm(gpuVerdict);
    if (shared !== null) detail = `${detail}; I7 ${gpuVerdict!.mode}, ${shared} (SPT)`;
  }
  return {
    ...base,
    verdict,
    code,
    checks,
    validUntil,
    quoteSha256: parsed.quote.sha256,
    evidenceSha256: parsed.sha256,
    tcbStatus,
    measurement: row === null ? null : rowIdentity(row),
    measurementList: args.measurements === null ? null : listRecord(args.measurements),
    layout,
    workload: parsed.workload !== null && layout === rd.BOUND ? workloadRecord(parsed.workload) : null,
    gpu: gpuVerdict,
    detail,
    imageDigestPinned: verdict === "pass" && layout === rd.BOUND && (args.imageDigests ?? null) !== null,
  };
}

