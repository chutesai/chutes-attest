// verifyInstance: the browser's answer to "may I encrypt to this listed key?", with the codes of
// chutes-attest's ``e2e-verifier`` (chutes_attest/e2e_verifier.py ``InferenceProfile``).

import { sha256Hex } from "./sha256.js";
import { utf8Encode } from "./bytes.js";
import {
  CHECKS,
  PROFILE,
  nvidiaMayBeAsked,
  verdictAttestedWorkload,
  verdictGpuAttested,
  verdictRecord,
  verifyInferenceInstance,
  offlineQuoteVerifier,
  type Check,
  type CheckId,
  type Code,
  type InferenceVerdict,
} from "./checks.js";
import { chuteEntry, chuteEntryStatus, parseChuteEvidence, type ChuteEvidence } from "./chuteEvidence.js";
import { InferenceEvidenceError, keyBinding } from "./common.js";
import { parseEvidence, type Evidence } from "./evidence.js";
import { request, FetchFailed, type Fetcher } from "./fetcher.js";
import { isObject, parse, parseBytes, type JsonValue } from "./json.js";
import { b64decodeLenient } from "./b64.js";
import { dcapCollateralPlan } from "./dcap/dcap.js";
import { parseImageDigests, parseMeasurements, type ImageDigests, type MeasurementList } from "./measurements.js";
import {
  gpuRecord,
  gpuRequest,
  gpuScopeText,
  gpuVerdictSharedVm,
  MAX_ANSWER_BYTES,
  MAX_KEYS_BYTES,
  NRAS_ATTEST_URL,
  NRAS_JWKS_URL,
  parseGpuKeys,
  type GpuAnswer,
  type GpuKeys,
} from "./nras/nras.js";
import { BOUND } from "./reportData.js";
import { CollateralUnavailable, fetchCollateral, INTEL_PCS_URL } from "./tdx/collateral.js";
import { collateralNextUpdates } from "./tdx/verify.js";

export const API_VERSION = "chutes.e2e-verifier.v1";
export const DEFAULT_TIMEOUT_MS = 30_000;
const COLLATERAL_TTL_MS = 3_600_000;
const JWKS_TTL_MS = 300_000;

/** ``strong``: VM image 1.6.0 or later, the key bound with the workload (chute, launch config,
 * image digest pinned to the listed version's). ``vm``: the key is bound to an attested VM
 * (before 1.6.0, or a bound quote checked without an image-digest list). */
export type Level = "strong" | "vm";

export interface InstanceEvidence {
  chuteId: string;
  instanceId: string;
  /** The listing's ``config_id`` (needed to admit a bound instance). */
  configId?: string | null;
  /** The listing's ``version`` (needed to pin the image digest). */
  version?: string | null;
  /** The per-instance answer's bytes (``GET /instances/{id}/evidence?nonce=``). Used when
   * ``chuteEvidence`` is not given or has no entry for the instance; it must have been fetched with
   * ``options.nonce``, and ``fetchedAt`` dates it. */
  document?: Uint8Array;
  /** Or the chute-wide answer (``GET /chutes/{id}/evidence?nonce=``), its bytes or parsed. */
  chuteEvidence?: Uint8Array | ChuteEvidence;
  /** When the evidence was fetched; the verdict is dated, and expires, from it (at most
   * ``maxAge`` later). Default, and at most: now. */
  fetchedAt?: Date | number;
}

export interface VerifyOptions {
  /** The nonce the evidence was requested with (64 lower-case hex). */
  nonce: string;
  /** The instance's listed ML-KEM-768 key, exactly as listed (base64). */
  e2ePubkey: string;
  /** The TDX measurement list: the bytes of ``GET /servers/tdx/measurements`` or a parsed list. */
  measurements: Uint8Array | MeasurementList;
  /** The image-digest list (``GET /chutes/image_digests``): pins a bound instance's image. */
  imageDigests?: Uint8Array | ImageDigests | null;
  /** Every network request goes through it: Intel's collateral and NVIDIA's attestation. */
  fetcher: Fetcher;
  /** The time Intel's and NVIDIA's answers are judged at. Default: now. */
  now?: Date | number;
  /** Intel's PCS or a PCCS (default ``https://api.trustedservices.intel.com``). */
  pccsUrl?: string;
  nrasAttestUrl?: string;
  nrasJwksUrl?: string;
  /** ``off`` skips the GPU check and says so in every answer. */
  gpu?: "nras" | "off";
  /** Refuse instances whose quote binds no workload (before VM image 1.6.0). */
  requireWorkloadBinding?: boolean;
  /** Seconds a pass stays valid at most (default 900). */
  maxAge?: number;
  allowAdvisories?: boolean;
  acceptedAdvisoryIds?: string[];
  /** Raise the floor of the collateral's ``tcbEvaluationDataNumber`` (default and minimum 19). */
  minTcbEvaluationDataNumber?: number;
  timeoutMs?: number;
  cache?: VerifierCache;
  signal?: AbortSignal;
}

export interface CheckOutcome {
  result: Check["result"];
  detail: string;
  code: Code | null;
}

export interface InstanceResult {
  verified: boolean;
  level: Level | null;
  code: Code;
  reason: string;
  validUntil: Date | null;
  details: {
    api: string;
    profile: string;
    verifiedAt: Date | null;
    layout: "bound" | "unbound" | null;
    measurement: { name: string; version: string } | null;
    gpuMode: string | null;
    /** What NVIDIA's verdict covers on a pass: ``attested`` GPUs of the matched row's ``of`` (1 of
     * 8 for a pod on one GPU of a shared VM), under the rule ``mode`` (null otherwise). */
    gpu: ReturnType<typeof verdictGpuAttested>;
    /** What the GPU check did not cover (NVIDIA's scope for the rule applied). */
    gpuScope: string | null;
    sharedVm: string | null;
    /** The workload the TD attested on a pass of a quote that binds it (VM image 1.6.0 and later):
     * only values the quote binds and the attestation service signed; null otherwise. */
    workload: { image_digest: string; chute_id: string; config_id: string } | null;
    imageDigestPinned: boolean;
    tcbStatus: string | null;
    checks: Record<CheckId, CheckOutcome> | null;
    /** The verdict record (chutes-attest's ``InferenceVerdict.record()``). */
    record: Record<string, unknown> | null;
  };
}

/** Shared fetches across verifications: collateral per PCK chain, NVIDIA's key set. */
export interface VerifierCache {
  collateral: Map<string, { value: string; expires: number }>;
  jwks: { value: GpuKeys; expires: number } | null;
}

export function createVerifierCache(): VerifierCache {
  return { collateral: new Map(), jwks: null };
}

const ms = (value: Date | number | undefined, fallback: number): number =>
  value === undefined ? fallback : value instanceof Date ? value.getTime() : value;

function refusal(code: Code, reason: string, gpuOff: boolean): InstanceResult {
  return {
    verified: false,
    level: null,
    code,
    reason: reason.slice(0, 2000),
    validUntil: null,
    details: {
      api: API_VERSION,
      profile: PROFILE,
      verifiedAt: null,
      layout: null,
      measurement: null,
      gpuMode: gpuOff ? "off" : null,
      gpu: null,
      gpuScope: null,
      sharedVm: null,
      workload: null,
      imageDigestPinned: false,
      tcbStatus: null,
      checks: null,
      record: null,
    },
  };
}

/** The answer for a verdict (``InferenceProfile._verify``'s ``Answer``). */
export function answerFor(verdict: InferenceVerdict, gpuOff: boolean): InstanceResult {
  const verified = verdict.verdict === "pass";
  const strong = verified && verdict.layout === BOUND && verdict.imageDigestPinned;
  return {
    verified,
    level: verified ? (strong ? "strong" : "vm") : null,
    code: verdict.code,
    reason: verdict.detail.slice(0, 2000),
    validUntil: verified ? new Date(verdict.validUntil) : null,
    details: {
      api: API_VERSION,
      profile: PROFILE,
      verifiedAt: new Date(verdict.verifiedAt),
      layout: verdict.layout,
      measurement: verdict.measurement === null ? null : { name: verdict.measurement.name, version: verdict.measurement.version },
      gpuMode: gpuOff ? "off" : (verdict.gpu?.mode ?? null),
      gpu: verified ? verdictGpuAttested(verdict) : null,
      gpuScope: verdict.gpu === null ? null : gpuScopeText(verdict.gpu),
      sharedVm: verdict.gpu === null ? null : gpuVerdictSharedVm(verdict.gpu),
      workload: verdictAttestedWorkload(verdict),
      imageDigestPinned: verdict.imageDigestPinned,
      tcbStatus: verdict.tcbStatus,
      checks: Object.fromEntries(CHECKS.map((id) => [id, { result: verdict.checks[id].result, detail: verdict.checks[id].detail, code: verdict.checks[id].code }])) as Record<
        CheckId,
        CheckOutcome
      >,
      record: verdictRecord(verdict),
    },
  };
}

/** No decision: an input or a service the verification needs is missing. */
export class Unavailable extends Error {}

function kidsOf(answer: Uint8Array): Set<string> | null {
  try {
    const value = parse(new TextDecoder("utf-8", { fatal: true }).decode(answer));
    if (!Array.isArray(value) || !Array.isArray(value[0]) || !isObject(value[1])) return null;
    const tokens = [value[0][1], ...value[1].values()];
    const kids = new Set<string>();
    for (const token of tokens) {
      if (typeof token !== "string") return null;
      const head = token.split(".")[0]!;
      const header = parseBytes(b64decodeLenient(head.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (head.length % 4)) % 4)));
      const kid = isObject(header) ? header.get("kid") : undefined;
      if (typeof kid !== "string") return null;
      kids.add(kid);
    }
    return kids;
  } catch {
    return null;
  }
}

async function nvidiaAnswer(
  entries: JsonValue[],
  challengeHex: string,
  options: VerifyOptions,
  cache: VerifierCache,
  nowMs: number,
  startedAt: number,
): Promise<GpuAnswer> {
  let body: Uint8Array;
  try {
    body = gpuRequest(entries, challengeHex);
  } catch {
    return { request: new Uint8Array(0), status: null, body: new Uint8Array(0), answeredAt: 0, keys: null, error: "the GPU evidence is refused" };
  }
  let status: number;
  let answer: Uint8Array;
  try {
    const got = await request(
      options.fetcher,
      options.nrasAttestUrl ?? NRAS_ATTEST_URL,
      { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: options.signal },
      MAX_ANSWER_BYTES,
    );
    status = got.status;
    answer = got.body;
  } catch (error) {
    return { request: body, status: null, body: new Uint8Array(0), answeredAt: 0, keys: null, error: (error as Error).message };
  }
  // The answer is judged at the time it arrived: the verification's time (``options.now``, default
  // the clock at the start) plus the time spent since.
  const answeredAt = Math.floor((nowMs + (Date.now() - startedAt)) / 1000);
  let keys: GpuKeys | null = null;
  if (status === 200) {
    const kids = kidsOf(answer) ?? new Set<string>();
    const cached = cache.jwks !== null && Date.now() < cache.jwks.expires ? cache.jwks.value : null;
    const cachedKids = new Set(cached === null ? [] : (cached.document.get("keys") as JsonValue[]).map((k) => (isObject(k) ? k.get("kid") : null)));
    if (cached !== null && [...kids].every((k) => cachedKids.has(k))) {
      keys = cached;
    } else {
      keys = cached;
      try {
        const got = await request(options.fetcher, options.nrasJwksUrl ?? NRAS_JWKS_URL, { method: "GET", signal: options.signal }, MAX_KEYS_BYTES);
        if (got.status === 200) {
          keys = parseGpuKeys(got.body);
          cache.jwks = { value: keys, expires: Date.now() + JWKS_TTL_MS };
        }
      } catch (error) {
        if (!(error instanceof FetchFailed || error instanceof InferenceEvidenceError)) throw error;
      }
    }
  }
  return { request: body, status, body: answer, answeredAt, keys };
}

/** The quote's DCAP collateral through the fetcher, kept in ``cache`` per PCK chain up to the
 * collateral's next update (at most an hour). Throws ``Unavailable`` when it cannot be fetched. */
export async function collateralFor(
  raw: Uint8Array,
  options: Pick<VerifyOptions, "fetcher" | "pccsUrl" | "signal">,
  cache: VerifierCache,
): Promise<string> {
  let key: string | null = null;
  try {
    const plan = await dcapCollateralPlan(raw);
    if (!("error" in plan)) key = sha256Hex(utf8Encode(plan.pckCertificateChain.replace(/\u0000+$/, ""), true));
  } catch {
    key = null;
  }
  const now = Date.now();
  if (key !== null) {
    const hit = cache.collateral.get(key);
    if (hit !== undefined && now < hit.expires) return hit.value;
  }
  let fetched: { collateralJson: string };
  try {
    fetched = await fetchCollateral(raw, { fetcher: options.fetcher, pccsUrl: options.pccsUrl ?? INTEL_PCS_URL, signal: options.signal });
  } catch (error) {
    if (error instanceof CollateralUnavailable) throw new Unavailable(error.message);
    throw error;
  }
  if (key !== null) {
    const updates = collateralNextUpdates(fetched.collateralJson);
    const lifetime = updates.length ? Math.max(0, Math.min(COLLATERAL_TTL_MS, Math.min(...updates) - now)) : COLLATERAL_TTL_MS;
    cache.collateral.set(key, { value: fetched.collateralJson, expires: now + lifetime });
  }
  return fetched.collateralJson;
}

async function run(evidence: InstanceEvidence, options: VerifyOptions): Promise<InstanceResult> {
  const gpuOff = options.gpu === "off";
  const cache = options.cache ?? createVerifierCache();
  const startedAt = Date.now();
  const nowMs = ms(options.now, startedAt);
  const measurements = options.measurements instanceof Uint8Array ? parseMeasurements(options.measurements, "live") : options.measurements;
  const digests =
    options.imageDigests === undefined || options.imageDigests === null
      ? null
      : options.imageDigests instanceof Uint8Array
        ? parseImageDigests(options.imageDigests)
        : options.imageDigests;
  let input: Uint8Array | Evidence | null = null;
  let asked: string | null = null;
  if (evidence.chuteEvidence !== undefined) {
    const answer =
      evidence.chuteEvidence instanceof Uint8Array ? parseChuteEvidence(evidence.chuteEvidence, evidence.chuteId) : evidence.chuteEvidence;
    const status = chuteEntryStatus(answer, evidence.instanceId);
    if (status === "failed" || status === "excluded") {
      throw new Unavailable(`the chute's evidence names the instance as ${status} (the API could not collect its evidence, or left it out)`);
    }
    if (status === "entry") {
      input = chuteEntry(answer, evidence.instanceId)!;
      asked = answer.chuteId;
    } else if (evidence.document === undefined) {
      throw new Unavailable("the chute's evidence has no entry for the instance, and its own evidence (document) is not given");
    }
  }
  if (input === null) {
    if (evidence.document === undefined) throw new Unavailable("no evidence is given (document or chuteEvidence)");
    input = evidence.document;
  }
  // The verdict is dated, and expires, from the evidence's fetch time, never later than now.
  if (!Number.isFinite(nowMs) || !Number.isFinite(ms(evidence.fetchedAt, nowMs))) throw new Unavailable("now and fetchedAt must be times");
  const fetchedAt = Math.min(ms(evidence.fetchedAt, nowMs), nowMs);
  let parsed: Evidence | null;
  try {
    parsed = input instanceof Uint8Array ? parseEvidence(input) : input;
  } catch (error) {
    if (!(error instanceof InferenceEvidenceError)) throw error;
    parsed = null;
  }
  const collateral = parsed === null ? null : await collateralFor(parsed.quote.raw, options, cache);
  const verify = (gpu: GpuAnswer | null): Promise<InferenceVerdict> => verifyInferenceInstance(input!, {
    nonce: options.nonce,
    chuteId: evidence.chuteId,
    instanceId: evidence.instanceId,
    e2ePubkey: options.e2ePubkey,
    configId: evidence.configId ?? null,
    version: evidence.version ?? null,
    measurements,
    collateral,
    gpu,
    at: nowMs,
    now: fetchedAt,
    chuteIdAsked: asked,
    imageDigests: digests,
    requireWorkloadBinding: options.requireWorkloadBinding ?? false,
    maxAge: options.maxAge,
    checkGpus: !gpuOff,
    verifyQuote: offlineQuoteVerifier({
      allowAdvisories: options.allowAdvisories,
      acceptedAdvisoryIds: options.acceptedAdvisoryIds,
      minTcbEvaluationDataNumber: options.minTcbEvaluationDataNumber,
    }),
  });
  // Every other check first; NVIDIA (through the fetcher) is asked only about the GPU evidence a
  // verified TD signed (``nvidiaMayBeAsked``), then the verdict is computed with its answer.
  let verdict = await verify(null);
  if (!gpuOff && parsed !== null && nvidiaMayBeAsked(verdict)) {
    const challenge = Array.from(keyBinding(options.nonce, options.e2ePubkey), (b) => b.toString(16).padStart(2, "0")).join("");
    verdict = await verify(await nvidiaAnswer(parsed.gpuEvidence, challenge, options, cache, nowMs, startedAt));
  }
  if (verdict.verdict === "pass" && verdict.validUntil <= nowMs) {
    return refusal("unavailable", `the evidence fetched at ${new Date(fetchedAt).toISOString()} is past its validity (maxAge, collateral or NVIDIA's token)`, gpuOff);
  }
  return answerFor(verdict, gpuOff);
}

/**
 * Whether ``options.e2ePubkey``, listed for ``evidence.instanceId`` of ``evidence.chuteId``, is
 * attested: chutes-attest's inference-evidence profile (I1-I7, P8) over the instance's evidence,
 * with Intel's collateral and NVIDIA's verdict fetched through ``options.fetcher``. Encrypt to
 * the key only when ``verified`` is true, and only until ``validUntil``. Never throws for what the
 * evidence or the services supply: every outcome is an answer, and only ``ok`` admits.
 */
export async function verifyInstance(evidence: InstanceEvidence, options: VerifyOptions): Promise<InstanceResult> {
  const gpuOff = options.gpu === "off";
  if (typeof options.fetcher !== "function") return refusal("unavailable", "no fetcher is given", gpuOff);
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const outer = options.signal;
  const forward = () => controller.abort();
  if (outer?.aborted) controller.abort();
  outer?.addEventListener("abort", forward);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<InstanceResult>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(refusal("timeout", `no answer within ${timeout / 1000} s`, gpuOff));
    }, timeout);
  });
  try {
    return await Promise.race([
      run(evidence, { ...options, signal: controller.signal }).catch((error: unknown) => {
        if (error instanceof Unavailable || error instanceof InferenceEvidenceError) return refusal("unavailable", error.message, gpuOff);
        return refusal("unavailable", `could not verify: ${(error as Error)?.name ?? "error"}`, gpuOff);
      }),
      deadline,
    ]);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener("abort", forward);
  }
}
