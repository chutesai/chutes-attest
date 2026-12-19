// An inference instance's evidence document and its signed attested body
// (chutes_attest/inference_evidence/evidence.py).

import { b64decodeStrict, INSTANCE_ID, InferenceEvidenceError, loadJson } from "./common.js";
import { fromHex, hasLoneSurrogate, toHex, utf8Encode } from "./bytes.js";
import { get, isList, isObject, parse, pyEquals, type JsonObject, type JsonValue } from "./json.js";
import { sha256Hex } from "./sha256.js";

export const MAX_EVIDENCE_BYTES = 8 * 1024 * 1024;
export const MAX_ATTESTED_BODY_BYTES = 8 * 1024 * 1024;
export const MAX_GPUS = 64;
export const MAX_WORKLOAD_ID = 128;
const TDX_TEE_TYPE = 0x81;
const ATTESTED_QUOTE_FIELDS = ["tdx_quote", "quote"] as const;
const ATTESTED_GPU_FIELDS = ["nvtrust_evidence", "gpu_evidence"] as const;
export const IMAGE_DIGEST = /^sha256:([0-9a-f]{64})$/;
const HEADER = 48;
const TD10_REPORT = 584;
const V5_DESCRIPTOR = 6;
const V5_BODIES: Record<number, number> = { 2: 584, 3: 648 };

export class EvidenceError extends InferenceEvidenceError {
  constructor(message: string, code = "evidence_refused") {
    super(message, code);
  }
}

export interface TdxQuote {
  raw: Uint8Array;
  version: number;
  /** Upper-case hex. */
  mrtd: string;
  rtmr0: string;
  rtmr1: string;
  rtmr2: string;
  rtmr3: string;
  reportData: Uint8Array;
  tdAttributes: Uint8Array;
  debug: boolean;
  sha256: string;
}

export function parseTdxQuote(raw: Uint8Array): TdxQuote {
  const refuse = (message: string) => new EvidenceError(message, "quote_refused");
  if (raw.length < HEADER) throw refuse(`the quote is ${raw.length} bytes, shorter than a quote header`);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const version = view.getUint16(0, true);
  const attKeyType = view.getUint16(2, true);
  const teeType = view.getUint32(4, true);
  if (teeType !== TDX_TEE_TYPE) throw refuse(`not a TDX quote (tee_type 0x${teeType.toString(16).padStart(8, "0")})`);
  if (version !== 4 && version !== 5) throw refuse(`TDX quote version ${version} (only v4 and v5 are read)`);
  if (attKeyType !== 2 && attKeyType !== 3) throw refuse(`unexpected attestation key type ${attKeyType}`);
  let start: number;
  let size: number;
  if (version === 4) {
    start = HEADER;
    size = TD10_REPORT;
  } else {
    if (raw.length < HEADER + V5_DESCRIPTOR) throw refuse(`the TDX quote v5 body descriptor is truncated (${raw.length} bytes)`);
    const bodyType = view.getUint16(HEADER, true);
    size = view.getUint32(HEADER + 2, true);
    if (V5_BODIES[bodyType] !== size) throw refuse(`the TDX quote v5 body is type ${bodyType} of ${size} bytes, not a TD report`);
    start = HEADER + V5_DESCRIPTOR;
  }
  const end = start + size;
  if (raw.length < end + 4) throw refuse(`the TDX quote v${version} body is truncated (${raw.length} bytes)`);
  const signatureLength = view.getUint32(end, true);
  if (signatureLength === 0 || signatureLength > raw.length - end - 4) {
    throw refuse(`the TDX quote v${version} signature section is empty or truncated`);
  }
  const td = raw.slice(start, start + TD10_REPORT);
  const hex = (a: number, b: number) => toHex(td.subarray(a, b)).toUpperCase();
  const tdAttributes = td.slice(120, 128);
  return {
    raw: raw.slice(),
    version,
    mrtd: hex(136, 184),
    rtmr0: hex(328, 376),
    rtmr1: hex(376, 424),
    rtmr2: hex(424, 472),
    rtmr3: hex(472, 520),
    reportData: td.slice(520, 584),
    tdAttributes,
    debug: (tdAttributes[0]! & 1) === 1,
    sha256: sha256Hex(raw),
  };
}

export interface Workload {
  imageDigest: string;
  chuteId: string;
  configId: string;
}

export function workloadRecord(workload: Workload): { image_digest: string; chute_id: string; config_id: string } {
  return { image_digest: workload.imageDigest, chute_id: workload.chuteId, config_id: workload.configId };
}

export function imageDigestBytes(workload: Workload): Uint8Array {
  const match = IMAGE_DIGEST.exec(workload.imageDigest);
  if (match === null) throw new EvidenceError("the workload's image_digest is not sha256:<64 hex>", "workload_refused");
  return fromHex(match[1]!);
}

export function workloadsEqual(a: Workload | null, b: Workload | null): boolean {
  if (a === null || b === null) return a === b;
  return a.imageDigest === b.imageDigest && a.chuteId === b.chuteId && a.configId === b.configId;
}

/** Python's ``len(text)``: code points, with a lone surrogate counted as one. */
function pyLength(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i++;
    }
    n++;
  }
  return n;
}

/** ``_utf8``: the text's UTF-8 bytes; text without (a lone surrogate) is refused. */
function utf8(value: unknown, what: string, code?: string): Uint8Array {
  if (typeof value !== "string") throw new EvidenceError(`${what} is not text`, code);
  if (hasLoneSurrogate(value)) throw new EvidenceError(`${what} is not UTF-8 text`, code);
  return utf8Encode(value);
}

export function parseWorkload(value: JsonValue | undefined, what: string): Workload {
  if (!isObject(value)) throw new EvidenceError(`${what} is not an object`, "workload_refused");
  const digest = value.get("image_digest");
  const chuteId = value.get("chute_id");
  const configId = value.get("config_id");
  if (typeof digest !== "string" || !IMAGE_DIGEST.test(digest)) {
    throw new EvidenceError(`${what}: image_digest is not sha256:<64 hex>`, "workload_refused");
  }
  for (const [name, item] of [
    ["chute_id", chuteId],
    ["config_id", configId],
  ] as const) {
    if (typeof item !== "string" || pyLength(item) < 1 || pyLength(item) > MAX_WORKLOAD_ID) {
      throw new EvidenceError(`${what}: ${name} is not text of 1..${MAX_WORKLOAD_ID} characters`, "workload_refused");
    }
    utf8(item, `${what}: ${name}`, "workload_refused");
  }
  return { imageDigest: digest, chuteId: chuteId as string, configId: configId as string };
}

export interface AttestedBody {
  quote: Uint8Array;
  quoteField: string;
  gpuText: string;
  gpuEvidence: JsonValue;
  gpuField: string;
  nvswitchText: string | null;
  workload: Workload | null;
  nonce: string | null;
}

export interface Evidence {
  quote: TdxQuote;
  gpuEvidence: JsonObject[];
  gpuEvidenceRaw: string | null;
  nvswitchEvidenceRaw: string | null;
  workload: Workload | null;
  instanceId: string | null;
  certificate: Uint8Array;
  signature: Uint8Array | null;
  attestedBody: Uint8Array | null;
  sha256: string;
  teeType: string | null;
}

function optionalB64(value: JsonValue | undefined, what: string): Uint8Array | null {
  return value === undefined || value === null ? null : b64decodeStrict(value, what, EvidenceError);
}

function optionalText(value: JsonValue | undefined, what: string): string | null {
  if (value === undefined || value === null) return null;
  utf8(value, what);
  return value as string;
}

/** A per-instance evidence answer. Throws ``EvidenceError``. */
export function parseEvidence(body: Uint8Array): Evidence {
  const value = loadJson(body, "the evidence document", MAX_EVIDENCE_BYTES, EvidenceError);
  return evidenceFromValue(value, sha256Hex(body));
}

export function evidenceFromValue(value: JsonValue, digest: string): Evidence {
  if (!isObject(value)) throw new EvidenceError("the evidence document is not an object");
  const teeType = value.get("tee_type");
  if (teeType !== undefined && teeType !== null && teeType !== "tdx") {
    throw new EvidenceError(
      `evidence for tee_type ${typeof teeType === "string" ? JSON.stringify(teeType.slice(0, 40)) : `of type ${Array.isArray(teeType) ? "list" : typeof teeType}`} is not read (Intel TDX only)`,
      "tee_type_refused",
    );
  }
  const quote = parseTdxQuote(b64decodeStrict(value.get("quote"), "the evidence quote", EvidenceError));
  const gpus = value.get("gpu_evidence");
  if (!isList(gpus) || gpus.length > MAX_GPUS) throw new EvidenceError(`gpu_evidence is not a list of at most ${MAX_GPUS} entries`);
  if (!gpus.every(isObject)) throw new EvidenceError("a gpu_evidence entry is not an object");
  const gpuRaw = optionalText(value.get("gpu_evidence_raw"), "gpu_evidence_raw");
  if (gpuRaw !== null) {
    const parsed = loadJson(utf8(gpuRaw, "gpu_evidence_raw"), "gpu_evidence_raw", MAX_EVIDENCE_BYTES, EvidenceError);
    if (!pyEquals(parsed, gpus)) throw new EvidenceError("gpu_evidence is not gpu_evidence_raw parsed");
  }
  const nvswitchRaw = optionalText(value.get("nvswitch_evidence_raw"), "nvswitch_evidence_raw");
  const workloadValue = value.get("workload");
  const workload = workloadValue === undefined || workloadValue === null ? null : parseWorkload(workloadValue, "the evidence's workload");
  const instanceId = value.get("instance_id");
  if (instanceId !== undefined && instanceId !== null && !(typeof instanceId === "string" && INSTANCE_ID.test(instanceId))) {
    throw new EvidenceError("the evidence's instance_id is not an instance id");
  }
  const certificate = b64decodeStrict(value.get("certificate"), "the evidence certificate", EvidenceError);
  const signature = optionalB64(value.get("signature"), "the evidence signature");
  const attested = optionalB64(value.get("attested_body"), "the evidence attested_body");
  if ((signature === null) !== (attested === null)) throw new EvidenceError("signature and attested_body come together or not at all");
  return {
    quote,
    gpuEvidence: gpus as JsonObject[],
    gpuEvidenceRaw: gpuRaw,
    nvswitchEvidenceRaw: nvswitchRaw,
    workload,
    instanceId: (instanceId ?? null) as string | null,
    certificate,
    signature,
    attestedBody: attested,
    sha256: digest,
    teeType: (teeType ?? null) as string | null,
  };
}

function oneOf(inner: JsonObject, names: readonly [string, string], what: string): string {
  const named = names.filter((name) => inner.has(name));
  if (named.length !== 1) {
    throw new EvidenceError(
      named.length
        ? `the attested body names its ${what} as both ${names[0]} and ${names[1]}`
        : `the attested body names no ${what} (${names[0]} or ${names[1]})`,
      "attested_body_refused",
    );
  }
  return named[0]!;
}

/** The signed attestation-service answer. Throws ``EvidenceError`` (``attested_body_refused``). */
export function parseAttestedBody(data: Uint8Array): AttestedBody {
  const refuse = (message: string) => new EvidenceError(message, "attested_body_refused");
  let value: JsonValue;
  try {
    value = loadJson(data, "the attested body", MAX_ATTESTED_BODY_BYTES, EvidenceError);
  } catch (exc) {
    throw refuse((exc as Error).message);
  }
  const inner = get(value, "evidence");
  if (!isObject(inner)) throw refuse("the attested body has no evidence object");
  const quoteField = oneOf(inner, ATTESTED_QUOTE_FIELDS, "quote");
  let quote: Uint8Array;
  try {
    quote = b64decodeStrict(inner.get(quoteField), `the attested quote (${quoteField})`, EvidenceError);
  } catch (exc) {
    throw refuse((exc as Error).message);
  }
  const gpuField = oneOf(inner, ATTESTED_GPU_FIELDS, "GPU evidence");
  const text = inner.get(gpuField);
  const encoded = utf8(text, `the attested body's ${gpuField}`, "attested_body_refused");
  let gpus: JsonValue;
  try {
    gpus = loadJson(encoded, gpuField, MAX_ATTESTED_BODY_BYTES, EvidenceError);
  } catch (exc) {
    throw refuse((exc as Error).message);
  }
  const switches = inner.get("nvswitch_evidence");
  if (switches !== undefined && switches !== null) utf8(switches, "the attested body's nvswitch_evidence", "attested_body_refused");
  const workloadValue = inner.get("workload");
  let workload: Workload | null = null;
  if (workloadValue !== undefined && workloadValue !== null) {
    try {
      workload = parseWorkload(workloadValue, "the attested body's workload");
    } catch (exc) {
      throw refuse((exc as Error).message);
    }
  }
  const nonce = get(value, "nonce");
  if (nonce !== undefined && nonce !== null && typeof nonce !== "string") throw refuse("the attested body's nonce is not text");
  return {
    quote,
    quoteField,
    gpuText: text as string,
    gpuEvidence: gpus,
    gpuField,
    nvswitchText: (switches ?? null) as string | null,
    workload,
    nonce: (nonce ?? null) as string | null,
  };
}

/** The NVSwitch evidence text as a JSON list, or null (``json.loads``, lenient). */
export function nvswitchEntries(text: string | null): JsonValue[] | null {
  if (text === null) return null;
  try {
    const value = parse(text);
    return isList(value) ? value : null;
  } catch {
    return null;
  }
}
