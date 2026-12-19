// The recorded inference-evidence vectors (../tests/assets/inference), read as the Python tests
// read them (tests/unit/inference_vectors.py), and a ``verify`` over them with one input changed.

import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { b64decodeValidate, b64encode } from "../src/b64.js";
import { utf8Encode } from "../src/bytes.js";
import { verifyWithBinding, type InferenceVerdict, type VerifyInferenceArgs } from "../src/checks.js";
import { parseChuteEvidence } from "../src/chuteEvidence.js";
import { keyBinding } from "../src/common.js";
import { loadDcap, dcapLoaded } from "../src/dcap/dcap.js";
import { dumps, JsonObject, parse, type JsonValue } from "../src/json.js";
import { parseImageDigests, parseMeasurements } from "../src/measurements.js";
import { gpuRequest, parseGpuKeys, type GpuAnswer } from "../src/nras/nras.js";
import { sha256Hex } from "../src/sha256.js";

export const ASSETS = fileURLToPath(new URL("../../tests/assets/inference/", import.meta.url));
export const WASM = fileURLToPath(new URL("../dcap/dcap.wasm", import.meta.url));
export const CASES = ["h200-1.5.0", "h200-1.6.0", "pro6000-1.5.0-one-gpu"] as const;
export const PLACEHOLDER_KEY = b64encode(new Uint8Array(1184).fill(0x5a));
export const OTHER_KEY = b64encode(new Uint8Array(1184).fill(0xee));
export const TD_ATTRIBUTES = 48 + 120;
export const MRTD = 48 + 136;
export const REPORT_DATA = 48 + 520;

export async function ensureDcap(): Promise<void> {
  if (!dcapLoaded()) await loadDcap(readFileSync(WASM));
}

export const iso = (value: string): number => Date.parse(value);

export interface Case {
  name: string;
  meta: JsonObject;
  answer: JsonObject;
  collateral: string;
  nrasAnswer: Uint8Array;
  jwks: Uint8Array;
  key: string;
  chuteId: string;
  instanceId: string;
  nonce: string;
  at: number;
  n: Uint8Array;
}

const read = (path: string) => new Uint8Array(readFileSync(path));
const text = (path: string) => readFileSync(path, "utf8");

export function load(name: string): Case {
  const folder = `${ASSETS}${name}/`;
  const meta = parse(text(`${folder}case.json`)) as JsonObject;
  const answer = parse(new TextDecoder().decode(gunzipSync(readFileSync(`${folder}chute-evidence.json.gz`)))) as JsonObject;
  let key = PLACEHOLDER_KEY;
  if (meta.get("listing") === true) {
    const listing = parse(text(`${folder}listing.json`)) as JsonObject;
    const instances = listing.get("instances") as JsonObject[];
    key = instances.find((i) => i.get("instance_id") === meta.get("instance_id"))!.get("e2e_pubkey") as string;
  }
  const nonce = meta.get("nonce") as string;
  const challenge = meta.get("gpu_challenge");
  return {
    name,
    meta,
    answer,
    collateral: text(`${folder}collateral.json`),
    nrasAnswer: read(`${folder}nras-answer.json`),
    jwks: read(`${folder}nras-jwks.json`),
    key,
    chuteId: meta.get("chute_id") as string,
    instanceId: meta.get("instance_id") as string,
    nonce,
    at: iso(meta.get("evidence_at") as string),
    n: typeof challenge === "string" ? Uint8Array.from(challenge.match(/../g)!.map((h) => parseInt(h, 16))) : keyBinding(nonce, key),
  };
}

/** A copy of the instance's entry in the chute-wide answer. */
export function entry(c: Case): JsonObject {
  const found = (c.answer.get("evidence") as JsonObject[]).find((e) => e.get("instance_id") === c.instanceId)!;
  return parse(dumps(found)) as JsonObject;
}

/** For a case recorded without its listing: the placeholder key binds the recorded ``n``. */
export function bindingFor(c: Case): ((nonce: string, key: string) => Uint8Array) | undefined {
  if (c.meta.get("listing") === true) return undefined;
  return (nonce, key) => (key === PLACEHOLDER_KEY && nonce === c.nonce ? c.n : keyBinding(nonce, key));
}

export const measurementsBytes = () => read(`${ASSETS}tdx-measurements.json`);

export function measurementList(change?: (rows: JsonObject[]) => void, source = "live") {
  if (change === undefined) return parseMeasurements(measurementsBytes(), source);
  const rows = parse(text(`${ASSETS}tdx-measurements.json`)) as JsonObject[];
  change(rows);
  return parseMeasurements(utf8Encode(dumps(rows)), source);
}

export const imageDigests = () => parseImageDigests(read(`${ASSETS}image-digests.json`));

export function gpuAnswer(c: Case, changes: Partial<GpuAnswer> = {}): GpuAnswer {
  const original = entry(c);
  const request = gpuRequest(original.get("gpu_evidence"), Array.from(c.n, (b) => b.toString(16).padStart(2, "0")).join(""));
  if (sha256Hex(request) !== c.meta.get("nras_request_sha256")) throw new Error("the rebuilt NRAS request is not the recorded one");
  return {
    request,
    status: 200,
    body: c.nrasAnswer,
    answeredAt: Math.floor(iso(c.meta.get("nras_answered_at") as string) / 1000),
    keys: parseGpuKeys(c.jwks),
    ...changes,
  };
}

/** ``verify_inference_instance`` on the case, every input as recorded unless overridden. */
export async function verify(
  c: Case,
  options: { entry?: JsonObject; asBytes?: boolean } & Partial<VerifyInferenceArgs> = {},
): Promise<InferenceVerdict> {
  await ensureDcap();
  const { entry: changed, asBytes, ...overrides } = options;
  const value = changed ?? entry(c);
  let evidence: Uint8Array | ReturnType<typeof parseChuteEvidence>["entries"][number];
  let asked: string | null = null;
  if (asBytes) {
    evidence = utf8Encode(dumps(value), true);
  } else {
    const body = new JsonObject([
      ["evidence", [value]],
      ["failed_instance_ids", []],
      ["excluded_instance_ids", []],
    ]);
    const answer = parseChuteEvidence(utf8Encode(dumps(body), true), c.chuteId);
    const id = (value.get("instance_id") as string | undefined) ?? c.instanceId;
    evidence = answer.entries.find((e) => e.instanceId === id)!;
    asked = c.chuteId;
  }
  const args: VerifyInferenceArgs = {
    nonce: c.nonce,
    chuteId: c.chuteId,
    instanceId: c.instanceId,
    e2ePubkey: c.key,
    configId: (c.meta.get("config_id") as string | undefined) ?? null,
    version: (c.meta.get("version") as string | undefined) ?? null,
    measurements: measurementList(),
    collateral: c.collateral,
    gpu: gpuAnswer(c),
    at: c.at,
    chuteIdAsked: asked,
    ...overrides,
  };
  return verifyWithBinding(evidence, args, bindingFor(c) ?? keyBinding);
}

export function flipQuote(value: JsonObject, offset: number, mask = 0x01): JsonObject {
  const raw = b64decodeValidate(value.get("quote") as string);
  raw[offset] = raw[offset]! ^ mask;
  value.set("quote", b64encode(raw));
  return value;
}

export function results(verdict: InferenceVerdict): Record<string, string> {
  return Object.fromEntries(Object.entries(verdict.checks).map(([id, check]) => [id, check.result]));
}

export type { JsonValue };
