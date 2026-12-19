// The TDX measurement list (check I6) and the chutes' image digests (check P8)
// (chutes_attest/inference_evidence/measurements.py).

import { InferenceEvidenceError, loadJson } from "./common.js";
import { IMAGE_DIGEST, type TdxQuote } from "./evidence.js";
import { get, isInt, isList, isObject, type JsonValue } from "./json.js";
import { sha256Hex } from "./sha256.js";

export const MEASUREMENTS_PATH = "/servers/tdx/measurements";
export const IMAGE_DIGESTS_PATH = "/chutes/image_digests";
export const MAX_MEASUREMENTS_BYTES = 4 * 1024 * 1024;
export const MAX_IMAGE_DIGESTS_BYTES = 16 * 1024 * 1024;
export const MAX_ROWS = 4096;
const RTMR_NAMES = ["rtmr0", "rtmr1", "rtmr2", "rtmr3"] as const;
const HEX48 = /^[0-9A-Fa-f]{96}$/;
const MAX_SOURCE = 200;

export class MeasurementListError extends InferenceEvidenceError {
  constructor(message: string, code = "measurements_refused") {
    super(message, code);
  }
}

export interface MeasurementRow {
  version: string;
  name: string;
  /** Upper-case hex. */
  mrtd: string;
  rtmrs: [string, string, string, string];
  expectedGpus: string[];
  /** A Python int: ``number`` when safe, ``bigint`` beyond. */
  gpuCount: number | bigint;
  nvswitchCount: number | bigint | null;
}

export interface MeasurementList {
  raw: Uint8Array;
  sha256: string;
  source: string;
  rows: MeasurementRow[];
}

export function rowMatches(row: MeasurementRow, quote: TdxQuote): boolean {
  const rtmrs = [quote.rtmr0, quote.rtmr1, quote.rtmr2, quote.rtmr3].map((r) => r.toUpperCase());
  return quote.mrtd.toUpperCase() === row.mrtd && rtmrs.every((r, i) => r === row.rtmrs[i]);
}

/** The first row the quote matches, in the list's order. */
export function matchRow(list: MeasurementList, quote: TdxQuote): MeasurementRow | null {
  return list.rows.find((row) => rowMatches(row, quote)) ?? null;
}

export function rowIdentity(row: MeasurementRow): { name: string; version: string; gpu_count: number | bigint; nvswitch_count: number | bigint | null } {
  return { name: row.name, version: row.version, gpu_count: row.gpuCount, nvswitch_count: row.nvswitchCount };
}

export function listRecord(list: MeasurementList): { sha256: string; bytes: number; source: string; rows: number } {
  return { sha256: list.sha256, bytes: list.raw.length, source: list.source, rows: list.rows.length };
}

function hex48(value: JsonValue | undefined, what: string): string {
  if (typeof value !== "string" || !HEX48.test(value)) throw new MeasurementListError(`${what} is not 48 bytes of hex`);
  return value.toUpperCase();
}

function row(value: JsonValue, index: number): MeasurementRow {
  const what = `measurement row ${index}`;
  if (!isObject(value)) throw new MeasurementListError(`${what} is not an object`);
  const version = value.get("version");
  const name = value.get("name");
  if (typeof version !== "string" || typeof name !== "string") throw new MeasurementListError(`${what}: version and name are text`);
  const mrtd = hex48(value.get("mrtd"), `${what}.mrtd`);
  const rtmrs = RTMR_NAMES.map((key) => hex48(value.get(key), `${what}.${key}`)) as [string, string, string, string];
  const gpus = value.get("expected_gpus");
  if (!isList(gpus) || !gpus.every((g) => typeof g === "string")) throw new MeasurementListError(`${what}: expected_gpus is not a list of text`);
  const count = value.get("gpu_count");
  if (!isInt(count) || count < 0) throw new MeasurementListError(`${what}: gpu_count is not a non-negative integer`);
  const switches = value.get("nvswitch_count");
  if (switches !== undefined && switches !== null && (!isInt(switches) || switches < 0)) {
    throw new MeasurementListError(`${what}: nvswitch_count is not a non-negative integer`);
  }
  return {
    version,
    name,
    mrtd,
    rtmrs,
    expectedGpus: gpus as string[],
    gpuCount: count,
    nvswitchCount: (switches ?? null) as number | bigint | null,
  };
}

/** A measurement list; ``source`` names where the bytes came from. Throws ``MeasurementListError``. */
export function parseMeasurements(body: Uint8Array, source: string): MeasurementList {
  if (typeof source !== "string" || source.length < 1 || source.length > MAX_SOURCE) {
    throw new MeasurementListError(`the list's source is text of 1..${MAX_SOURCE} characters`);
  }
  const value = loadJson(body, "the measurement list", MAX_MEASUREMENTS_BYTES, MeasurementListError);
  if (!isList(value)) throw new MeasurementListError("the measurement list is not a JSON list");
  if (value.length > MAX_ROWS) throw new MeasurementListError(`the measurement list has more than ${MAX_ROWS} rows`);
  if (value.length === 0) throw new MeasurementListError("the measurement list is empty", "measurements_empty");
  return { raw: body.slice(), sha256: sha256Hex(body), source, rows: value.map(row) };
}

export class ImageDigestsError extends InferenceEvidenceError {
  constructor(message: string, code = "image_digests_refused") {
    super(message, code);
  }
}

export interface ImageDigests {
  /** ``JSON.stringify([chute_id, version])`` -> ``sha256:<hex>``. */
  digests: Map<string, string>;
  sha256: string;
}

export function imageDigest(list: ImageDigests, chuteId: string, version: string): string | null {
  return list.digests.get(JSON.stringify([chuteId, version])) ?? null;
}

/** A ``GET /chutes/image_digests`` answer. Throws ``ImageDigestsError``. */
export function parseImageDigests(body: Uint8Array): ImageDigests {
  const value = loadJson(body, "the image digest list", MAX_IMAGE_DIGESTS_BYTES, ImageDigestsError);
  const items = get(value, "items");
  if (!isList(items)) throw new ImageDigestsError("the image digest list is not an object with an items list");
  const digests = new Map<string, string>();
  items.forEach((item, index) => {
    const chuteId = get(item, "chute_id");
    const versions = get(item, "versions");
    if (typeof chuteId !== "string" || !isList(versions)) throw new ImageDigestsError(`image digest item ${index} is malformed`);
    for (const entry of versions) {
      const version = get(entry, "version");
      const digest = get(entry, "image_digest");
      if (typeof version !== "string" || typeof digest !== "string") throw new ImageDigestsError(`image digest item ${index} has a malformed version`);
      if (!IMAGE_DIGEST.test(digest)) throw new ImageDigestsError(`image digest item ${index}: not sha256:<64 hex>`);
      const key = JSON.stringify([chuteId, version]);
      const existing = digests.get(key);
      if (existing === undefined) digests.set(key, digest);
      else if (existing !== digest) throw new ImageDigestsError(`image digest item ${index} lists a version twice`);
    }
  });
  return { digests, sha256: sha256Hex(body) };
}
