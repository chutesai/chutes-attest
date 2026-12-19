// The chute-wide evidence answer (chutes_attest/inference_evidence/chute_evidence.py).

import { CHUTE_ID, INSTANCE_ID, InferenceEvidenceError, loadJson } from "./common.js";
import { utf8Encode } from "./bytes.js";
import { EvidenceError, evidenceFromValue, type Evidence } from "./evidence.js";
import { dumps, get, isList, isObject, type JsonValue } from "./json.js";
import { sha256Hex } from "./sha256.js";

export const MAX_CHUTE_EVIDENCE_BYTES = 32 * 1024 * 1024;
export const MAX_ENTRIES = 128;
export const MAX_IDS = 1024;

export class ChuteEvidenceError extends InferenceEvidenceError {
  constructor(message: string, code = "chute_evidence_refused") {
    super(message, code);
  }
}

export type EntryStatus = "entry" | "failed" | "excluded" | "missing";

export interface ChuteEvidence {
  chuteId: string;
  entries: Evidence[];
  failedInstanceIds: string[];
  excludedInstanceIds: string[];
  sha256: string;
  size: number;
}

export function chuteEntry(answer: ChuteEvidence, instanceId: string): Evidence | null {
  return answer.entries.find((item) => item.instanceId === instanceId) ?? null;
}

export function chuteEntryStatus(answer: ChuteEvidence, instanceId: string): EntryStatus {
  if (chuteEntry(answer, instanceId) !== null) return "entry";
  if (answer.failedInstanceIds.includes(instanceId)) return "failed";
  if (answer.excludedInstanceIds.includes(instanceId)) return "excluded";
  return "missing";
}

function ids(value: JsonValue | undefined, name: string): string[] {
  if (value === undefined || value === null) return [];
  if (!isList(value) || value.length > MAX_IDS) throw new ChuteEvidenceError(`${name} is not a list of at most ${MAX_IDS} instance ids`);
  for (const item of value) {
    if (typeof item !== "string" || !INSTANCE_ID.test(item)) throw new ChuteEvidenceError(`${name} names something that is not an instance id`);
  }
  if (new Set(value).size !== value.length) throw new ChuteEvidenceError(`${name} names an instance twice`);
  return value as string[];
}

/** ``_canonical_sha256``: sorted keys, no whitespace, no ASCII escaping, UTF-8 (surrogatepass). */
export function canonicalSha256(value: JsonValue): string {
  const text = dumps(value, { sortKeys: true, separators: [",", ":"], ensureAscii: false });
  return sha256Hex(utf8Encode(text, true));
}

/** A ``GET /chutes/{chute_id}/evidence`` answer. Throws ``ChuteEvidenceError``. */
export function parseChuteEvidence(body: Uint8Array, chuteId: string): ChuteEvidence {
  if (typeof chuteId !== "string" || !CHUTE_ID.test(chuteId)) throw new ChuteEvidenceError("the chute evidence's chute_id is not a chute id");
  const value = loadJson(body, "the chute evidence", MAX_CHUTE_EVIDENCE_BYTES, ChuteEvidenceError);
  const raw = get(value, "evidence");
  if (!isObject(value) || !isList(raw)) throw new ChuteEvidenceError("the chute evidence is not an object with an evidence list");
  if (raw.length > MAX_ENTRIES) throw new ChuteEvidenceError(`the chute evidence has more than ${MAX_ENTRIES} entries`);
  const entries: Evidence[] = [];
  raw.forEach((item, position) => {
    let parsed: Evidence;
    try {
      parsed = evidenceFromValue(item, canonicalSha256(item));
    } catch (exc) {
      if (exc instanceof EvidenceError) throw new ChuteEvidenceError(`chute evidence entry ${position}: ${exc.message}`, exc.code);
      throw exc;
    }
    if (parsed.instanceId === null) throw new ChuteEvidenceError(`chute evidence entry ${position} names no instance`);
    entries.push(parsed);
  });
  const named = entries.map((item) => item.instanceId!);
  if (new Set(named).size !== named.length) throw new ChuteEvidenceError("the chute evidence has two entries for one instance");
  const failed = ids(value.get("failed_instance_ids"), "failed_instance_ids");
  const excluded = ids(value.get("excluded_instance_ids"), "excluded_instance_ids");
  const seen = new Set(named);
  for (const [name, list] of [
    ["failed_instance_ids", failed],
    ["excluded_instance_ids", excluded],
  ] as const) {
    const both = list.filter((id) => seen.has(id)).sort();
    if (both.length) throw new ChuteEvidenceError(`${name} names an instance that has another status (${both[0]})`);
    for (const id of list) seen.add(id);
  }
  return { chuteId, entries, failedInstanceIds: failed, excludedInstanceIds: excluded, sha256: sha256Hex(body), size: body.length };
}
