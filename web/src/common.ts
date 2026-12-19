// What every module of the inference-evidence profile shares (chutes_attest/inference_evidence/
// common.py): the refusal type, strict JSON and base64, the identifier forms, the nonce and the
// key binding.

import { b64decodeValidate, b64encode } from "./b64.js";
import { asciiBytes, isAscii, utf8Decode } from "./bytes.js";
import { parse, type JsonValue } from "./json.js";
import { sha256 } from "./sha256.js";

export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
export const NONCE_HEX = /^[0-9a-f]{64}$/;
// Python's ``re.fullmatch`` with ``[A-Za-z0-9][A-Za-z0-9-]{0,63}``.
export const INSTANCE_ID = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
export const CHUTE_ID = INSTANCE_ID;

/** Bytes this profile refuses; ``code`` names the refusal. */
export class InferenceEvidenceError extends Error {
  code: string;
  constructor(message: string, code = "evidence_refused") {
    super(message);
    this.code = code;
  }
}

export type ErrorClass = new (message: string, code?: string) => InferenceEvidenceError;

/** ``load_json``: at most ``maxBytes``, UTF-8, no duplicate key, no NaN or Infinity. */
export function loadJson(body: Uint8Array, what: string, maxBytes: number, error: ErrorClass): JsonValue {
  if (!(body instanceof Uint8Array)) throw new error(`${what}: bytes required`);
  if (body.length > maxBytes) {
    throw new error(`${what}: ${body.length} bytes is over the ${maxBytes}-byte bound`, "too_large");
  }
  try {
    return parse(utf8Decode(body), { uniqueKeys: true, noConstants: true });
  } catch (exc) {
    throw new error(`${what}: not strict JSON (${(exc as Error).message.slice(0, 120)})`);
  }
}

/** ``b64decode_strict``: standard base64 with padding; ``canonical``: its bytes' one encoding. */
export function b64decodeStrict(value: unknown, what: string, error: ErrorClass, canonical = false): Uint8Array {
  if (typeof value !== "string" || !isAscii(value)) throw new error(`${what}: base64 text required`);
  let data: Uint8Array;
  try {
    data = b64decodeValidate(value);
  } catch {
    throw new error(`${what}: not standard base64`);
  }
  if (canonical && b64encode(data) !== value) throw new error(`${what}: not the canonical base64 of its bytes`);
  return data;
}

/** ``e2e_public_key``: the 1,184 bytes of a listed ML-KEM-768 key (code ``key_refused``). */
export function e2ePublicKey(value: unknown): Uint8Array {
  let key: Uint8Array;
  try {
    key = b64decodeStrict(value, "the E2E public key", InferenceEvidenceError, true);
  } catch (exc) {
    throw new InferenceEvidenceError((exc as Error).message, "key_refused");
  }
  if (key.length !== MLKEM768_PUBLIC_KEY_BYTES) {
    throw new InferenceEvidenceError(
      `the E2E public key is ${key.length} bytes, not an ML-KEM-768 public key (${MLKEM768_PUBLIC_KEY_BYTES})`,
      "key_refused",
    );
  }
  return key;
}

export function checkNonce(value: unknown): string {
  if (typeof value !== "string" || !NONCE_HEX.test(value)) {
    throw new InferenceEvidenceError("an evidence nonce is 64 lowercase hex characters", "nonce_refused");
  }
  return value;
}

/** ``key_binding``: ``n = sha256(nonce + e2e_pubkey)`` over the ASCII text (32 bytes). */
export function keyBinding(nonce: unknown, e2ePubkey: unknown): Uint8Array {
  if (typeof nonce !== "string" || typeof e2ePubkey !== "string") {
    throw new InferenceEvidenceError("the key binding takes the nonce and the listed key as text", "nonce_refused");
  }
  if (!isAscii(nonce + e2ePubkey)) {
    throw new InferenceEvidenceError("the key binding's text is ASCII (hex nonce, base64 key)", "nonce_refused");
  }
  return sha256(asciiBytes(nonce + e2ePubkey));
}
