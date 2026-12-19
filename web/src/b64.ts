// Base64 as CPython 3.12 reads it: ``base64.b64decode(s, validate=True)`` (binascii's strict
// mode) and ``base64.b64decode(s)`` (lenient), plus the standard encoder.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const TABLE = new Int16Array(256).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) TABLE[ALPHABET.charCodeAt(i)] = i;

export class Base64Error extends Error {}

/** binascii.a2b_base64 over ASCII text (``strict``: CPython's strict_mode). */
function a2b(text: string, strict: boolean): Uint8Array {
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7f) throw new Base64Error("string argument should contain only ASCII characters");
  }
  const out = new Uint8Array(Math.floor((text.length * 3) / 4) + 3);
  let n = 0;
  if (strict && text.length > 0 && text[0] === "=") throw new Base64Error("Leading padding not allowed");
  let quad = 0;
  let left = 0;
  let pads = 0;
  let paddingStarted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === 0x3d) {
      paddingStarted = true;
      if (strict && quad === 0) throw new Base64Error("Excess padding not allowed");
      if (quad >= 2 && quad + ++pads >= 4) {
        if (strict && i + 1 < text.length) throw new Base64Error("Excess data after padding");
        return out.slice(0, n);
      }
      continue;
    }
    const value = TABLE[ch]!;
    if (value < 0) {
      if (strict) throw new Base64Error("Only base64 data is allowed");
      continue;
    }
    if (strict && paddingStarted) throw new Base64Error("Discontinuous padding not allowed");
    pads = 0;
    switch (quad) {
      case 0:
        quad = 1;
        left = value;
        break;
      case 1:
        quad = 2;
        out[n++] = ((left << 2) | (value >> 4)) & 0xff;
        left = value & 0x0f;
        break;
      case 2:
        quad = 3;
        out[n++] = ((left << 4) | (value >> 2)) & 0xff;
        left = value & 0x03;
        break;
      default:
        quad = 0;
        out[n++] = ((left << 6) | value) & 0xff;
        left = 0;
    }
  }
  if (quad !== 0) {
    throw new Base64Error(quad === 1 ? "Invalid base64-encoded string" : "Incorrect padding");
  }
  return out.slice(0, n);
}

/** ``base64.b64decode(text, validate=True)``. Throws ``Base64Error``. */
export function b64decodeValidate(text: string): Uint8Array {
  return a2b(text, true);
}

/** ``base64.b64decode(text)`` (characters outside the alphabet are skipped). */
export function b64decodeLenient(text: string): Uint8Array {
  return a2b(text, false);
}

export function b64encode(data: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < data.length; i += 3) {
    const v = (data[i]! << 16) | (data[i + 1]! << 8) | data[i + 2]!;
    out += ALPHABET[v >> 18]! + ALPHABET[(v >> 12) & 63]! + ALPHABET[(v >> 6) & 63]! + ALPHABET[v & 63]!;
  }
  const rest = data.length - i;
  if (rest === 1) {
    const v = data[i]! << 16;
    out += ALPHABET[v >> 18]! + ALPHABET[(v >> 12) & 63]! + "==";
  } else if (rest === 2) {
    const v = (data[i]! << 16) | (data[i + 1]! << 8);
    out += ALPHABET[v >> 18]! + ALPHABET[(v >> 12) & 63]! + ALPHABET[(v >> 6) & 63]! + "=";
  }
  return out;
}

export function b64urlEncodeNoPad(data: Uint8Array): string {
  return b64encode(data).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const URL_ALPHABET = /^[A-Za-z0-9_-]*$/;

/**
 * PyJWT 2.15's ``_decode_base64url_segment``: at most two trailing ``=`` (only on a length that
 * is a multiple of 4), the URL-safe alphabet only, and the canonical encoding of its bytes.
 */
export function jwtSegmentDecode(segment: string): Uint8Array {
  let stripped = segment;
  let padding = 0;
  while (stripped.endsWith("=")) {
    stripped = stripped.slice(0, -1);
    padding++;
    if (padding > 2) throw new Base64Error("invalid padding");
  }
  if (padding && segment.length % 4 !== 0) throw new Base64Error("invalid padding");
  if (stripped.length % 4 === 1 || !URL_ALPHABET.test(stripped)) throw new Base64Error("invalid padding");
  const standard = stripped.replace(/-/g, "+").replace(/_/g, "/");
  const decoded = a2b(standard + "=".repeat((4 - (standard.length % 4)) % 4), false);
  if (b64urlEncodeNoPad(decoded) !== stripped) throw new Base64Error("invalid padding");
  return decoded;
}
