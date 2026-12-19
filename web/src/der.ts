// A strict DER reader: definite, minimal lengths and low tag numbers, which is what the
// certificates and keys read here use (cryptography's parser refuses the same malformed forms).

import { latin1 } from "./bytes.js";

export class DerError extends Error {}

export interface Tlv {
  /** The identifier octet. */
  tag: number;
  /** The whole element (identifier, length and contents). */
  raw: Uint8Array;
  /** The contents. */
  value: Uint8Array;
}

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  SEQUENCE: 0x30,
  SET: 0x31,
  PRINTABLE_STRING: 0x13,
  T61_STRING: 0x14,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  VISIBLE_STRING: 0x1a,
  UNIVERSAL_STRING: 0x1c,
  BMP_STRING: 0x1e,
  NUMERIC_STRING: 0x12,
} as const;

/** The element at ``offset`` of ``data``. */
export function readTlv(data: Uint8Array, offset = 0): Tlv {
  if (offset + 2 > data.length) throw new DerError("truncated element");
  const tag = data[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError("high tag numbers are not read");
  let length = data[offset + 1]!;
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0) throw new DerError("indefinite length");
    if (count > 4) throw new DerError("length too long");
    if (offset + 2 + count > data.length) throw new DerError("truncated length");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + data[offset + 2 + i]!;
    if (data[offset + 2] === 0 || length < 0x80) throw new DerError("length not minimal");
    header += count;
  }
  const end = offset + header + length;
  if (end > data.length) throw new DerError("truncated contents");
  return { tag, raw: data.subarray(offset, end), value: data.subarray(offset + header, end) };
}

/** ``data`` as exactly one element. */
export function readOne(data: Uint8Array): Tlv {
  const tlv = readTlv(data, 0);
  if (tlv.raw.length !== data.length) throw new DerError("trailing data");
  return tlv;
}

export function expect(tlv: Tlv | undefined, tag: number, what: string): Tlv {
  if (tlv === undefined || tlv.tag !== tag) throw new DerError(`${what}: unexpected element`);
  return tlv;
}

/** The elements of a constructed element's contents. */
export function children(tlv: Tlv): Tlv[] {
  if (!(tlv.tag & 0x20)) throw new DerError("not a constructed element");
  const out: Tlv[] = [];
  let offset = 0;
  while (offset < tlv.value.length) {
    const child = readTlv(tlv.value, offset);
    out.push(child);
    offset += child.raw.length;
  }
  return out;
}

export function oid(tlv: Tlv): string {
  expect(tlv, TAG.OID, "object identifier");
  const bytes = tlv.value;
  if (bytes.length === 0) throw new DerError("empty object identifier");
  const arcs: bigint[] = [];
  let value = 0n;
  let started = false;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (!started && b === 0x80) throw new DerError("object identifier arc not minimal");
    started = true;
    value = (value << 7n) | BigInt(b & 0x7f);
    if (!(b & 0x80)) {
      arcs.push(value);
      value = 0n;
      started = false;
    }
  }
  if (started) throw new DerError("truncated object identifier");
  const first = arcs[0]!;
  const head = first < 40n ? [0n, first] : first < 80n ? [1n, first - 40n] : [2n, first - 80n];
  return [...head, ...arcs.slice(1)].join(".");
}

export function integer(tlv: Tlv): bigint {
  expect(tlv, TAG.INTEGER, "integer");
  const bytes = tlv.value;
  if (bytes.length === 0) throw new DerError("empty integer");
  if (bytes.length > 1 && ((bytes[0] === 0 && !(bytes[1]! & 0x80)) || (bytes[0] === 0xff && bytes[1]! & 0x80))) {
    throw new DerError("integer not minimal");
  }
  let value = 0n;
  for (const b of bytes) value = (value << 8n) | BigInt(b);
  if (bytes[0]! & 0x80) value -= 1n << BigInt(8 * bytes.length);
  return value;
}

/** An unsigned INTEGER's magnitude bytes, without a leading zero. */
export function unsignedBytes(tlv: Tlv): Uint8Array {
  const value = integer(tlv);
  if (value < 0n) throw new DerError("negative integer");
  let bytes = tlv.value;
  while (bytes.length > 1 && bytes[0] === 0) bytes = bytes.subarray(1);
  return bytes;
}

export function bitString(tlv: Tlv): { unused: number; bytes: Uint8Array } {
  expect(tlv, TAG.BIT_STRING, "bit string");
  if (tlv.value.length === 0) throw new DerError("empty bit string");
  const unused = tlv.value[0]!;
  if (unused > 7 || (unused > 0 && tlv.value.length === 1)) throw new DerError("bad bit string");
  const bytes = tlv.value.subarray(1);
  if (unused > 0 && bytes[bytes.length - 1]! & ((1 << unused) - 1)) throw new DerError("bit string padding not zero");
  return { unused, bytes };
}

export function boolean(tlv: Tlv): boolean {
  expect(tlv, TAG.BOOLEAN, "boolean");
  if (tlv.value.length !== 1 || (tlv.value[0] !== 0 && tlv.value[0] !== 0xff)) throw new DerError("bad boolean");
  return tlv.value[0] === 0xff;
}

function digits(text: string, at: number, count: number): number {
  const part = text.slice(at, at + count);
  if (!new RegExp(`^[0-9]{${count}}$`).test(part)) throw new DerError("bad time");
  return Number(part);
}

/** A UTCTime or GeneralizedTime as Unix seconds (``YYMMDDHHMMSSZ`` / ``YYYYMMDDHHMMSSZ``). */
export function time(tlv: Tlv): number {
  const text = latin1(tlv.value);
  let year: number;
  let at: number;
  if (tlv.tag === TAG.UTC_TIME) {
    if (text.length !== 13) throw new DerError("bad UTCTime");
    const yy = digits(text, 0, 2);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    at = 2;
  } else if (tlv.tag === TAG.GENERALIZED_TIME) {
    if (text.length !== 15) throw new DerError("bad GeneralizedTime");
    year = digits(text, 0, 4);
    at = 4;
  } else {
    throw new DerError("not a time");
  }
  if (text[text.length - 1] !== "Z") throw new DerError("time is not UTC");
  const month = digits(text, at, 2);
  const day = digits(text, at + 2, 2);
  const hour = digits(text, at + 4, 2);
  const minute = digits(text, at + 6, 2);
  const second = digits(text, at + 8, 2);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    throw new DerError("bad time");
  }
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  if (date.getUTCDate() !== day || date.getUTCMonth() !== month - 1) throw new DerError("bad date");
  return Math.floor(date.getTime() / 1000);
}
