// Byte helpers: hex, concatenation, comparison and UTF-8 with Python's rules.

const HEX = "0123456789abcdef";

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += HEX[b >> 4]! + HEX[b & 15]!;
  }
  return out;
}

/** Python's ``bytes.fromhex``-strict reading of an even run of hex digits (either case). */
export function fromHex(text: string): Uint8Array {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new Error("not hex");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function isAscii(text: string): boolean {
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) > 0x7f) return false;
  return true;
}

export function asciiBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0x7f) throw new Error("not ASCII");
    out[i] = c;
  }
  return out;
}

/** Whether ``text`` has a lone surrogate (text Python cannot encode as UTF-8). */
export function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

/**
 * ``text.encode("utf-8")``: throws on a lone surrogate, as Python does; with ``surrogatepass``
 * a lone surrogate is written as its three-byte form (Python's ``"surrogatepass"`` handler).
 */
export function utf8Encode(text: string, surrogatepass = false): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (c >= 0xd800 && c <= 0xdfff && !surrogatepass) {
      throw new Error("lone surrogate");
    }
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}

const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** ``data.decode("utf-8")``: throws on bytes that are not UTF-8; a BOM is kept as U+FEFF. */
export function utf8Decode(data: Uint8Array): string {
  return DECODER.decode(data);
}

/** ``bytes.decode("utf-8", "surrogatepass")``: also reads encoded surrogates (ED A0..BF xx). */
export function utf8DecodeSurrogatepass(data: Uint8Array): string {
  let out = "";
  let i = 0;
  while (i < data.length) {
    const b = data[i]!;
    if (b < 0x80) {
      out += String.fromCharCode(b);
      i++;
      continue;
    }
    let need: number;
    let code: number;
    let min: number;
    if ((b & 0xe0) === 0xc0) [need, code, min] = [1, b & 0x1f, 0x80];
    else if ((b & 0xf0) === 0xe0) [need, code, min] = [2, b & 0x0f, 0x800];
    else if ((b & 0xf8) === 0xf0) [need, code, min] = [3, b & 0x07, 0x10000];
    else throw new Error("invalid UTF-8");
    for (let k = 1; k <= need; k++) {
      const c = data[i + k];
      if (c === undefined || (c & 0xc0) !== 0x80) throw new Error("invalid UTF-8");
      code = (code << 6) | (c & 0x3f);
    }
    if (code < min || code > 0x10ffff) throw new Error("invalid UTF-8");
    out += String.fromCodePoint(code);
    i += need + 1;
  }
  return out;
}

/** Each byte as the character of that code (Latin-1), for byte strings of any length. */
export function latin1(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return out;
}
