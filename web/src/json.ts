// JSON as CPython's ``json`` module reads, writes and compares it, so both verifiers see the same
// values: integers stay exact (``number`` when safe, ``bigint`` beyond), floats are ``PyFloat``,
// objects are ``JsonObject`` (insertion order), and equality is Python's ``==``.

import { utf8DecodeSurrogatepass } from "./bytes.js";

export class PyFloat {
  constructor(readonly value: number) {}
}

export class JsonObject extends Map<string, JsonValue> {}

export type JsonValue =
  | null
  | boolean
  | number
  | bigint
  | PyFloat
  | string
  | JsonValue[]
  | JsonObject;

export class JsonError extends Error {}

export interface ParseOptions {
  /** Refuse an object key given twice (else the last value wins, at the first key's place). */
  uniqueKeys?: boolean;
  /** Refuse NaN, Infinity and -Infinity (else they read as floats, as ``json.loads`` does). */
  noConstants?: boolean;
}

// CPython 3.12's C scanner enters one C recursion level per nested container and raises
// RecursionError past its C recursion limit: 9,997 nested containers read, 9,998 do not (measured
// at the top level; every caller here treats the error as a refusal). The parser below keeps its
// own stack, so the depth is not bounded by JavaScript's call stack.
const MAX_DEPTH = 9997;

/** ``json.loads(text)`` with the options of the call site. Throws ``JsonError``. */
export function parse(text: string, options: ParseOptions = {}): JsonValue {
  const parser = new Parser(text, options);
  parser.ws();
  const value = parser.document();
  parser.ws();
  if (parser.pos !== text.length) throw new JsonError(`Extra data at ${parser.pos}`);
  return value;
}

/**
 * ``json.loads(data)`` for bytes: the encoding detected as Python does (UTF-8 with or without a
 * BOM; UTF-16 and UTF-32 are refused here) and decoded with ``surrogatepass``.
 */
export function parseBytes(data: Uint8Array, options: ParseOptions = {}): JsonValue {
  let start = 0;
  if (data.length >= 2 && ((data[0] === 0xfe && data[1] === 0xff) || (data[0] === 0xff && data[1] === 0xfe))) {
    throw new JsonError("UTF-16 or UTF-32 JSON is not read");
  }
  if (data.length >= 3 && data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) start = 3;
  else if (data.length >= 4 && (data[0] === 0 || data[1] === 0)) throw new JsonError("UTF-16 or UTF-32 JSON is not read");
  else if (data.length === 2 && (data[0] === 0 || data[1] === 0)) throw new JsonError("UTF-16 JSON is not read");
  let text: string;
  try {
    text = utf8DecodeSurrogatepass(data.subarray(start));
  } catch {
    throw new JsonError("not UTF-8");
  }
  return parse(text, options);
}

class Parser {
  pos = 0;
  constructor(
    readonly text: string,
    readonly options: ParseOptions,
  ) {}

  ws(): void {
    const t = this.text;
    while (this.pos < t.length) {
      const c = t.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.pos++;
      else break;
    }
  }

  fail(what: string): never {
    throw new JsonError(`${what} at ${this.pos}`);
  }

  /** A scalar at ``pos``, or ``undefined`` when a container starts there. */
  scalar(): JsonValue | undefined {
    const t = this.text;
    const c = t[this.pos];
    if (c === undefined) this.fail("Expecting value");
    if (c === '"') return this.string();
    if (c === "{" || c === "[") return undefined;
    if (t.startsWith("null", this.pos)) {
      this.pos += 4;
      return null;
    }
    if (t.startsWith("true", this.pos)) {
      this.pos += 4;
      return true;
    }
    if (t.startsWith("false", this.pos)) {
      this.pos += 5;
      return false;
    }
    if (t.startsWith("NaN", this.pos)) return this.constant("NaN", NaN);
    if (t.startsWith("Infinity", this.pos)) return this.constant("Infinity", Infinity);
    if (t.startsWith("-Infinity", this.pos)) return this.constant("-Infinity", -Infinity);
    return this.number();
  }

  /** One value with its nested containers, read with an explicit stack. */
  document(): JsonValue {
    type Frame = { list: JsonValue[] } | { object: JsonObject; key: string };
    const t = this.text;
    const stack: Frame[] = [];
    let value: JsonValue | undefined;
    for (;;) {
      // Read a value: a scalar, or open a container.
      value = this.scalar();
      if (value === undefined) {
        if (stack.length >= MAX_DEPTH) this.fail("nesting too deep");
        const open = t[this.pos];
        this.pos++;
        this.ws();
        if (open === "[") {
          if (t[this.pos] === "]") {
            this.pos++;
            value = [];
          } else {
            stack.push({ list: [] });
            continue;
          }
        } else {
          if (t[this.pos] === "}") {
            this.pos++;
            value = new JsonObject();
          } else {
            stack.push({ object: new JsonObject(), key: this.key() });
            continue;
          }
        }
      }
      // Store the value in the innermost container; close every container that ends here.
      for (;;) {
        const frame = stack[stack.length - 1];
        if (frame === undefined) return value;
        if ("list" in frame) frame.list.push(value);
        else {
          if (frame.object.has(frame.key) && this.options.uniqueKeys) this.fail(`duplicate key ${JSON.stringify(frame.key.slice(0, 64))}`);
          frame.object.set(frame.key, value);
        }
        this.ws();
        const next = t[this.pos];
        if (next === ",") {
          this.pos++;
          this.ws();
          if ("object" in frame) frame.key = this.key();
          break;
        }
        if (("list" in frame && next === "]") || ("object" in frame && next === "}")) {
          this.pos++;
          stack.pop();
          value = "list" in frame ? frame.list : frame.object;
          continue;
        }
        this.fail("Expecting ',' delimiter");
      }
    }
  }

  /** An object member's key and its ``:`` (the value follows). */
  key(): string {
    if (this.text[this.pos] !== '"') this.fail("Expecting property name enclosed in double quotes");
    const key = this.string();
    this.ws();
    if (this.text[this.pos] !== ":") this.fail("Expecting ':' delimiter");
    this.pos++;
    this.ws();
    return key;
  }

  constant(name: string, value: number): PyFloat {
    if (this.options.noConstants) this.fail(`${name} is not JSON`);
    this.pos += name.length;
    return new PyFloat(value);
  }

  number(): number | bigint | PyFloat {
    const match = /^-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/.exec(this.text.slice(this.pos, this.pos + 4400));
    if (match === null || match[0] === "-" || match[0] === "") this.fail("Expecting value");
    const literal = match[0];
    this.pos += literal.length;
    if (match[1] !== undefined || match[2] !== undefined) return new PyFloat(Number(literal));
    // CPython refuses to read an integer of more than 4300 digits (sys.int_info).
    if (literal.replace("-", "").length > 4300) this.fail("integer string too long");
    const big = BigInt(literal);
    if (big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)) {
      const n = Number(big);
      return n === 0 ? 0 : n;
    }
    return big;
  }

  string(): string {
    const t = this.text;
    this.pos++;
    let out = "";
    let chunk = this.pos;
    for (;;) {
      if (this.pos >= t.length) this.fail("Unterminated string");
      const c = t.charCodeAt(this.pos);
      if (c === 0x22) {
        out += t.slice(chunk, this.pos);
        this.pos++;
        return out;
      }
      if (c < 0x20) this.fail("Invalid control character");
      if (c !== 0x5c) {
        this.pos++;
        continue;
      }
      out += t.slice(chunk, this.pos);
      const e = t[this.pos + 1];
      if (e === undefined) this.fail("Unterminated string");
      const simple: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
      if (e in simple) {
        out += simple[e];
        this.pos += 2;
      } else if (e === "u") {
        const unit = this.hex4(this.pos + 2);
        this.pos += 6;
        if (unit >= 0xd800 && unit <= 0xdbff && t[this.pos] === "\\" && t[this.pos + 1] === "u") {
          const low = this.hex4(this.pos + 2);
          if (low >= 0xdc00 && low <= 0xdfff) {
            out += String.fromCharCode(unit, low);
            this.pos += 6;
            chunk = this.pos;
            continue;
          }
        }
        out += String.fromCharCode(unit);
      } else {
        this.fail("Invalid \\escape");
      }
      chunk = this.pos;
    }
  }

  hex4(at: number): number {
    const digits = this.text.slice(at, at + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(digits)) this.fail("Invalid \\uXXXX escape");
    return parseInt(digits, 16);
  }
}

// ------------------------------------------------------------------------------- the types

export function isObject(value: unknown): value is JsonObject {
  return value instanceof JsonObject;
}

export function isList(value: unknown): value is JsonValue[] {
  return Array.isArray(value);
}

/** Python ``isinstance(value, int) and not isinstance(value, bool)``. */
export function isInt(value: unknown): value is number | bigint {
  return (typeof value === "number" && Number.isInteger(value)) || typeof value === "bigint";
}

/** ``value`` as a bigint when it is an integer (bool excluded), else null. */
export function intValue(value: unknown): bigint | null {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  return null;
}

/** A Python ``dict.get(key)`` that reads None for a missing key or a non-object. */
export function get(value: JsonValue | undefined, key: string): JsonValue | undefined {
  return value instanceof JsonObject ? value.get(key) : undefined;
}

// ---------------------------------------------------------------------------- equality (==)

function numeric(value: JsonValue): { int: bigint } | { float: number } | null {
  if (typeof value === "boolean") return { int: value ? 1n : 0n };
  if (typeof value === "number") return { int: BigInt(value) };
  if (typeof value === "bigint") return { int: value };
  if (value instanceof PyFloat) return { float: value.value };
  return null;
}

function numbersEqual(a: { int: bigint } | { float: number }, b: { int: bigint } | { float: number }): boolean {
  if ("int" in a && "int" in b) return a.int === b.int;
  if ("float" in a && "float" in b) return a.float === b.float;
  const [i, f] = "int" in a ? [a.int, (b as { float: number }).float] : [(b as { int: bigint }).int, (a as { float: number }).float];
  if (!Number.isFinite(f) || !Number.isInteger(f)) return false;
  return BigInt(f) === i;
}

/** Python's ``a == b`` over values ``parse`` returns. Iterative: values as deep as ``parse``
 * reads are compared without exhausting the call stack. */
export function pyEquals(a: JsonValue | undefined, b: JsonValue | undefined): boolean {
  const pending: [JsonValue | undefined, JsonValue | undefined][] = [[a, b]];
  while (pending.length) {
    const [x, y] = pending.pop()!;
    if (x === undefined || y === undefined) {
      if (x !== y) return false;
      continue;
    }
    const nx = numeric(x);
    const ny = numeric(y);
    if (nx !== null || ny !== null) {
      if (nx === null || ny === null || !numbersEqual(nx, ny)) return false;
      continue;
    }
    if (x === null || y === null || typeof x === "string" || typeof y === "string") {
      if (x !== y) return false;
      continue;
    }
    if (Array.isArray(x) || Array.isArray(y)) {
      if (!Array.isArray(x) || !Array.isArray(y) || x.length !== y.length) return false;
      for (let i = x.length - 1; i >= 0; i--) pending.push([x[i], y[i]]);
      continue;
    }
    if (x instanceof JsonObject && y instanceof JsonObject) {
      if (x.size !== y.size) return false;
      for (const [key, value] of x) {
        if (!y.has(key)) return false;
        pending.push([value, y.get(key)]);
      }
      continue;
    }
    return false;
  }
  return true;
}

// ----------------------------------------------------------------------------------- dumps

export interface DumpOptions {
  sortKeys?: boolean;
  /** ``(item_separator, key_separator)``; default ``(", ", ": ")``. */
  separators?: [string, string];
  /** default true, as ``json.dumps``. */
  ensureAscii?: boolean;
}

/** Python's ``repr(float)``. */
export function floatRepr(x: number): string {
  if (Number.isNaN(x)) return "NaN";
  if (x === Infinity) return "Infinity";
  if (x === -Infinity) return "-Infinity";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const sign = x < 0 ? "-" : "";
  const [mantissa, exp] = Math.abs(x).toExponential().split("e") as [string, string];
  const digits = mantissa.replace(".", "");
  const decpt = Number(exp) + 1;
  if (decpt <= -4 || decpt > 16) {
    const e = decpt - 1;
    const body = digits.length === 1 ? digits : `${digits[0]}.${digits.slice(1)}`;
    const ee = Math.abs(e) < 10 ? `0${Math.abs(e)}` : `${Math.abs(e)}`;
    return `${sign}${body}e${e < 0 ? "-" : "+"}${ee}`;
  }
  if (decpt <= 0) return `${sign}0.${"0".repeat(-decpt)}${digits}`;
  if (decpt >= digits.length) return `${sign}${digits}${"0".repeat(decpt - digits.length)}.0`;
  return `${sign}${digits.slice(0, decpt)}.${digits.slice(decpt)}`;
}

const SHORT_ESCAPES: Record<number, string> = {
  0x22: '\\"',
  0x5c: "\\\\",
  0x08: "\\b",
  0x0c: "\\f",
  0x0a: "\\n",
  0x0d: "\\r",
  0x09: "\\t",
};

function encodeString(text: string, ensureAscii: boolean): string {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const short = SHORT_ESCAPES[c];
    if (short !== undefined) out += short;
    else if (c < 0x20 || (ensureAscii && c > 0x7e)) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += text[i];
  }
  return out + '"';
}

function codePointCompare(a: string, b: string): number {
  const ia = a[Symbol.iterator]();
  const ib = b[Symbol.iterator]();
  for (;;) {
    const x = ia.next();
    const y = ib.next();
    if (x.done || y.done) return x.done ? (y.done ? 0 : -1) : 1;
    const cx = x.value.codePointAt(0)!;
    const cy = y.value.codePointAt(0)!;
    if (cx !== cy) return cx - cy;
  }
}

/** ``json.dumps(value, ...)``. Iterative, as ``pyEquals``. */
export function dumps(value: JsonValue, options: DumpOptions = {}): string {
  const [itemSep, keySep] = options.separators ?? [", ", ": "];
  const ascii = options.ensureAscii ?? true;
  const sortKeys = options.sortKeys ?? false;
  const scalar = (v: JsonValue): string => {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!Number.isInteger(v)) throw new JsonError("a JS number here is an integer");
      return Object.is(v, -0) ? "0" : String(v);
    }
    if (typeof v === "bigint") return v.toString();
    if (v instanceof PyFloat) return floatRepr(v.value);
    return encodeString(v as string, ascii);
  };
  // Each frame is an open container: the members still to write, as [key or null, value].
  type Frame = { close: string; members: [string | null, JsonValue][]; next: number };
  const parts: string[] = [];
  const stack: Frame[] = [];
  const open = (v: JsonValue): void => {
    if (Array.isArray(v)) {
      if (v.length === 0) parts.push("[]");
      else {
        parts.push("[");
        stack.push({ close: "]", members: v.map((item) => [null, item]), next: 0 });
      }
    } else if (v instanceof JsonObject) {
      const keys = [...v.keys()];
      if (keys.length === 0) parts.push("{}");
      else {
        if (sortKeys) keys.sort(codePointCompare);
        parts.push("{");
        stack.push({ close: "}", members: keys.map((k) => [k, v.get(k)!]), next: 0 });
      }
    } else {
      parts.push(scalar(v));
    }
  };
  open(value);
  while (stack.length) {
    const frame = stack[stack.length - 1]!;
    if (frame.next === frame.members.length) {
      parts.push(frame.close);
      stack.pop();
      continue;
    }
    const [key, member] = frame.members[frame.next]!;
    if (frame.next > 0) parts.push(itemSep);
    frame.next++;
    if (key !== null) parts.push(encodeString(key, ascii) + keySep);
    open(member);
  }
  return parts.join("");
}

/** A ``JsonObject`` from ordered entries. */
export function obj(entries: [string, JsonValue][]): JsonObject {
  return new JsonObject(entries);
}
