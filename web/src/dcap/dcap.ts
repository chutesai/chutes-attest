// The dcap-qvl 0.5.3 WebAssembly module (web/dcap-wasm): loading and calls.
//
// The module imports nothing and is loaded from bytes the caller supplies (``loadDcap``): this
// package fetches nothing itself. Its sha256 must be the one this build pins.

import { utf8Decode, utf8Encode } from "../bytes.js";
import { JsonObject, parse, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import { DCAP_WASM_SHA256 } from "./pin.js";

export { DCAP_WASM_SHA256 };

interface Exports {
  memory: WebAssembly.Memory;
  dcap_alloc(len: number): number;
  dcap_free(ptr: number, len: number): void;
  dcap_output_ptr(): number;
  dcap_version(): number;
  dcap_collateral(ptr: number, len: number): number;
  dcap_verify(qp: number, ql: number, cp: number, cl: number, rp: number, rl: number, now: bigint): number;
  dcap_parse_quote(ptr: number, len: number): number;
  dcap_parse_pck_extension_from_pem(ptr: number, len: number): number;
  dcap_collateral_plan(ptr: number, len: number): number;
  dcap_collateral_assemble(ptr: number, len: number): number;
}

/** The module trapped (a Rust panic): no answer. A new instance serves the next call. */
export class DcapTrap extends Error {}

/** The module is not loaded (``loadDcap`` was not called). */
export class DcapNotLoaded extends Error {}

let compiled: WebAssembly.Module | null = null;
let instance: Exports | null = null;

/**
 * Load the module from its bytes (``chutes-attest-web/dcap.wasm``), as an ArrayBuffer, a typed
 * array or a ``Response``. The bytes must hash to ``DCAP_WASM_SHA256``. Compiling needs
 * ``'wasm-unsafe-eval'`` in a page's or worker's Content-Security-Policy (not ``'unsafe-eval'``).
 */
export async function loadDcap(source: BufferSource | Response | PromiseLike<Response>): Promise<void> {
  const value = await source;
  let bytes: Uint8Array;
  if (value instanceof Uint8Array) bytes = value;
  else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
  else if (ArrayBuffer.isView(value)) bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  else {
    const response = value as Response;
    if (!response.ok) throw new Error(`the dcap module answered HTTP ${response.status}`);
    bytes = new Uint8Array(await response.arrayBuffer());
  }
  const digest = sha256Hex(bytes);
  if (digest !== DCAP_WASM_SHA256) throw new Error(`the dcap module is ${digest}, not the pinned ${DCAP_WASM_SHA256}`);
  const module = await WebAssembly.compile(bytes as BufferSource);
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error("the dcap module imports from its host");
  compiled = module;
  instance = null;
}

export function dcapLoaded(): boolean {
  return compiled !== null;
}

async function exportsOf(): Promise<Exports> {
  if (compiled === null) throw new DcapNotLoaded("the dcap-qvl module is not loaded (loadDcap)");
  if (instance === null) {
    const created = await WebAssembly.instantiate(compiled, {});
    instance = created.exports as unknown as Exports;
  }
  return instance;
}

async function call(name: keyof Exports, inputs: Uint8Array[], now?: bigint): Promise<JsonObject> {
  // From here to the end of the call nothing awaits, so no other call runs in between; a call
  // that resumes after another trapped gets the new instance.
  let exports = await exportsOf();
  while (exports !== instance) exports = await exportsOf();
  const pointers: [number, number][] = [];
  try {
    for (const input of inputs) {
      const length = Math.max(input.length, 1);
      const ptr = exports.dcap_alloc(length);
      new Uint8Array(exports.memory.buffer, ptr, input.length).set(input);
      pointers.push([ptr, length]);
    }
    const args: (number | bigint)[] = [];
    inputs.forEach((input, i) => args.push(pointers[i]![0], input.length));
    if (now !== undefined) args.push(now);
    const fn = exports[name] as unknown as (...a: (number | bigint)[]) => number;
    const length = fn(...args);
    const ptr = exports.dcap_output_ptr();
    const text = utf8Decode(new Uint8Array(exports.memory.buffer, ptr, length).slice());
    for (const [p, l] of pointers) exports.dcap_free(p, l);
    pointers.length = 0;
    const value = parse(text);
    if (!(value instanceof JsonObject)) throw new DcapTrap("the dcap module answered no object");
    return value;
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) {
      instance = null;
      throw new DcapTrap(`the dcap module trapped: ${error.message}`);
    }
    throw error;
  }
}

export async function dcapVersion(): Promise<string> {
  const out = await call("dcap_version", []);
  return out.get("version") as string;
}

/** ``QuoteCollateralV3.from_json(text)``: its fields, or ``{error}``. */
export async function dcapCollateral(text: string): Promise<{ collateral: JsonObject } | { error: string }> {
  const out = await call("dcap_collateral", [utf8Encode(text, true)]);
  if (out.get("ok") === true) return { collateral: out.get("collateral") as JsonObject };
  return { error: String(out.get("error")) };
}

/** ``verify_with_root_ca``: the verified report, or the binding's error text and its stage. */
export async function dcapVerify(
  raw: Uint8Array,
  collateralText: string,
  rootDer: Uint8Array,
  nowSecs: number,
): Promise<{ report: JsonValue } | { error: string; stage: string }> {
  const out = await call("dcap_verify", [raw, utf8Encode(collateralText, true), rootDer], BigInt(nowSecs));
  if (out.get("ok") === true) return { report: out.get("report")! };
  return { error: String(out.get("error")), stage: String(out.get("stage")) };
}

export interface ParsedQuote {
  isTdx: boolean;
  report: JsonObject | null;
  pckExtension: JsonObject | null;
}

export async function dcapParseQuote(raw: Uint8Array): Promise<ParsedQuote | { error: string }> {
  const out = await call("dcap_parse_quote", [raw]);
  if (out.get("ok") !== true) return { error: String(out.get("error")) };
  const report = out.get("report");
  const pck = out.get("pck_extension");
  return {
    isTdx: out.get("is_tdx") === true,
    report: report instanceof JsonObject ? report : null,
    pckExtension: pck instanceof JsonObject ? pck : null,
  };
}

export async function dcapParsePckExtensionFromPem(pem: Uint8Array): Promise<JsonObject | { error: string }> {
  const out = await call("dcap_parse_pck_extension_from_pem", [pem]);
  if (out.get("ok") !== true) return { error: String(out.get("error")) };
  return out.get("pck_extension") as JsonObject;
}

export interface CollateralPlan {
  pckCertificateChain: string;
  fmspc: string;
  ca: string;
  isSgx: boolean;
}

export async function dcapCollateralPlan(raw: Uint8Array): Promise<CollateralPlan | { error: string }> {
  const out = await call("dcap_collateral_plan", [raw]);
  if (out.get("ok") !== true) return { error: String(out.get("error")) };
  return {
    pckCertificateChain: out.get("pck_certificate_chain") as string,
    fmspc: out.get("fmspc") as string,
    ca: out.get("ca") as string,
    isSgx: out.get("is_sgx") === true,
  };
}

export interface FetchedCollateral {
  pckCrlIssuerChain: string;
  pckCrl: Uint8Array;
  tcbInfoIssuerChain: string;
  tcbBody: Uint8Array;
  qeIdentityIssuerChain: string;
  qeBody: Uint8Array;
  rootCaCrl: Uint8Array;
  rootCaCrlIsHexText: boolean;
  pckCertificateChain: string;
}

/** dcap-qvl's assembly of fetched collateral pieces, as its collateral JSON text. */
export async function dcapCollateralAssemble(fetched: FetchedCollateral): Promise<{ collateralJson: string } | { error: string }> {
  const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const input = JSON.stringify({
    pck_crl_issuer_chain: fetched.pckCrlIssuerChain,
    pck_crl: hex(fetched.pckCrl),
    tcb_info_issuer_chain: fetched.tcbInfoIssuerChain,
    tcb_body: hex(fetched.tcbBody),
    qe_identity_issuer_chain: fetched.qeIdentityIssuerChain,
    qe_body: hex(fetched.qeBody),
    root_ca_crl: hex(fetched.rootCaCrl),
    root_ca_crl_is_hex_text: fetched.rootCaCrlIsHexText,
    pck_certificate_chain: fetched.pckCertificateChain,
  });
  const out = await call("dcap_collateral_assemble", [utf8Encode(input, true)]);
  if (out.get("ok") !== true) return { error: String(out.get("error")) };
  return { collateralJson: out.get("collateral_json") as string };
}
