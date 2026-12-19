// A bring-your-own Intel TDX VM endpoint instance, checked in the browser before a page encrypts
// to its key: the exact-entry subset of chutes-vm-sdk's ``chutes/endpoint/vm_verify.py`` over the
// wire formats of chutes-vm-endpoint-gate's specification (4.1, ``/attest`` and REPORTDATA; 4.2,
// the signed measurement document). Intel DCAP and the TDX policy are the inference profile's
// (check I3). There is no firmware admission and no check of Google's provenance of the instance:
// the measurement document's signer pins exact registers, and the page pins the signer's key.

import { b64decodeValidate, b64encode } from "./b64.js";
import { asciiBytes, concat, equal, toHex, utf8Decode, utf8Encode } from "./bytes.js";
import { checkHardware, FAIL, offlineQuoteVerifier, PASS, type QuoteVerifier } from "./checks.js";
import { dcapLoaded } from "./dcap/dcap.js";
import { EvidenceError, parseTdxQuote, type TdxQuote } from "./evidence.js";
import type { Fetcher } from "./fetcher.js";
import { isList, isObject, parse, PyFloat, type JsonObject, type JsonValue } from "./json.js";
import { sha256Hex } from "./sha256.js";
import { collateralNextUpdates, type TdxVerdict } from "./tdx/verify.js";
import { collateralFor, createVerifierCache, DEFAULT_TIMEOUT_MS, Unavailable, type VerifierCache } from "./verify.js";

/** REPORTDATA = SHA-512(VM_ATTEST_TAG || 0x00 || nonce (32 bytes) || public key (1184 bytes)). */
export const VM_ATTEST_TAG = "chutes-tdx-endpoint-attest-v1";
export const VM_NONCE_BYTES = 32;
export const VM_E2E_PUBKEY_BYTES = 1184;
export const MAX_VM_LISTING_BYTES = 4 * 1024 * 1024;
export const MAX_VM_ATTEST_BYTES = 65536;
export const MAX_VM_QUOTE_BYTES = 32768;
export const MEASUREMENT_DOCUMENT_TYPE = "chutes.tdx-measurements.v1";
export const VM_MAX_AGE = 900;
const MAX_INSTANCES = 16;
const MAX_DOCUMENTS = 16;
const MAX_DOCUMENT_BYTES = 65536;
const MAX_ENTRIES = 32;
const MAX_TEMPLATE_EVENTS = 32;
const MAX_ROUTES = 64;
const MAX_ROUTE_PATH = 200;
const MAX_CALLERS = 64;
const MAX_DETAIL = 2000;
const GCE_ENDORSED = "gce-endorsed";
const ZERO_REGISTER = "0".repeat(96);
const GCE_ID_LIMIT = 1n << 64n;

// vm_verify.py's patterns (``re.fullmatch``), and the validator's route grammar and user ids.
const HEX64 = /^[0-9a-f]{64}$/;
const HEX96 = /^[0-9a-f]{96}$/;
const GCE_ID = /^[1-9][0-9]{0,19}$/;
const ZONE = /^[a-z]+(-[a-z]+)+[0-9]+-[a-z]$/;
const ZONE_REGION = /^([a-z]+(?:-[a-z]+)+[0-9]+)-[a-z]$/;
const REGION = /^[a-z]+(-[a-z]+)+[0-9]+$/;
const MACHINE_TYPE = /^[a-z][a-z0-9-]{0,62}$/;
const NONCE_TEXT = /^[A-Za-z0-9_-]{1,128}$/;
const ROUTE = /^(\/[a-z][a-z0-9_-]*)+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EXACT_FORM = ["machine_type", "mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"];
const FOLLOWING_FORM = ["machine_type", "mrtd", "rtmr0_template", "rtmr1", "rtmr2", "rtmr3"];

export const VM_ENDPOINT_CODES = [
  "ok",
  "listing_invalid",
  "not_listed",
  "attest_invalid",
  "quote_invalid",
  "debug",
  "tcb",
  "binding",
  "machine_type",
  "image",
  "measurements_unsigned",
  "measurements_unmatched",
  "unavailable",
  "timeout",
  "clock",
] as const;
export type VmEndpointCode = (typeof VM_ENDPOINT_CODES)[number];

/** The rows in the order they decide the code: the first failing row's code is the answer's. */
export const VM_ENDPOINT_ROWS = ["listing", "evidence", "quote", "binding", "vm", "measurements"] as const;
export type VmEndpointRowName = (typeof VM_ENDPOINT_ROWS)[number];

/** Bytes this check refuses: ``listing_invalid`` (``parseVmListing``) or ``attest_invalid``
 * (``readVmAttest``). */
export class VmEndpointError extends Error {
  readonly code: "listing_invalid" | "attest_invalid";
  constructor(code: "listing_invalid" | "attest_invalid", message: string) {
    super(message);
    this.code = code;
    this.name = "VmEndpointError";
  }
}

/** A measurement document that does not verify (spec 4.2 steps 1-5). */
export class DocumentRefused extends Error {
  readonly code: "document_too_large" | "document_signature_invalid" | "document_invalid" | "document_image_mismatch";
  constructor(code: DocumentRefused["code"], detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.name = "DocumentRefused";
  }
}

export interface VmListing {
  endpointId: string;
  ownerId: string;
  mode: "owner" | "isolated";
  routes: { path: string; stream: boolean }[];
  callers: string[];
  vm: { imageSha256: string; measurementKeySha256: string; machineType: string; region: string };
  /** The signed measurement documents, in the listing's order. */
  documents: { raw: Uint8Array; signatureB64: string; sha256: string }[];
  /** The instances, in the listing's order. */
  instances: { instanceId: string; projectNumber: string; zone: string; e2ePubkey: string; nonces: string[] }[];
  nonceExpiresIn: number;
}

export interface VmRegisters {
  mrtd: string;
  rtmr0: string;
  rtmr1: string;
  rtmr2: string;
  rtmr3: string;
}

export interface VmEndpointRow {
  row: VmEndpointRowName;
  /** ``not_run``: an earlier row failed in a way that leaves nothing to check. */
  status: "pass" | "fail" | "unproven" | "not_run";
  /** true on pass, false on fail, null when the row has no verdict. */
  ok: boolean | null;
  detail: string;
  code: VmEndpointCode | null;
}

export interface VmEndpointResult {
  /** true only with ``code`` ``ok``: encrypt to the listed key, and only until ``validUntil``. */
  verified: boolean;
  code: VmEndpointCode;
  /** The rows that failed or could not be decided, one line each (empty on a pass). */
  reason: string[];
  /** Unix milliseconds: the earliest of the verdict time plus the maximum age and the
   * collateral's next update; null unless verified. */
  validUntil: number | null;
  details: {
    instanceId: string;
    /** The VM's ``/attest`` key (base64), once its evidence has been read. */
    publicKeyB64: string | null;
    /** The quote's registers, lower-case hex (null without a TDX quote v4). */
    registers: VmRegisters | null;
    tcbStatus: string | null;
    advisoryIds: string[];
    matched: { documentIndex: number; documentSha256: string; entryIndex: number; machineType: string; imageSha256: string } | null;
    rows: VmEndpointRow[];
  };
}

// --------------------------------------------------------------------------- small readers

/** ``vm_verify.b64``: canonical standard base64 (padding, no whitespace, its bytes' one encoding)
 * of exactly ``size`` bytes, or of ``low``..``high``; else null. */
function canonicalB64(value: unknown, size?: number, high?: number): Uint8Array | null {
  if (typeof value !== "string" || value.length === 0) return null;
  let raw: Uint8Array;
  try {
    raw = b64decodeValidate(value);
  } catch {
    return null;
  }
  if (b64encode(raw) !== value) return null;
  if (size !== undefined) return raw.length === size ? raw : null;
  return raw.length >= 1 && (high === undefined || raw.length <= high) ? raw : null;
}

/** ``vm_verify.strict_json``: strict UTF-8 without a byte-order mark, JSON without a duplicate
 * key, NaN or Infinity. */
function strictJson(raw: Uint8Array): JsonValue {
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) throw new Error("a byte-order mark");
  return parse(utf8Decode(raw), { uniqueKeys: true, noConstants: true });
}

const gceId = (value: unknown): value is string => typeof value === "string" && GCE_ID.test(value) && BigInt(value) < GCE_ID_LIMIT;
const hex96 = (value: unknown): boolean => typeof value === "string" && HEX96.test(value);

function zoneRegion(zone: unknown): string | null {
  if (typeof zone !== "string" || !ZONE.test(zone)) return null;
  return ZONE_REGION.exec(zone)?.[1] ?? null;
}

function webCrypto(): SubtleCrypto {
  const value = globalThis.crypto?.subtle;
  if (value === undefined) throw new Unavailable("WebCrypto is not available (a secure context is needed)");
  return value;
}

/** REPORTDATA (64 bytes) = SHA-512("chutes-tdx-endpoint-attest-v1" || 0x00 || nonce || public key). */
export async function vmReportData(nonce: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
  if (!(nonce instanceof Uint8Array) || nonce.length !== VM_NONCE_BYTES) throw new RangeError(`the nonce is ${VM_NONCE_BYTES} bytes`);
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== VM_E2E_PUBKEY_BYTES) throw new RangeError(`the public key is ${VM_E2E_PUBKEY_BYTES} bytes`);
  const message = concat(asciiBytes(VM_ATTEST_TAG), Uint8Array.of(0), nonce, publicKey);
  return new Uint8Array(await webCrypto().digest("SHA-512", message as BufferSource));
}

// ----------------------------------------------------------------------------- the listing

/**
 * The validator's listing of a TDX VM endpoint (``GET /endpoints/{id}/instances``, relayed byte for
 * byte), read as ``vm_verify.validate_listing`` reads it: at most 4 MiB of strict JSON; ``kind``
 * ``tdx_vm``; the owner, mode, routes and callers of the validator's rules; the ``vm`` block; 0 to
 * 16 measurement documents (canonical base64 of 1 to 65,536 bytes with their sha256); 1 to 16
 * instances, each a GCE instance id equal to its ``gce.instance_id``, a project number, a zone, a
 * 1184-byte E2E key and its nonces; ``nonce_expires_in`` in (0, 3600]. The listing must name
 * ``endpointId``, the endpoint the page asked for. Throws ``VmEndpointError`` (``listing_invalid``).
 */
export function parseVmListing(raw: Uint8Array | string, endpointId: string): VmListing {
  const bad = (message: string) => new VmEndpointError("listing_invalid", message);
  if (typeof endpointId !== "string") throw bad("the endpoint id the listing is read for is required");
  let bytes: Uint8Array;
  if (typeof raw === "string") {
    try {
      bytes = utf8Encode(raw);
    } catch {
      throw bad("the listing is not UTF-8 text");
    }
  } else if (raw instanceof Uint8Array) {
    bytes = raw;
  } else {
    throw bad("the listing is bytes or text");
  }
  if (bytes.length > MAX_VM_LISTING_BYTES) throw bad(`the listing is over ${MAX_VM_LISTING_BYTES} bytes`);
  let value: JsonValue;
  try {
    value = strictJson(bytes);
  } catch (error) {
    throw bad(`the listing is not strict JSON (${(error as Error).message.slice(0, 120)})`);
  }
  if (!isObject(value)) throw bad("the listing is not a JSON object");
  const id = value.get("endpoint_id");
  if (id !== endpointId) throw bad("the listing names another endpoint");
  if (value.get("kind") !== "tdx_vm") throw bad("the listing is not a TDX VM endpoint's");
  const owner = value.get("owner_id");
  if (typeof owner !== "string" || !UUID.test(owner)) throw bad("the listing names no owner user id");
  const mode = value.get("mode");
  if (mode !== "owner" && mode !== "isolated") throw bad("the listing's mode is neither owner nor isolated");

  const routes = value.get("routes");
  if (!isList(routes) || routes.length < 1 || routes.length > MAX_ROUTES) throw bad(`listing.routes must list 1 to ${MAX_ROUTES} routes`);
  const paths = new Set<string>();
  const readRoutes = routes.map((route, index) => {
    if (!isObject(route) || route.size !== 2 || !route.has("path") || !route.has("stream")) throw bad(`listing.routes[${index}] must carry exactly the keys path, stream`);
    const path = route.get("path");
    if (typeof path !== "string" || path.length > MAX_ROUTE_PATH || !ROUTE.test(path)) throw bad(`listing.routes[${index}].path is not a declared endpoint path`);
    const stream = route.get("stream");
    if (typeof stream !== "boolean") throw bad(`listing.routes[${index}].stream must be true or false`);
    if (paths.has(path)) throw bad(`listing.routes repeats ${path}`);
    paths.add(path);
    return { path, stream };
  });

  const callers = value.get("callers");
  if (!isList(callers) || callers.length > MAX_CALLERS) throw bad(`listing.callers must list at most ${MAX_CALLERS} user ids`);
  callers.forEach((item, index) => {
    if (typeof item !== "string" || !UUID.test(item)) throw bad(`listing.callers[${index}] must be a lowercase hyphenated user id`);
  });
  const callerIds = callers as string[];
  if (new Set(callerIds).size !== callerIds.length) throw bad("listing.callers repeats a caller");
  if (mode === "isolated" && (callerIds.length === 0 || callerIds.includes(owner))) throw bad("listing.callers of an isolated endpoint lists 1 or more callers, never the owner");
  if (mode === "owner" && callerIds.length) throw bad("listing.callers of an owner-mode endpoint is empty");

  const vm = value.get("vm");
  if (
    !isObject(vm) ||
    !["image_sha256", "measurement_key_sha256", "machine_type", "region"].every((name) => vm.has(name)) ||
    typeof vm.get("image_sha256") !== "string" ||
    !HEX64.test(vm.get("image_sha256") as string) ||
    typeof vm.get("measurement_key_sha256") !== "string" ||
    !HEX64.test(vm.get("measurement_key_sha256") as string) ||
    typeof vm.get("machine_type") !== "string" ||
    !MACHINE_TYPE.test(vm.get("machine_type") as string) ||
    typeof vm.get("region") !== "string" ||
    !REGION.test(vm.get("region") as string)
  ) {
    throw bad("the listing's vm block is malformed");
  }

  const listed = value.get("measurements");
  if (!isList(listed) || listed.length > MAX_DOCUMENTS) throw bad(`the listing names more than ${MAX_DOCUMENTS} measurement documents`);
  const documents = listed.map((item) => {
    const document = isObject(item) ? canonicalB64(item.get("document_b64"), undefined, MAX_DOCUMENT_BYTES) : null;
    const signature = isObject(item) ? item.get("signature_b64") : undefined;
    if (document === null || typeof signature !== "string" || (item as JsonObject).get("document_sha256") !== sha256Hex(document)) {
      throw bad("a listed measurement document is malformed");
    }
    return { raw: document, signatureB64: signature, sha256: sha256Hex(document) };
  });

  const entries = value.get("instances");
  if (!isList(entries) || entries.length < 1 || entries.length > MAX_INSTANCES) throw bad(`the listing names 1 to ${MAX_INSTANCES} instances`);
  const seen = new Set<string>();
  const instances = entries.map((entry) => {
    const gce = isObject(entry) ? entry.get("gce") : undefined;
    const nonces = isObject(entry) ? entry.get("nonces") : undefined;
    const instanceId = isObject(entry) ? entry.get("instance_id") : undefined;
    if (
      !isObject(gce) ||
      gce.size !== 3 ||
      !["project_number", "zone", "instance_id"].every((name) => gce.has(name)) ||
      !gceId(instanceId) ||
      gce.get("instance_id") !== instanceId ||
      !gceId(gce.get("project_number")) ||
      zoneRegion(gce.get("zone")) === null ||
      canonicalB64((entry as JsonObject).get("e2e_pubkey"), VM_E2E_PUBKEY_BYTES) === null ||
      !isList(nonces) ||
      nonces.length === 0 ||
      nonces.some((n) => typeof n !== "string" || !NONCE_TEXT.test(n)) ||
      seen.has(instanceId)
    ) {
      throw bad("a listed instance is malformed");
    }
    seen.add(instanceId);
    return {
      instanceId,
      projectNumber: gce.get("project_number") as string,
      zone: gce.get("zone") as string,
      e2ePubkey: (entry as JsonObject).get("e2e_pubkey") as string,
      nonces: [...(nonces as string[])],
    };
  });

  // ``type(x) in (int, float)``: an integer (bool excluded) or a float, in (0, 3600].
  const expires = value.get("nonce_expires_in");
  const seconds = typeof expires === "number" ? expires : expires instanceof PyFloat ? expires.value : null;
  if (seconds === null || !(seconds > 0 && seconds <= 3600)) throw bad("the listing's nonce_expires_in is invalid");

  return {
    endpointId: id as string,
    ownerId: owner,
    mode,
    routes: readRoutes,
    callers: [...callerIds],
    vm: {
      imageSha256: vm.get("image_sha256") as string,
      measurementKeySha256: vm.get("measurement_key_sha256") as string,
      machineType: vm.get("machine_type") as string,
      region: vm.get("region") as string,
    },
    documents,
    instances,
    nonceExpiresIn: seconds,
  };
}

// ----------------------------------------------------------------------------- the evidence

/**
 * The VM's ``/attest`` body under the reader rules (spec 4.1, ``vm_verify.read_attest``): at most
 * 65,536 bytes of strict JSON, an object of exactly ``quote`` and ``public_key``, both canonical
 * base64, the quote 1 to 32,768 bytes and the key exactly 1184. Throws ``VmEndpointError``
 * (``attest_invalid``).
 */
export function readVmAttest(raw: Uint8Array): { quote: Uint8Array; publicKey: Uint8Array } {
  const bad = (message: string) => new VmEndpointError("attest_invalid", message);
  if (!(raw instanceof Uint8Array)) throw bad("the VM's /attest answer is bytes");
  if (raw.length > MAX_VM_ATTEST_BYTES) throw bad("the VM's /attest answer exceeds 65,536 bytes");
  let value: JsonValue;
  try {
    value = strictJson(raw);
  } catch {
    throw bad("the VM's /attest answer is not strict JSON");
  }
  if (!isObject(value) || value.size !== 2 || !value.has("quote") || !value.has("public_key")) {
    throw bad("the VM's /attest answer is not exactly {quote, public_key}");
  }
  const quote = canonicalB64(value.get("quote"), undefined, MAX_VM_QUOTE_BYTES);
  const publicKey = canonicalB64(value.get("public_key"), VM_E2E_PUBKEY_BYTES);
  if (quote === null || publicKey === null) {
    throw bad("the VM's /attest quote (1 to 32,768 bytes) or public key (1184 bytes) is not canonical base64 of its size");
  }
  return { quote, publicKey };
}

// --------------------------------------------------------------------- measurement documents

/** ``object`` has exactly the members ``names`` (keys are unique in strict JSON). */
const exactly = (object: JsonObject, names: readonly string[]): boolean => object.size === names.length && names.every((name) => object.has(name));

function entryOk(entry: JsonValue): boolean {
  if (!isObject(entry)) return false;
  const machine = entry.get("machine_type");
  if (typeof machine !== "string" || !MACHINE_TYPE.test(machine)) return false;
  if (!hex96(entry.get("rtmr1")) || !hex96(entry.get("rtmr2"))) return false;
  if (!entry.has("rtmr3") || (entry.get("rtmr3") !== null && !hex96(entry.get("rtmr3")))) return false;
  if (exactly(entry, EXACT_FORM)) return hex96(entry.get("mrtd")) && hex96(entry.get("rtmr0"));
  if (exactly(entry, FOLLOWING_FORM)) {
    const template = entry.get("rtmr0_template");
    if (entry.get("mrtd") !== GCE_ENDORSED || !isObject(template) || !exactly(template, ["before_cfv", "after_cfv"])) return false;
    const after = template.get("after_cfv");
    return hex96(template.get("before_cfv")) && isList(after) && after.length >= 1 && after.length <= MAX_TEMPLATE_EVENTS && after.every(hex96);
  }
  return false;
}

/** The pinned keys (B64 of 32 raw bytes) as WebCrypto Ed25519 verification keys. Throws
 * ``Unavailable`` when a key is not one or this browser's WebCrypto has no Ed25519. */
export async function importMeasurementKeys(keys: readonly string[]): Promise<CryptoKey[]> {
  if (!Array.isArray(keys) || keys.length === 0) throw new Unavailable("no measurement key is pinned");
  const out: CryptoKey[] = [];
  for (const [index, key] of keys.entries()) {
    const raw = canonicalB64(key, 32);
    if (raw === null) throw new Unavailable(`pinned measurement key ${index} is not canonical base64 of 32 bytes`);
    try {
      out.push(await webCrypto().importKey("raw", raw as BufferSource, { name: "Ed25519" }, false, ["verify"]));
    } catch (error) {
      if (error instanceof Unavailable) throw error;
      throw new Unavailable(`pinned measurement key ${index} cannot be used as an Ed25519 key here (${(error as Error).name})`);
    }
  }
  return out;
}

/**
 * Spec 4.2 steps 1-5 (``vm_verify.parse_document``) under any of ``keys``: the size; the Ed25519
 * signature (64 bytes, canonical base64) over the exact bytes, nothing parsed before it verifies;
 * strict JSON of exactly ``{type, image_sha256, accept}``; 1 to 32 entries of either form, none
 * with an all-zero RTMR2; ``image_sha256`` the endpoint's. Returns the entries or throws
 * ``DocumentRefused``.
 */
export async function parseMeasurementDocument(raw: Uint8Array, signatureB64: unknown, keys: readonly CryptoKey[], imageSha256: string): Promise<JsonObject[]> {
  if (!(raw instanceof Uint8Array) || raw.length === 0) throw new DocumentRefused("document_invalid", "the document is empty");
  if (raw.length > MAX_DOCUMENT_BYTES) throw new DocumentRefused("document_too_large");
  const signature = canonicalB64(signatureB64, 64);
  if (signature === null) throw new DocumentRefused("document_signature_invalid", "the signature is not canonical base64 of 64 bytes");
  let signed = false;
  for (const key of keys) {
    try {
      signed = await webCrypto().verify({ name: "Ed25519" }, key, signature as BufferSource, raw as BufferSource);
    } catch (error) {
      if (error instanceof Unavailable) throw error;
      signed = false;
    }
    if (signed) break;
  }
  if (!signed) throw new DocumentRefused("document_signature_invalid", "no pinned key verifies its signature over its exact bytes");
  let value: JsonValue;
  try {
    value = strictJson(raw);
  } catch {
    throw new DocumentRefused("document_invalid", "not strict JSON");
  }
  if (!isObject(value) || value.size !== 3 || !value.has("type") || !value.has("image_sha256") || !value.has("accept")) {
    throw new DocumentRefused("document_invalid", "not exactly {type, image_sha256, accept}");
  }
  const entries = value.get("accept");
  const image = value.get("image_sha256");
  if (
    value.get("type") !== MEASUREMENT_DOCUMENT_TYPE ||
    typeof image !== "string" ||
    !HEX64.test(image) ||
    !isList(entries) ||
    entries.length < 1 ||
    entries.length > MAX_ENTRIES ||
    !entries.every(entryOk)
  ) {
    throw new DocumentRefused("document_invalid", "its type, image_sha256 or entries are malformed");
  }
  if ((entries as JsonObject[]).some((entry) => entry.get("rtmr2") === ZERO_REGISTER)) {
    throw new DocumentRefused("document_invalid", "an entry's rtmr2 is all zero: no boot loader measurement reached it");
  }
  if (image !== imageSha256) throw new DocumentRefused("document_image_mismatch");
  return entries as JsonObject[];
}

/**
 * The match over the verified documents (null for one that did not verify), in listing order:
 * entries in document order, only those of ``machineType``, and only exact entries (MRTD, RTMR0,
 * RTMR1 and RTMR2 equal; RTMR3 equal unless null). A firmware-following entry never matches here.
 * ``vm_verify.match`` with an admission that admits exact entries only.
 */
export function matchExact(
  documents: readonly (readonly JsonObject[] | null)[],
  machineType: string,
  observed: VmRegisters,
): { documentIndex: number; entryIndex: number } | "measurements_unsigned" | "measurements_unmatched" {
  if (documents.every((entries) => entries === null)) return "measurements_unsigned";
  for (const [documentIndex, entries] of documents.entries()) {
    if (entries === null) continue;
    for (const [entryIndex, entry] of entries.entries()) {
      if (entry.get("machine_type") !== machineType) continue;
      if (entry.get("rtmr1") !== observed.rtmr1 || entry.get("rtmr2") !== observed.rtmr2) continue;
      const rtmr3 = entry.get("rtmr3");
      if (rtmr3 !== null && rtmr3 !== observed.rtmr3) continue;
      if (!entry.has("rtmr0")) continue;
      if (entry.get("mrtd") === observed.mrtd && entry.get("rtmr0") === observed.rtmr0) return { documentIndex, entryIndex };
    }
  }
  return "measurements_unmatched";
}

// ------------------------------------------------------------------------------ the rows

export interface VmEvaluateArgs {
  /** The listing as ``parseVmListing`` read it for ``endpointId``, or its bytes. */
  listing: VmListing | Uint8Array | string;
  /** The endpoint the page asked for: the listing must name it. */
  endpointId: string;
  instanceId: string;
  /** The VM's ``/attest`` body as relayed. */
  attest: Uint8Array;
  /** The 32 random bytes this client asked the evidence for. */
  nonce: Uint8Array;
  /** Pinned Ed25519 public keys of the measurement documents' signer (B64 of 32 raw bytes). */
  measurementKeys: readonly string[];
  /** Pinned machine types the endpoint may run on. */
  machineTypes: readonly string[];
  /** Pinned images (the listing's ``vm.image_sha256``, lower-case hex); absent: not checked. */
  imageSha256s?: readonly string[];
  /** The quote's DCAP collateral (dcap-qvl's collateral JSON), when not fetched. */
  collateral?: unknown;
  /** Fetches the quote's collateral (throws ``Unavailable`` with the reason, the quote row's
   * detail); asked only for a TDX quote v4 without DEBUG whose evidence carries the listed key.
   * Takes precedence over ``collateral``. */
  fetchCollateral?: (quote: Uint8Array) => Promise<unknown>;
  /** Unix milliseconds: the time Intel's answers are judged at and the verdict expires against. */
  at: number;
  /** Unix milliseconds: when the evidence was fetched (at most ``at``; default ``at``). The verdict
   * is dated from it. */
  fetchedAt?: number;
  /** Seconds a pass stays valid at most (1 to 900, default 900). */
  maxAge?: number;
  verifyQuote?: QuoteVerifier;
}

function rowsFresh(): Map<VmEndpointRowName, VmEndpointRow> {
  return new Map(VM_ENDPOINT_ROWS.map((row) => [row, { row, status: "not_run", ok: null, detail: "", code: null }]));
}

function answer(instanceId: string, rows: Map<VmEndpointRowName, VmEndpointRow>, extra: Partial<VmEndpointResult["details"]> = {}, override?: { code: VmEndpointCode; reason: string }): VmEndpointResult {
  const list = VM_ENDPOINT_ROWS.map((name) => rows.get(name)!);
  const failing = list.filter((row) => row.status === "fail");
  const open = list.filter((row) => row.status !== "pass" && row.status !== "fail");
  let code: VmEndpointCode;
  let reason: string[];
  if (override !== undefined) {
    code = override.code;
    reason = [override.reason.slice(0, MAX_DETAIL)];
  } else if (failing.length) {
    code = failing[0]!.code!;
    reason = list.filter((row) => row.status === "fail" || row.status === "unproven").map((row) => `${row.row}: ${row.detail}`.slice(0, MAX_DETAIL));
  } else if (open.length) {
    code = "unavailable";
    reason = open.map((row) => `${row.row}: ${row.detail || "not run"}`.slice(0, MAX_DETAIL));
  } else {
    code = "ok";
    reason = [];
  }
  return {
    verified: code === "ok",
    code,
    reason,
    validUntil: null,
    details: {
      instanceId: String(instanceId),
      publicKeyB64: null,
      registers: null,
      tcbStatus: null,
      advisoryIds: [],
      matched: null,
      rows: list,
      ...extra,
    },
  };
}

/** A refusal before any row ran (configuration, listing, time-out): every row ``not_run``. */
export function vmRefusal(instanceId: string, code: VmEndpointCode, reason: string): VmEndpointResult {
  const rows = rowsFresh();
  if (code === "listing_invalid") Object.assign(rows.get("listing")!, { status: "fail", ok: false, detail: reason.slice(0, MAX_DETAIL), code });
  return answer(instanceId, rows, {}, { code, reason });
}

function looksLikeListing(value: unknown): value is VmListing {
  if (typeof value !== "object" || value === null) return false;
  const listing = value as Partial<VmListing>;
  return (
    typeof listing.endpointId === "string" &&
    Array.isArray(listing.instances) &&
    Array.isArray(listing.documents) &&
    typeof listing.vm === "object" &&
    listing.vm !== null &&
    typeof listing.vm.machineType === "string" &&
    typeof listing.vm.imageSha256 === "string" &&
    typeof listing.vm.measurementKeySha256 === "string"
  );
}

/** The listing for ``endpointId``: its bytes read by ``parseVmListing``, or a listing it read for
 * that endpoint; else the reason it is refused (``listing_invalid``). */
function listingFor(value: VmEvaluateArgs["listing"], endpointId: string): VmListing | string {
  if (value instanceof Uint8Array || typeof value === "string") {
    try {
      return parseVmListing(value, endpointId);
    } catch (error) {
      if (error instanceof VmEndpointError) return error.message;
      throw error;
    }
  }
  if (!looksLikeListing(value)) return "the listing is neither its bytes nor what parseVmListing returns";
  if (value.endpointId !== endpointId) return `the listing was read for endpoint ${value.endpointId.slice(0, 64)}, not ${String(endpointId).slice(0, 64)}`;
  return value;
}

/**
 * Every row for one listed instance, given the VM's evidence for this client's nonce (the pure
 * part of ``verifyVmEndpointInstance``; collateral given or fetched through ``fetchCollateral``).
 * Never throws for what the listing, the VM or a service supplies; a configuration the check cannot
 * use (keys, machine types, nonce, maximum age) is ``unavailable``.
 */
export async function evaluateVmEndpoint(args: VmEvaluateArgs): Promise<VmEndpointResult> {
  const instanceId = args.instanceId;
  const maxAge = args.maxAge ?? VM_MAX_AGE;
  if (!Number.isInteger(maxAge) || maxAge < 1 || maxAge > VM_MAX_AGE) return vmRefusal(instanceId, "unavailable", `the maximum age is 1 to ${VM_MAX_AGE} seconds`);
  if (!(args.nonce instanceof Uint8Array) || args.nonce.length !== VM_NONCE_BYTES) return vmRefusal(instanceId, "unavailable", `the nonce is the ${VM_NONCE_BYTES} random bytes the evidence was asked for`);
  if (!Array.isArray(args.machineTypes) || args.machineTypes.length === 0 || args.machineTypes.some((m) => typeof m !== "string")) {
    return vmRefusal(instanceId, "unavailable", "no machine type is pinned");
  }
  const images = args.imageSha256s;
  if (images !== undefined && (!Array.isArray(images) || images.some((image) => typeof image !== "string" || !HEX64.test(image)))) {
    return vmRefusal(instanceId, "unavailable", "the pinned images are a list of image sha256s (64 lower-case hex)");
  }
  const at = args.at;
  const fetchedAt = Math.min(args.fetchedAt ?? at, at);
  if (!Number.isFinite(at) || !Number.isFinite(fetchedAt)) return vmRefusal(instanceId, "unavailable", "the verification and fetch times must be times");
  let keys: CryptoKey[];
  try {
    keys = await importMeasurementKeys(args.measurementKeys);
  } catch (error) {
    if (error instanceof Unavailable) return vmRefusal(instanceId, "unavailable", error.message);
    throw error;
  }
  const listing = listingFor(args.listing, args.endpointId);
  if (typeof listing === "string") return vmRefusal(instanceId, "listing_invalid", listing);
  const rows = rowsFresh();
  const details: Partial<VmEndpointResult["details"]> = {};
  const set = (name: VmEndpointRowName, status: VmEndpointRow["status"], detail: string, code: VmEndpointCode | null = null) =>
    Object.assign(rows.get(name)!, { status, ok: status === "pass" ? true : status === "fail" ? false : null, detail: detail.slice(0, MAX_DETAIL), code: status === "fail" ? code : null });

  // listing: the instance is listed.
  const instance = listing.instances.find((item) => item.instanceId === instanceId);
  if (instance === undefined) {
    set("listing", "fail", `instance ${String(instanceId).slice(0, 64)} is not among the listing's ${listing.instances.length} instances`, "not_listed");
    return answer(instanceId, rows, details);
  }
  set("listing", "pass", `instance ${instance.instanceId} (project ${instance.projectNumber}, zone ${instance.zone}, as the listing names them); its E2E key and the endpoint's ${listing.documents.length} measurement document(s)`);

  // evidence: the reader rules, and the VM's key is the listed one.
  let evidence: { quote: Uint8Array; publicKey: Uint8Array };
  try {
    evidence = readVmAttest(args.attest);
  } catch (error) {
    if (!(error instanceof VmEndpointError)) throw error;
    set("evidence", "fail", error.message, "attest_invalid");
    return answer(instanceId, rows, details);
  }
  details.publicKeyB64 = b64encode(evidence.publicKey);
  if (details.publicKeyB64 !== instance.e2ePubkey) {
    set("evidence", "fail", "the VM's /attest key is not the E2E key the listing names for the instance", "not_listed");
    return answer(instanceId, rows, details);
  }
  set("evidence", "pass", `a ${evidence.quote.length}-byte quote and the listed ${VM_E2E_PUBKEY_BYTES}-byte E2E key`);

  // quote: a TDX quote v4, DEBUG clear, Intel DCAP and the TDX policy (the inference profile's I3).
  let quote: TdxQuote | null = null;
  try {
    quote = parseTdxQuote(evidence.quote);
  } catch (error) {
    if (!(error instanceof EvidenceError)) throw error;
    set("quote", "fail", `the quote is refused: ${error.message}`, "quote_invalid");
  }
  if (quote !== null && quote.version !== 4) {
    set("quote", "fail", `a TDX quote v${quote.version}: a VM endpoint's quote is v4`, "quote_invalid");
    quote = null;
  }
  let collateral: unknown = null;
  if (quote !== null) {
    details.registers = {
      mrtd: quote.mrtd.toLowerCase(),
      rtmr0: quote.rtmr0.toLowerCase(),
      rtmr1: quote.rtmr1.toLowerCase(),
      rtmr2: quote.rtmr2.toLowerCase(),
      rtmr3: quote.rtmr3.toLowerCase(),
    };
    let fetchProblem: string | null = null;
    if (!quote.debug) {
      if (args.fetchCollateral !== undefined) {
        try {
          collateral = await args.fetchCollateral(quote.raw);
        } catch (error) {
          if (!(error instanceof Unavailable)) throw error;
          fetchProblem = error.message;
        }
      } else {
        collateral = args.collateral ?? null;
      }
    }
    if (fetchProblem !== null) {
      set("quote", "unproven", fetchProblem);
    } else {
      let verdict: TdxVerdict | null = null;
      const base = args.verifyQuote ?? offlineQuoteVerifier();
      const capture: QuoteVerifier = async (raw, value, nowSecs) => (verdict = await base(raw, value, nowSecs));
      const [check, status] = await checkHardware(quote, collateral, at, capture);
      details.tcbStatus = status;
      const ids = (verdict as TdxVerdict | null)?.verified.get("advisory_ids");
      details.advisoryIds = Array.isArray(ids) ? ids.filter((item): item is string => typeof item === "string") : [];
      if (check.result === PASS) set("quote", "pass", check.detail);
      else if (check.result === FAIL) set("quote", "fail", check.detail, (check.code ?? "quote_invalid") as VmEndpointCode);
      else set("quote", "unproven", check.detail);
    }

    // binding: REPORTDATA over this client's nonce and the listed key.
    const expected = await vmReportData(args.nonce, evidence.publicKey);
    if (equal(quote.reportData, expected)) {
      set("binding", "pass", "REPORTDATA = SHA-512(tag, 0x00, this client's nonce, the key): the quote binds this client's fresh nonce and the listed E2E key");
    } else {
      set("binding", "fail", `REPORTDATA ${toHex(quote.reportData.subarray(0, 8))}... is not SHA-512(tag, 0x00, this client's nonce, the listed key) ${toHex(expected.subarray(0, 8))}...`, "binding");
    }
  }

  // vm: the listing's machine type is a pinned one, and so is its image when the page pins images.
  const image = listing.vm.imageSha256;
  if (!args.machineTypes.includes(listing.vm.machineType)) {
    set("vm", "fail", `the listing's machine type ${listing.vm.machineType} is not pinned (${args.machineTypes.join(", ").slice(0, 200)})`, "machine_type");
  } else if (images !== undefined && !images.includes(image)) {
    set("vm", "fail", `machine type ${listing.vm.machineType} is pinned; the listing's image ${image.slice(0, 16)}... is not (${images.length} pinned)`, "image");
  } else {
    set("vm", "pass", `machine type ${listing.vm.machineType} is pinned; ` + (images === undefined ? `no image is pinned (image ${image.slice(0, 16)}...)` : `image ${image.slice(0, 16)}... is pinned`));
  }

  // measurements: the documents under the pinned keys, then the exact entries.
  const parsed: (JsonObject[] | null)[] = [];
  const notes: string[] = [];
  for (const [index, document] of listing.documents.entries()) {
    try {
      parsed.push(await parseMeasurementDocument(document.raw, document.signatureB64, keys, listing.vm.imageSha256));
    } catch (error) {
      if (!(error instanceof DocumentRefused)) throw error;
      parsed.push(null);
      notes.push(`document ${index}: ${error.code}`);
    }
  }
  if (parsed.every((entries) => entries === null)) {
    // The keys were checked above (canonical base64 of 32 bytes); their fingerprints only name a
    // likely cause in the detail.
    const pinned = args.measurementKeys.some((key) => sha256Hex(b64decodeValidate(key)) === listing.vm.measurementKeySha256);
    set(
      "measurements",
      "fail",
      `no listed document verifies under a pinned key for image ${listing.vm.imageSha256.slice(0, 16)}...` +
        (notes.length ? ` (${notes.join("; ")})` : " (none is listed)") +
        (pinned ? "" : `; the listing's measurement key ${listing.vm.measurementKeySha256.slice(0, 16)}... is not a pinned key`),
      "measurements_unsigned",
    );
  } else if (details.registers) {
    const outcome = matchExact(parsed, listing.vm.machineType, details.registers);
    if (typeof outcome === "string") {
      set("measurements", "fail", `no exact ${listing.vm.machineType} entry of the verified documents matches the quote's MRTD and RTMR0-3`, outcome);
    } else {
      const document = listing.documents[outcome.documentIndex]!;
      const entry = parsed[outcome.documentIndex]![outcome.entryIndex]!;
      details.matched = {
        documentIndex: outcome.documentIndex,
        documentSha256: document.sha256,
        entryIndex: outcome.entryIndex,
        machineType: entry.get("machine_type") as string,
        imageSha256: listing.vm.imageSha256,
      };
      set("measurements", "pass", `the quote's MRTD and RTMR0-3 match exact entry ${outcome.entryIndex} of document ${outcome.documentIndex}, signed by a pinned key for image ${listing.vm.imageSha256.slice(0, 16)}...`);
    }
  }

  const result = answer(instanceId, rows, details);
  if (result.code === "ok") {
    const validUntil = Math.min(fetchedAt + maxAge * 1000, ...collateralNextUpdates(collateral));
    if (validUntil <= at) {
      return { ...result, verified: false, code: "unavailable", reason: [`the evidence fetched at ${new Date(fetchedAt).toISOString()} is past its validity (maximum age or the collateral's next update)`] };
    }
    result.validUntil = validUntil;
  }
  return result;
}

// ------------------------------------------------------------------------- the page's call

export interface VmEndpointInput {
  /** The listing as ``parseVmListing`` read it, or its bytes (read here; ``listing_invalid`` when
   * they are refused). */
  listing: VmListing | Uint8Array | string;
  /** The endpoint the page asked for: the listing must name it (a parsed listing must have been
   * read for it). */
  endpointId: string;
  instanceId: string;
  /** The VM's ``/attest`` body as relayed (``GET .../evidence?instance_id=&nonce=``). */
  attest: Uint8Array;
  /** The 32 random bytes the browser sent as the nonce. */
  nonce: Uint8Array;
  /** When the evidence was fetched; the verdict is dated, and expires, from it. Default, and at
   * most: now. */
  fetchedAt?: Date | number;
}

export interface VmEndpointOptions {
  /** The measurement documents' signer keys the page pins: B64 of the raw 32-byte Ed25519 keys. */
  measurementKeys: string[];
  /** The machine types the page allows. */
  machineTypes: string[];
  /** The images the page allows (the listing's ``vm.image_sha256``, lower-case hex). Absent: any
   * image a pinned key signed a document for; an empty list refuses every listing (``image``). */
  imageSha256s?: string[];
  /** Every network request goes through it: Intel's collateral for the quote, nothing else. */
  fetcher: Fetcher;
  /** Intel's PCS or a PCCS (default ``https://api.trustedservices.intel.com``). */
  pccsUrl?: string;
  cache?: VerifierCache;
  /** The time Intel's answers are judged at. Default: now. */
  now?: Date | number;
  /** Seconds a pass stays valid at most (1 to 900, default 900). */
  maxAgeSeconds?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  allowAdvisories?: boolean;
  acceptedAdvisoryIds?: string[];
  /** Raise the floor of the collateral's ``tcbEvaluationDataNumber`` (default and minimum 19). */
  minTcbEvaluationDataNumber?: number;
}

const ms = (value: Date | number | undefined, fallback: number): number => (value === undefined ? fallback : value instanceof Date ? value.getTime() : value);

/**
 * Whether the E2E key a TDX VM endpoint's listing names for ``input.instanceId`` may be encrypted
 * to: the VM's ``/attest`` evidence for this client's nonce read under the reader rules, its key
 * the listed one; Intel DCAP and the TDX policy over collateral fetched through
 * ``options.fetcher``; REPORTDATA over the nonce and the key; the listing's machine type a pinned
 * one; the quote's registers an exact entry of a measurement document signed by a pinned key for
 * the listed image. Encrypt to the key only when ``verified`` is true, and only until
 * ``validUntil``. Never throws for what the listing, the VM or the services supply: every outcome
 * is an answer, and only ``ok`` admits.
 */
export async function verifyVmEndpointInstance(input: VmEndpointInput, options: VmEndpointOptions): Promise<VmEndpointResult> {
  const instanceId = String(input?.instanceId);
  if (typeof options?.fetcher !== "function") return vmRefusal(instanceId, "unavailable", "no fetcher is given");
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const outer = options.signal;
  const forward = () => controller.abort();
  if (outer?.aborted) controller.abort();
  outer?.addEventListener("abort", forward);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<VmEndpointResult>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(vmRefusal(instanceId, "timeout", `no answer within ${timeout / 1000} s`));
    }, timeout);
  });
  const run = async (): Promise<VmEndpointResult> => {
    const at = ms(options.now, Date.now());
    const cache = options.cache ?? createVerifierCache();
    const fetchCollateral = async (raw: Uint8Array): Promise<unknown> => {
      if (!dcapLoaded()) throw new Unavailable("Intel DCAP's module is not loaded: call loadDcap with its bytes before verifying");
      try {
        return await collateralFor(raw, { fetcher: options.fetcher, pccsUrl: options.pccsUrl, signal: controller.signal }, cache);
      } catch (error) {
        if (error instanceof Unavailable) throw new Unavailable(`Intel's collateral for the quote could not be fetched: ${error.message}`);
        throw error;
      }
    };
    return evaluateVmEndpoint({
      listing: input.listing,
      endpointId: input.endpointId,
      instanceId: input.instanceId,
      attest: input.attest,
      nonce: input.nonce,
      measurementKeys: options.measurementKeys,
      machineTypes: options.machineTypes,
      imageSha256s: options.imageSha256s,
      fetchCollateral,
      at,
      fetchedAt: ms(input.fetchedAt, at),
      maxAge: options.maxAgeSeconds ?? VM_MAX_AGE,
      verifyQuote: offlineQuoteVerifier({
        allowAdvisories: options.allowAdvisories,
        acceptedAdvisoryIds: options.acceptedAdvisoryIds,
        minTcbEvaluationDataNumber: options.minTcbEvaluationDataNumber,
      }),
    });
  };
  try {
    return await Promise.race([
      run().catch((error: unknown) => {
        if (error instanceof Unavailable) return vmRefusal(instanceId, "unavailable", error.message);
        return vmRefusal(instanceId, "unavailable", `could not verify: ${(error as Error)?.name ?? "error"}`);
      }),
      deadline,
    ]);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener("abort", forward);
  }
}
