// The TDX VM endpoint check's fixtures, without Node APIs (the browser test uses them too): the
// constants of the copied vectors (test/vm-endpoint/), the listing tools/vm_reference.py builds,
// and a stand-in for Intel's verifier (the vectors' synthetic quotes carry no Intel signature).

import { b64decodeValidate, b64encode } from "../src/b64.js";
import { concat, fromHex, toHex, utf8Encode } from "../src/bytes.js";
import type { QuoteVerifier } from "../src/checks.js";
import { parseTdxQuote } from "../src/evidence.js";
import { obj } from "../src/json.js";
import { sha256Hex } from "../src/sha256.js";
import { TdxQuoteRejected, VerifierUnavailable } from "../src/tdx/verify.js";

export const SECOND_INSTANCE = "5813945712345678902";
export const ENDPOINT_ID = "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e5f";
export const OWNER_ID = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d";
export const CALLER_ID = "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f5";

const TD = 48;
const OFFSETS: Record<string, number> = { mrtd: 136, rtmr0: 328, rtmr1: 376, rtmr2: 424, rtmr3: 472, report_data: 520, td_attributes: 120 };

/** ``raw`` with TD report fields overwritten (hex text or bytes, from the field's start). */
export function withFields(raw: Uint8Array, fields: Record<string, string | Uint8Array>): Uint8Array {
  const out = raw.slice();
  for (const [name, value] of Object.entries(fields)) out.set(typeof value === "string" ? fromHex(value) : value, TD + OFFSETS[name]!);
  return out;
}

export interface DocumentItem {
  document_b64: string;
  signature_b64: string;
  document_sha256: string;
}

export const documentItem = (document: Uint8Array, signature: string): DocumentItem => ({
  document_b64: b64encode(document),
  signature_b64: signature,
  document_sha256: sha256Hex(document),
});

export function registersOf(raw: Uint8Array): { mrtd: string; rtmr0: string; rtmr1: string; rtmr2: string; rtmr3: string } {
  const q = parseTdxQuote(raw);
  return { mrtd: q.mrtd.toLowerCase(), rtmr0: q.rtmr0.toLowerCase(), rtmr1: q.rtmr1.toLowerCase(), rtmr2: q.rtmr2.toLowerCase(), rtmr3: q.rtmr3.toLowerCase() };
}

/** Ed25519 over ``data`` with a 32-byte private seed (the vectors' test keys publish theirs). */
export async function signWithSeed(seedHex: string, data: Uint8Array): Promise<string> {
  const pkcs8 = concat(fromHex("302e020100300506032b657004220420"), fromHex(seedHex));
  const key = await crypto.subtle.importKey("pkcs8", pkcs8 as BufferSource, { name: "Ed25519" }, false, ["sign"]);
  return b64encode(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, data as BufferSource)));
}

/** A quote verifier that answers as ``spec`` says, in place of Intel DCAP (tools/vm_reference.py's
 * ``stand_in``): Intel's report is the quote's own TD report fields unless ``td10_change``, and the
 * policy's ``not_debug`` fails for a quote with DEBUG set, as Intel's report would say. */
export function standIn(spec: Record<string, any> = {}): QuoteVerifier {
  return async (raw) => {
    if (spec.raises === "unavailable") throw new VerifierUnavailable("stand-in: no verdict");
    if (spec.raises === "rejected") throw new TdxQuoteRejected("stand-in: refused");
    const q = parseTdxQuote(raw);
    const td10 = obj([
      ["mr_td", q.mrtd.toLowerCase()],
      ["rt_mr0", q.rtmr0.toLowerCase()],
      ["rt_mr1", q.rtmr1.toLowerCase()],
      ["rt_mr2", q.rtmr2.toLowerCase()],
      ["rt_mr3", q.rtmr3.toLowerCase()],
      ["report_data", toHex(q.reportData)],
      ["td_attributes", toHex(q.tdAttributes)],
    ]);
    for (const [field, value] of Object.entries((spec.td10_change ?? {}) as Record<string, string>)) td10.set(field, value);
    const failing = new Set<string>([...(spec.failing ?? []), ...(q.debug ? ["not_debug"] : [])]);
    return {
      verified: obj([["advisory_ids", [...(spec.advisory_ids ?? [])]]]),
      checks: ["tcb_status", "advisories", "td_attributes", "not_debug"].map((name) => ({ name, passed: !failing.has(name), detail: "stand-in" })),
      freshness: [],
      fallback: false,
      status: spec.status ?? "UpToDate",
      td10,
      passed: failing.size === 0,
    };
  };
}

/** The vectors' values: ``reportdata.json``, ``measurements.json`` and ``quote.json`` as parsed. */
export function vmFixtures(reportdata: any, measurements: any, quotes: any) {
  const key = (name: string) => measurements.keys[name];
  const quoteNamed = (name: string): Uint8Array => b64decodeValidate(quotes.quotes.find((q: { name: string }) => q.name === name).quote_b64);
  const case0 = measurements.document_cases[0];
  const fixtures = {
    REPORTDATA: reportdata,
    MEASUREMENTS: measurements,
    QUOTES: quotes,
    KEY1: key("measurement-key-1").public_key_b64 as string,
    KEY2: key("measurement-key-2").public_key_b64 as string,
    KEY1_FINGERPRINT: key("measurement-key-1").fingerprint_sha256 as string,
    IMAGE: measurements.image_sha256 as string,
    VM1: reportdata.keys["vm-1"].public_key_b64 as string,
    VM2: reportdata.keys["vm-2"].public_key_b64 as string,
    NONCE1: fromHex(quotes.nonce_hex),
    INSTANCE: quotes.instance as { project_number: string; zone: string; instance_id: string },
    DOC0: { document_b64: case0.document_b64, signature_b64: case0.signature_b64, document_sha256: case0.document_sha256 } as DocumentItem,
    PLAIN: quoteNamed("plain"),
    quoteNamed,
    sign: (keyName: "measurement-key-1" | "measurement-key-2", data: Uint8Array) => signWithSeed(key(keyName).ed25519_private_seed_hex, data),
    measurementDocument: (entries: unknown[], image: string = measurements.image_sha256): Uint8Array =>
      utf8Encode(JSON.stringify({ type: "chutes.tdx-measurements.v1", image_sha256: image, accept: entries })),
    attestBody: (quote: Uint8Array, publicKey: string = reportdata.keys["vm-1"].public_key_b64): Uint8Array =>
      utf8Encode(JSON.stringify({ quote: b64encode(quote), public_key: publicKey })),
    /** The listing tools/vm_reference.py builds: two instances (vm-1, vm-2), the vectors' exact document. */
    baseListing(): Record<string, any> {
      return {
        endpoint_id: ENDPOINT_ID,
        kind: "tdx_vm",
        owner_id: OWNER_ID,
        mode: "isolated",
        routes: [{ path: "/v1/search", stream: false }],
        callers: [CALLER_ID],
        vm: { image_sha256: fixtures.IMAGE, measurement_key_sha256: fixtures.KEY1_FINGERPRINT, machine_type: "c3-standard-4", region: "us-central1" },
        measurements: [{ ...fixtures.DOC0 }],
        instances: [
          {
            instance_id: fixtures.INSTANCE.instance_id,
            gce: { project_number: fixtures.INSTANCE.project_number, zone: fixtures.INSTANCE.zone, instance_id: fixtures.INSTANCE.instance_id },
            e2e_pubkey: fixtures.VM1,
            nonces: ["n0nce-AAAA_1", "n0nce-AAAA_2"],
          },
          {
            instance_id: SECOND_INSTANCE,
            gce: { project_number: fixtures.INSTANCE.project_number, zone: "us-central1-b", instance_id: SECOND_INSTANCE },
            e2e_pubkey: fixtures.VM2,
            nonces: ["n0nce-BBBB_1"],
          },
        ],
        nonce_expires_in: 300,
      };
    },
    listingBytes(value?: Record<string, any>): Uint8Array {
      return utf8Encode(JSON.stringify(value ?? fixtures.baseListing()));
    },
  };
  return fixtures;
}
