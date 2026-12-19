// The TDX VM endpoint check (src/vmEndpoint.ts) on the specification's vectors: chutes-vm-endpoint-
// gate's reportdata.json and chutes-tdx-measure's measurements.json and quote.json (copied into
// test/vm-endpoint/, sha256 against their upstream SHA256SUMS), the listing and /attest readers,
// a full pass and its changes, and the page's call with Intel's collateral fetched through the
// fetcher for a genuine GCP TDX quote.
//
// The pass: the vectors' synthetic quote binds nonce-1 and vm-1 and carries the registers of the
// vectors' exact entry, but no Intel signature, so Intel DCAP is a stand-in there (the rest of I3
// runs: DEBUG first, the TDX policy's codes, Intel's report against the parsed quote). Intel DCAP
// itself (dcap-qvl in WebAssembly, the pinned Intel root, the TDX policy) runs on the genuine GCP
// quote with its stored collateral, served through the fetcher as Intel's PCS serves it: its quote
// row passes, and its binding fails (its REPORTDATA was made for another purpose).

import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import { b64decodeValidate, b64encode } from "../src/b64.js";
import { fromHex, toHex, utf8Encode } from "../src/bytes.js";
import { sha256Hex } from "../src/sha256.js";
import type { FetchInit } from "../src/fetcher.js";
import { JsonObject, parse } from "../src/json.js";
import * as api from "../src/index.js";
import {
  DocumentRefused,
  evaluateVmEndpoint,
  importMeasurementKeys,
  matchExact,
  parseMeasurementDocument,
  parseVmListing,
  readVmAttest,
  verifyVmEndpointInstance,
  vmReportData,
  VmEndpointError,
  type VmEndpointOptions,
  type VmEvaluateArgs,
} from "../src/vmEndpoint.js";
import { ensureDcap } from "./vectors.js";
import * as v from "./vmVectors.js";

beforeAll(async () => {
  await ensureDcap();
});

describe("the vectors", () => {
  it("are the upstream files, byte for byte", () => {
    const lines = readFileSync(`${v.VECTORS}SOURCES`, "utf8").split("\n").filter((line) => line && !line.startsWith("#"));
    expect(lines.length).toBe(3);
    for (const line of lines) {
      const [digest, name, source] = line.split(/\s+/);
      expect([name, sha256Hex(new Uint8Array(readFileSync(`${v.VECTORS}${name}`)))]).toEqual([name, digest]);
      expect(source).toMatch(/^chutesai\/chutes-(vm-endpoint-gate|tdx-measure)@[0-9a-f]{40}$/);
    }
  });
});

describe("REPORTDATA (spec 4.1)", () => {
  it("is SHA-512(tag, 0x00, nonce, key) for every case", async () => {
    expect(v.REPORTDATA.cases.length).toBe(3);
    for (const item of v.REPORTDATA.cases) {
      const key = b64decodeValidate(v.REPORTDATA.keys[item.public_key].public_key_b64);
      expect(sha256Hex(key)).toBe(v.REPORTDATA.keys[item.public_key].public_key_sha256);
      expect(toHex(await vmReportData(fromHex(item.nonce_hex), key))).toBe(item.report_data_hex);
    }
    expect(toHex(utf8Encode(api.VM_ATTEST_TAG))).toBe(v.REPORTDATA.tag_hex);
  });

  it("is none of the wrong forms", async () => {
    const first = v.REPORTDATA.cases[0];
    const value = toHex(await vmReportData(fromHex(first.nonce_hex), b64decodeValidate(v.VM1)));
    expect(v.REPORTDATA.wrong_forms_for_cases_0.length).toBe(6);
    for (const item of v.REPORTDATA.wrong_forms_for_cases_0) expect(item.report_data_hex).not.toBe(value);
  });

  it("takes a 32-byte nonce and a 1184-byte key", async () => {
    await expect(vmReportData(new Uint8Array(31), b64decodeValidate(v.VM1))).rejects.toThrow(RangeError);
    await expect(vmReportData(v.NONCE1, new Uint8Array(1183))).rejects.toThrow(RangeError);
  });

  it("is what the vectors' plain quote binds, with their registers", async () => {
    const registers = v.registersOf(v.PLAIN);
    expect(registers).toEqual(v.QUOTES.registers_hex);
    const reportData = v.PLAIN.subarray(48 + 520, 48 + 584);
    expect(toHex(reportData)).toBe(v.REPORTDATA.cases[0].report_data_hex);
    expect(v.quoteNamed("debug")[48 + 120]! & 1).toBe(1);
    expect(v.PLAIN[48 + 120]! & 1).toBe(0);
  });
});

describe("the /attest reader (spec 4.1)", () => {
  it("reads an answer of the gate's shape", () => {
    const read = readVmAttest(v.attestBody(v.PLAIN));
    expect(read.quote).toEqual(v.PLAIN);
    expect(b64encode(read.publicKey)).toBe(v.VM1);
    expect(b64encode(b64decodeValidate(v.REPORTDATA.attest.answer_shape.public_key))).toBe(v.VM1);
  });

  it("refuses the gate's refused answers", () => {
    expect(v.REPORTDATA.attest.refused_answers.length).toBe(6);
    for (const item of v.REPORTDATA.attest.refused_answers) {
      expect(() => readVmAttest(utf8Encode(JSON.stringify(item.answer)))).toThrow(VmEndpointError);
      try {
        readVmAttest(utf8Encode(JSON.stringify(item.answer)));
      } catch (error) {
        expect((error as VmEndpointError).code).toBe("attest_invalid");
      }
    }
  });

  it("bounds the answer at 65,536 bytes and the quote at 32,768", () => {
    const body = v.attestBody(v.PLAIN);
    const padded = (n: number) => utf8Encode(new TextDecoder().decode(body) + " ".repeat(n - body.length));
    expect(() => readVmAttest(padded(65536))).not.toThrow();
    expect(() => readVmAttest(padded(65537))).toThrow(/exceeds 65,536 bytes/);
    const big = new Uint8Array(32768);
    big.set(v.PLAIN);
    expect(() => readVmAttest(v.attestBody(big))).not.toThrow();
    expect(() => readVmAttest(v.attestBody(new Uint8Array(32769)))).toThrow(VmEndpointError);
  });

  it("refuses duplicate keys, a byte-order mark and anything but bytes", () => {
    const text = new TextDecoder().decode(v.attestBody(v.PLAIN));
    expect(() => readVmAttest(utf8Encode(text.slice(0, -1) + ',"quote":"AAAA"}'))).toThrow(VmEndpointError);
    expect(() => readVmAttest(utf8Encode("﻿" + text))).toThrow(VmEndpointError);
    expect(() => readVmAttest(text as unknown as Uint8Array)).toThrow(VmEndpointError);
  });
});

describe("the measurement documents (spec 4.2)", () => {
  it("verify as chutes-tdx-measure's document cases say", async () => {
    const [key1] = await importMeasurementKeys([v.KEY1]);
    expect(v.MEASUREMENTS.document_cases.length).toBe(17);
    for (const item of v.MEASUREMENTS.document_cases) {
      expect(item.verify_with).toBe("measurement-key-1");
      const raw = b64decodeValidate(item.document_b64);
      expect(sha256Hex(raw)).toBe(item.document_sha256);
      let got: unknown;
      try {
        got = { entries: (await parseMeasurementDocument(raw, item.signature_b64, [key1!], item.endpoint_image_sha256)).length };
      } catch (error) {
        if (!(error instanceof DocumentRefused)) throw error;
        got = { refused: error.code };
      }
      expect([item.name, got]).toEqual([item.name, item.expect]);
    }
  });

  it("verify under any pinned key", async () => {
    const keys = await importMeasurementKeys([v.KEY1, v.KEY2]);
    const other = v.MEASUREMENTS.document_cases.find((c: { name: string }) => c.name === "signed by another key");
    const entries = await parseMeasurementDocument(b64decodeValidate(other.document_b64), other.signature_b64, keys, v.IMAGE);
    expect(entries.length).toBe(2);
  });

  it("match exact entries only, with no firmware admission (chutes-tdx-measure's match cases)", async () => {
    const [key1] = await importMeasurementKeys([v.KEY1]);
    // The SDK's verdict for each case (the vectors' ``expect``), and this check's: firmware-following
    // entries never match here, and there is no admission of the MRTD (the signer puts only
    // admitted MRTDs into exact entries).
    const want: Record<string, unknown> = {
      "exact form, c3-standard-4": { documentIndex: 0, entryIndex: 0 },
      "exact form, only MRTD differs": "measurements_unmatched",
      "exact form, only RTMR0 differs": "measurements_unmatched",
      "exact form, only RTMR1 differs": "measurements_unmatched",
      "exact form, only RTMR2 differs": "measurements_unmatched",
      "exact form, only RTMR3 differs": "measurements_unmatched",
      "exact form, MRTD not admitted (denied, below the floor or unendorsed)": { documentIndex: 0, entryIndex: 0 },
      "exact form, the c3-standard-8 entry on a c3-standard-8 endpoint": { documentIndex: 0, entryIndex: 1 },
      "exact form, the c3-standard-8 values on a c3-standard-4 endpoint": "measurements_unmatched",
      "firmware-following form, build A": "measurements_unmatched",
      "firmware-following form, two builds share the MRTD (A matches)": "measurements_unmatched",
      "firmware-following form, RTMR0 of build A but only build B admitted": "measurements_unmatched",
      "firmware-following form, MRTD not admitted": "measurements_unmatched",
      "firmware-following form with RTMR3 pinned, RTMR3 equal": "measurements_unmatched",
      "firmware-following form with RTMR3 pinned, RTMR3 differs": "measurements_unmatched",
      "two documents, the first invalid, the second matching": { documentIndex: 1, entryIndex: 0 },
      "two documents, both invalid": "measurements_unsigned",
    };
    expect(v.MEASUREMENTS.match_cases.length).toBe(17);
    for (const item of v.MEASUREMENTS.match_cases) {
      const documents = [];
      for (const d of item.documents) {
        try {
          documents.push(await parseMeasurementDocument(b64decodeValidate(d.document_b64), d.signature_b64, [key1!], v.IMAGE));
        } catch (error) {
          if (!(error instanceof DocumentRefused)) throw error;
          documents.push(null);
        }
      }
      const got = matchExact(documents, item.endpoint_machine_type, item.observed);
      expect([item.name, got]).toEqual([item.name, want[item.name]]);
      // Where the SDK accepts an exact entry, this check accepts the same one.
      const accepted = item.expect.accepted;
      if (accepted !== undefined && documents[accepted.document]![accepted.entry]!.has("rtmr0")) {
        expect(got).toEqual({ documentIndex: accepted.document, entryIndex: accepted.entry });
      }
    }
  });
});

describe("the listing reader", () => {
  it("reads the validator's listing", () => {
    const listing = parseVmListing(v.listingBytes(), v.ENDPOINT_ID);
    expect(listing.endpointId).toBe(v.ENDPOINT_ID);
    expect(listing.ownerId).toBe(v.OWNER_ID);
    expect(listing.mode).toBe("isolated");
    expect(listing.routes).toEqual([{ path: "/v1/search", stream: false }]);
    expect(listing.callers).toEqual([v.CALLER_ID]);
    expect(listing.vm).toEqual({ imageSha256: v.IMAGE, measurementKeySha256: v.KEY1_FINGERPRINT, machineType: "c3-standard-4", region: "us-central1" });
    expect(listing.documents.length).toBe(1);
    expect(listing.documents[0]!.sha256).toBe(v.DOC0.document_sha256);
    expect(b64encode(listing.documents[0]!.raw)).toBe(v.DOC0.document_b64);
    expect(listing.instances.map((i) => [i.instanceId, i.projectNumber, i.zone, i.e2ePubkey, i.nonces])).toEqual([
      [v.INSTANCE.instance_id, v.INSTANCE.project_number, v.INSTANCE.zone, v.VM1, ["n0nce-AAAA_1", "n0nce-AAAA_2"]],
      [v.SECOND_INSTANCE, v.INSTANCE.project_number, "us-central1-b", v.VM2, ["n0nce-BBBB_1"]],
    ]);
    expect(listing.nonceExpiresIn).toBe(300);
    expect(parseVmListing(new TextDecoder().decode(v.listingBytes()), v.ENDPOINT_ID).endpointId).toBe(v.ENDPOINT_ID);
  });

  it("requires the endpoint the page asked for", () => {
    expect(() => parseVmListing(v.listingBytes(), "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e50")).toThrow(/another endpoint/);
    expect(() => parseVmListing(v.listingBytes(), v.ENDPOINT_ID.toUpperCase())).toThrow(/another endpoint/);
    expect(() => parseVmListing(v.listingBytes(), undefined as unknown as string)).toThrow(/endpoint id the listing is read for is required/);
  });

  it("refuses more than 4 MiB, and anything not bytes or text, with listing_invalid", () => {
    const big = v.baseListing();
    big.padding = "x".repeat(4 * 1024 * 1024);
    for (const raw of [v.listingBytes(big), 42 as unknown as Uint8Array, "\ud800" as string, new Uint8Array([0xff])]) {
      let thrown: unknown = null;
      try {
        parseVmListing(raw, v.ENDPOINT_ID);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(VmEndpointError);
      expect((thrown as VmEndpointError).code).toBe("listing_invalid");
    }
  });

  it("throws nothing but VmEndpointError on changed bytes", () => {
    const base = v.listingBytes();
    let seed = 7;
    const next = () => (seed = (seed * 1103515245 + 12345) >>> 0);
    for (let round = 0; round < 300; round++) {
      const raw = base.slice();
      for (let i = 0; i < 1 + (next() % 4); i++) raw[next() % raw.length] = next() & 0xff;
      try {
        parseVmListing(raw, v.ENDPOINT_ID);
      } catch (error) {
        expect(error).toBeInstanceOf(VmEndpointError);
      }
    }
  });
});

function args(overrides: Partial<VmEvaluateArgs> = {}): VmEvaluateArgs {
  return {
    listing: parseVmListing(v.listingBytes(), v.ENDPOINT_ID),
    endpointId: v.ENDPOINT_ID,
    instanceId: v.INSTANCE.instance_id,
    attest: v.attestBody(v.PLAIN),
    nonce: v.NONCE1,
    measurementKeys: [v.KEY1],
    machineTypes: ["c3-standard-4"],
    collateral: v.GCP_COLLATERAL,
    at: v.GCP_AT,
    verifyQuote: v.standIn(),
    ...overrides,
  };
}

describe("a listed instance (Intel's verifier a stand-in)", () => {
  it("passes: listed, its key, a TDX quote v4 without DEBUG, REPORTDATA, a pinned machine type, an exact signed entry", async () => {
    const result = await evaluateVmEndpoint(args());
    expect([result.verified, result.code, result.reason]).toEqual([true, "ok", []]);
    expect(result.validUntil).toBe(v.GCP_AT + 900_000);
    expect(result.details.rows.map((r) => [r.row, r.status, r.ok, r.code])).toEqual([
      ["listing", "pass", true, null],
      ["evidence", "pass", true, null],
      ["quote", "pass", true, null],
      ["binding", "pass", true, null],
      ["vm", "pass", true, null],
      ["measurements", "pass", true, null],
    ]);
    expect(result.details.publicKeyB64).toBe(v.VM1);
    expect(result.details.registers).toEqual(v.QUOTES.registers_hex);
    expect(result.details.tcbStatus).toBe("UpToDate");
    expect(result.details.matched).toEqual({ documentIndex: 0, documentSha256: v.DOC0.document_sha256, entryIndex: 0, machineType: "c3-standard-4", imageSha256: v.IMAGE });
  });

  it("dates the pass from the fetch and keeps it at most maxAge", async () => {
    expect((await evaluateVmEndpoint(args({ fetchedAt: v.GCP_AT - 600_000 }))).validUntil).toBe(v.GCP_AT + 300_000);
    expect((await evaluateVmEndpoint(args({ maxAge: 60 }))).validUntil).toBe(v.GCP_AT + 60_000);
    const stale = await evaluateVmEndpoint(args({ fetchedAt: v.GCP_AT - 900_000 }));
    expect([stale.verified, stale.code]).toEqual([false, "unavailable"]);
    // Never later than the collateral's next update.
    const collateral = JSON.parse(v.GCP_COLLATERAL);
    const next = Math.min(Date.parse(JSON.parse(collateral.tcb_info).nextUpdate), Date.parse(JSON.parse(collateral.qe_identity).nextUpdate));
    const late = await evaluateVmEndpoint(args({ at: next - 60_000 }));
    expect([late.code, late.validUntil]).toEqual(["ok", next]);
  });

  for (const [name, overrides, code] of [
    ["another instance id", { instanceId: "5813945712345678903" }, "not_listed"],
    ["the VM's key is the other instance's", { attest: v.attestBody(v.PLAIN, v.VM2) }, "not_listed"],
    ["an /attest answer of three members", { attest: utf8Encode(JSON.stringify({ quote: b64encode(v.PLAIN), public_key: v.VM1, x: 1 })) }, "attest_invalid"],
    ["a DEBUG quote", { attest: v.attestBody(v.quoteNamed("debug")) }, "debug"],
    ["a TDX quote v5", { attest: v.attestBody(Uint8Array.of(5, 0, ...v.PLAIN.subarray(2))) }, "quote_invalid"],
    ["the TDX policy's TCB refusal", { verifyQuote: v.standIn({ failing: ["tcb_status"], status: "OutOfDate" }) }, "tcb"],
    ["Intel's report of another RTMR3", { verifyQuote: v.standIn({ td10_change: { rt_mr3: "ab".repeat(48) } }) }, "quote_invalid"],
    ["no verdict from Intel's verifier", { verifyQuote: v.standIn({ raises: "unavailable" }) }, "unavailable"],
    ["another nonce", { nonce: new Uint8Array(32) }, "binding"],
    ["a machine type not pinned", { machineTypes: ["c3-standard-8"] }, "machine_type"],
    ["another image pinned", { imageSha256s: ["23".repeat(32)] }, "image"],
    ["an empty image pin", { imageSha256s: [] }, "image"],
    ["a listing read for another endpoint", { endpointId: "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e50" }, "listing_invalid"],
    ["a listing's bytes of another endpoint", { listing: v.listingBytes(), endpointId: "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e50" }, "listing_invalid"],
    ["only another key pinned", { measurementKeys: [v.KEY2] }, "measurements_unsigned"],
    ["another RTMR2", { attest: v.attestBody(v.withFields(v.PLAIN, { rtmr2: "ab".repeat(48) })) }, "measurements_unmatched"],
  ] as [string, Partial<VmEvaluateArgs>, string][]) {
    it(`refuses ${name}: ${code}`, async () => {
      const result = await evaluateVmEndpoint(args(overrides));
      expect([result.verified, result.code, result.validUntil]).toEqual([false, code, null]);
      expect(result.reason.length).toBeGreaterThan(0);
    });
  }

  it("checks the image only when the page pins images", async () => {
    const pinned = await evaluateVmEndpoint(args({ imageSha256s: ["23".repeat(32), v.IMAGE] }));
    expect([pinned.code, pinned.details.rows[4]!.detail]).toEqual(["ok", `machine type c3-standard-4 is pinned; image ${v.IMAGE.slice(0, 16)}... is pinned`]);
    const open = await evaluateVmEndpoint(args());
    expect(open.details.rows[4]!.detail).toMatch(/no image is pinned/);
    // The machine type decides first.
    expect((await evaluateVmEndpoint(args({ machineTypes: ["c3-standard-8"], imageSha256s: [] }))).code).toBe("machine_type");
  });

  it("names an unpinned measurement key as the likely cause of unsigned documents", async () => {
    const result = await evaluateVmEndpoint(args({ measurementKeys: [v.KEY2] }));
    expect(result.reason.join("\n")).toMatch(/the listing's measurement key 640e821632bdb45b\.\.\. is not a pinned key/);
  });

  it("answers unavailable for a configuration it cannot use", async () => {
    for (const overrides of [
      { measurementKeys: [] },
      { measurementKeys: ["AAAA"] },
      { machineTypes: [] },
      { maxAge: 901 },
      { maxAge: 0 },
      { nonce: new Uint8Array(31) },
      { at: Number.NaN },
      { imageSha256s: [v.IMAGE.toUpperCase()] },
      { imageSha256s: v.IMAGE as unknown as string[] },
    ] as Partial<VmEvaluateArgs>[]) {
      const result = await evaluateVmEndpoint(args(overrides));
      expect([result.verified, result.code]).toEqual([false, "unavailable"]);
      expect(result.details.rows.every((r) => r.status === "not_run")).toBe(true);
    }
  });

  it("never throws for changed evidence", async () => {
    const base = v.attestBody(v.PLAIN);
    let seed = 11;
    const next = () => (seed = (seed * 1103515245 + 12345) >>> 0);
    for (let round = 0; round < 200; round++) {
      const raw = base.slice();
      for (let i = 0; i < 1 + (next() % 3); i++) raw[next() % raw.length] = next() & 0xff;
      const result = await evaluateVmEndpoint(args({ attest: raw }));
      expect(api.VM_ENDPOINT_CODES).toContain(result.code);
      expect(result.verified).toBe(result.code === "ok");
    }
  });
});

// Intel's PCS as a fetcher serves it, from the GCP quote's stored collateral.
interface Logged {
  url: string;
  init: FetchInit;
}

function response(status: number, body: Uint8Array, headers: Record<string, string> = {}) {
  const lower = new Map(Object.entries(headers).map(([k, value]) => [k.toLowerCase(), value]));
  return { status, headers: { get: (name: string) => lower.get(name.toLowerCase()) ?? null }, arrayBuffer: async () => body.slice().buffer };
}

function intel(log: Logged[], options: { fail?: boolean; hang?: boolean } = {}) {
  const collateral = parse(v.GCP_COLLATERAL) as JsonObject;
  const text = (name: string) => collateral.get(name) as string;
  const enc = (name: string) => encodeURIComponent(text(name));
  return async (url: string, init: FetchInit) => {
    log.push({ url, init });
    if (options.hang) return new Promise<never>(() => {});
    if (options.fail) throw new Error("connection refused");
    const path = url.replace(/^https:\/\/api\.trustedservices\.intel\.com/, "");
    if (path.startsWith("/sgx/certification/v4/pckcrl?")) return response(200, fromHex(text("pck_crl")), { "SGX-PCK-CRL-Issuer-Chain": enc("pck_crl_issuer_chain") });
    if (path.startsWith("/tdx/certification/v4/tcb?fmspc=")) {
      return response(200, utf8Encode(`{"tcbInfo":${text("tcb_info")},"signature":"${text("tcb_info_signature")}"}`), { "TCB-Info-Issuer-Chain": enc("tcb_info_issuer_chain") });
    }
    if (path.startsWith("/tdx/certification/v4/qe/identity")) {
      return response(200, utf8Encode(`{"enclaveIdentity":${text("qe_identity")},"signature":"${text("qe_identity_signature")}"}`), {
        "SGX-Enclave-Identity-Issuer-Chain": enc("qe_identity_issuer_chain"),
      });
    }
    if (url === "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der") return response(200, fromHex(text("root_ca_crl")));
    return response(404, new Uint8Array());
  };
}

async function genuineListing(): Promise<Uint8Array> {
  const registers = v.registersOf(v.GCP_QUOTE);
  const document = v.measurementDocument([{ machine_type: "c3-standard-4", ...registers }]);
  const listing = v.baseListing();
  listing.measurements = [v.documentItem(document, await v.sign("measurement-key-1", document))];
  return v.listingBytes(listing);
}

function options(fetcher: VmEndpointOptions["fetcher"], extra: Partial<VmEndpointOptions> = {}): VmEndpointOptions {
  return { measurementKeys: [v.KEY1], machineTypes: ["c3-standard-4"], fetcher, now: v.GCP_AT, ...extra };
}

describe("verifyVmEndpointInstance (Intel's collateral through the fetcher)", () => {
  it("verifies a genuine GCP TDX quote with Intel DCAP; its REPORTDATA binds another purpose, so binding fails", async () => {
    const original = globalThis.fetch;
    globalThis.fetch = (() => {
      throw new Error("the package used the global fetch");
    }) as typeof fetch;
    try {
      const log: Logged[] = [];
      const result = await verifyVmEndpointInstance(
        { listing: await genuineListing(), endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE), nonce: v.NONCE1, fetchedAt: v.GCP_AT },
        options(intel(log)),
      );
      expect([result.verified, result.code]).toEqual([false, "binding"]);
      expect(result.details.rows.map((r) => [r.row, r.status])).toEqual([
        ["listing", "pass"],
        ["evidence", "pass"],
        ["quote", "pass"],
        ["binding", "fail"],
        ["vm", "pass"],
        ["measurements", "pass"],
      ]);
      expect(result.details.tcbStatus).toBe("UpToDate");
      expect(result.details.rows[2]!.detail).toMatch(/Intel DCAP verifies the TDX quote v4 .*pinned Intel root.*DEBUG clear/);
      expect(result.details.registers).toEqual(v.registersOf(v.GCP_QUOTE));
      expect(result.details.matched?.entryIndex).toBe(0);
      expect(log.map((l) => l.url.split("?")[0]).sort()).toEqual(
        [
          "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl",
          "https://api.trustedservices.intel.com/tdx/certification/v4/tcb",
          "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
          "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
        ].sort(),
      );
      expect(log.every((l) => l.init.method === "GET" && l.init.body === undefined)).toBe(true);
    } finally {
      globalThis.fetch = original;
    }
  });

  it("refuses the vectors' unsigned quote under Intel's verifier without a request: unavailable", async () => {
    const log: Logged[] = [];
    const result = await verifyVmEndpointInstance(
      { listing: v.listingBytes(), endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.PLAIN), nonce: v.NONCE1 },
      options(intel(log)),
    );
    expect(result.code).toBe("unavailable");
    expect(result.details.rows.find((r) => r.row === "quote")!.status).toBe("unproven");
    expect(result.details.rows.filter((r) => r.row !== "quote").every((r) => r.status === "pass")).toBe(true);
    expect(log).toEqual([]);
  });

  it("asks nothing for an instance that is not listed, unreadable evidence or another key", async () => {
    for (const input of [
      { instanceId: "5813945712345678903", attest: v.attestBody(v.GCP_QUOTE) },
      { instanceId: v.INSTANCE.instance_id, attest: utf8Encode("{}") },
      { instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE, v.VM2) },
    ]) {
      const log: Logged[] = [];
      const result = await verifyVmEndpointInstance({ listing: await genuineListing(), endpointId: v.ENDPOINT_ID, nonce: v.NONCE1, ...input }, options(intel(log)));
      expect(["not_listed", "attest_invalid"]).toContain(result.code);
      expect(log).toEqual([]);
    }
  });

  it("answers a fetch failure as no verdict for the quote, and a hang as timeout", async () => {
    const failed = await verifyVmEndpointInstance(
      { listing: await genuineListing(), endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE), nonce: v.NONCE1 },
      options(intel([], { fail: true })),
    );
    expect(failed.details.rows.find((r) => r.row === "quote")!.status).toBe("unproven");
    expect(failed.reason.join("\n")).toMatch(/Intel's collateral for the quote could not be fetched/);
    const hung = await verifyVmEndpointInstance(
      { listing: await genuineListing(), endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE), nonce: v.NONCE1 },
      options(intel([], { hang: true }), { timeoutMs: 200 }),
    );
    expect([hung.verified, hung.code]).toEqual([false, "timeout"]);
  });

  it("reads the listing's bytes, or takes a listing read for the endpoint, and refuses anything else", async () => {
    const parsed = parseVmListing(await genuineListing(), v.ENDPOINT_ID);
    const input = { endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE), nonce: v.NONCE1 };
    expect((await verifyVmEndpointInstance({ ...input, listing: parsed }, options(intel([])))).code).toBe("binding");
    const invalid = await verifyVmEndpointInstance({ ...input, listing: utf8Encode("{}") }, options(intel([])));
    expect([invalid.code, invalid.details.rows[0]!.status]).toEqual(["listing_invalid", "fail"]);
    const wrong = await verifyVmEndpointInstance({ ...input, listing: { instances: 1 } as never }, options(intel([])));
    expect(wrong.code).toBe("listing_invalid");
    const other = "7d0c5e4a-2b1f-4c3d-9e8f-0a1b2c3d4e50";
    expect((await verifyVmEndpointInstance({ ...input, listing: await genuineListing(), endpointId: other }, options(intel([])))).code).toBe("listing_invalid");
    const object = await verifyVmEndpointInstance({ ...input, listing: parsed, endpointId: other }, options(intel([])));
    expect([object.code, object.reason[0]]).toEqual(["listing_invalid", `the listing was read for endpoint ${v.ENDPOINT_ID}, not ${other}`]);
    const none = await verifyVmEndpointInstance({ ...input, listing: parsed }, { ...options(intel([])), fetcher: undefined as never });
    expect(none.code).toBe("unavailable");
  });

  it("takes the image pin", async () => {
    const input = { endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.GCP_QUOTE), nonce: v.NONCE1, listing: await genuineListing() };
    const log: Logged[] = [];
    const refused = await verifyVmEndpointInstance(input, options(intel(log), { imageSha256s: ["23".repeat(32)] }));
    expect(refused.details.rows.find((r) => r.row === "vm")).toMatchObject({ status: "fail", code: "image" });
    expect((await verifyVmEndpointInstance(input, options(intel([]), { imageSha256s: [v.IMAGE] }))).details.rows.find((r) => r.row === "vm")!.status).toBe("pass");
  });

  it("is exported from the package", () => {
    for (const name of ["parseVmListing", "readVmAttest", "vmReportData", "verifyVmEndpointInstance", "VmEndpointError", "VM_ENDPOINT_CODES", "VM_ATTEST_TAG"]) {
      expect(api).toHaveProperty(name);
    }
  });
});
