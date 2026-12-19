// The parsers refuse malformed input whole (tests/unit/test_inference_evidence_parse.py), and the
// primitives behave as CPython's (JSON, base64, SHA-256, float repr).

import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64decodeLenient, b64decodeValidate, b64encode, jwtSegmentDecode } from "../src/b64.js";
import { utf8Encode } from "../src/bytes.js";
import { ChuteEvidenceError, chuteEntryStatus, parseChuteEvidence } from "../src/chuteEvidence.js";
import { checkNonce, e2ePublicKey, InferenceEvidenceError } from "../src/common.js";
import { EvidenceError, MAX_EVIDENCE_BYTES, parseAttestedBody, parseEvidence, parseTdxQuote } from "../src/evidence.js";
import { dumps, floatRepr, JsonObject, obj, parse, pyEquals, PyFloat, type JsonValue } from "../src/json.js";
import { ImageDigestsError, imageDigest, MeasurementListError, parseImageDigests, parseMeasurements } from "../src/measurements.js";
import { GpuVerdictError, gpuRequest, parseGpuKeys } from "../src/nras/nras.js";
import { sha256Hex } from "../src/sha256.js";
import { canonicalSpki, CertificateError, parseCertificate, verifyEcdsaRaw } from "../src/x509.js";
import * as vec from "./vectors.js";

const bytes = (value: JsonValue) => utf8Encode(dumps(value), true);
const bound = () => vec.load("h200-1.6.0");
const unbound = () => vec.load("h200-1.5.0");
const attested = (e: JsonObject) => parse(new TextDecoder().decode(b64decodeValidate(e.get("attested_body") as string))) as JsonObject;

describe("the evidence document", () => {
  it("the recorded documents parse", () => {
    for (const c of [bound(), unbound()]) {
      const parsed = parseEvidence(bytes(vec.entry(c)));
      expect(parsed.instanceId).toBe(c.instanceId);
      expect(parsed.teeType).toBe("tdx");
      expect(parsed.quote.version).toBe(4);
      const body = parseAttestedBody(parsed.attestedBody!);
      expect(body.nonce).toBe(c.nonce);
    }
    expect(parseEvidence(bytes(vec.entry(bound()))).workload).not.toBeNull();
    expect(parseEvidence(bytes(vec.entry(unbound()))).workload).toBeNull();
  });
  it("the attested body names by VM image", () => {
    const fresh = parseAttestedBody(b64decodeValidate(vec.entry(bound()).get("attested_body") as string));
    const old = parseAttestedBody(b64decodeValidate(vec.entry(unbound()).get("attested_body") as string));
    expect([fresh.quoteField, fresh.gpuField]).toEqual(["quote", "gpu_evidence"]);
    expect([old.quoteField, old.gpuField]).toEqual(["quote", "nvtrust_evidence"]);
  });
  for (const teeType of ["snp", "sev", "TDX", 1]) {
    it(`evidence of another TEE type is refused (${teeType})`, () => {
      const e = vec.entry(bound());
      e.set("tee_type", teeType);
      expect(() => parseEvidence(bytes(e))).toThrow(EvidenceError);
      try {
        parseEvidence(bytes(e));
      } catch (error) {
        expect((error as EvidenceError).code).toBe("tee_type_refused");
      }
    });
  }
  const changes: [string, JsonValue][] = [
    ["quote", "not base64!"],
    ["gpu_evidence", obj([])],
    ["gpu_evidence", [1]],
    ["gpu_evidence_raw", "[]"],
    ["gpu_evidence_raw", 1],
    ["nvswitch_evidence_raw", ["x"]],
    ["instance_id", "-bad"],
    ["signature", null],
    ["attested_body", null],
    ["certificate", null],
    ["workload", obj([["image_digest", "sha256:" + "A".repeat(64)], ["chute_id", "c"], ["config_id", "c"]])],
    ["workload", obj([["image_digest", "sha256:" + "a".repeat(64)], ["chute_id", ""], ["config_id", "c"]])],
    ["workload", []],
  ];
  changes.forEach(([key, value], i) => {
    it(`a malformed document is refused (${i}: ${key})`, () => {
      const e = vec.entry(bound());
      e.set(key, value);
      expect(() => parseEvidence(bytes(e))).toThrow(EvidenceError);
    });
  });
  it("a duplicate key, NaN or non-UTF-8 is refused", () => {
    const text = dumps(vec.entry(bound()));
    expect(() => parseEvidence(utf8Encode('{"quote": "x", ' + text.slice(1)))).toThrow(EvidenceError);
    expect(() => parseEvidence(utf8Encode('{"quote": NaN}'))).toThrow(EvidenceError);
    expect(() => parseEvidence(new Uint8Array([0xff]))).toThrow(EvidenceError);
  });
  it("an oversized document is refused", () => {
    try {
      parseEvidence(new Uint8Array(MAX_EVIDENCE_BYTES + 1).fill(0x20));
      expect.unreachable();
    } catch (error) {
      expect((error as EvidenceError).code).toBe("too_large");
    }
  });
  const bodyChanges: ((b: JsonObject) => void)[] = [
    (b) => (b.get("evidence") as JsonObject).set("tdx_quote", (b.get("evidence") as JsonObject).get("quote")!),
    (b) => (b.get("evidence") as JsonObject).delete("quote"),
    (b) => (b.get("evidence") as JsonObject).set("nvtrust_evidence", (b.get("evidence") as JsonObject).get("gpu_evidence")!),
    (b) => (b.get("evidence") as JsonObject).delete("gpu_evidence"),
    (b) => (b.get("evidence") as JsonObject).set("gpu_evidence", []),
    (b) => (b.get("evidence") as JsonObject).set("nvswitch_evidence", []),
    (b) => (b.get("evidence") as JsonObject).set("workload", obj([["chute_id", 1]])),
    (b) => b.set("nonce", 1),
    (b) => b.set("evidence", []),
  ];
  bodyChanges.forEach((change, i) => {
    it(`a malformed attested body is refused (${i})`, () => {
      const body = attested(vec.entry(bound()));
      change(body);
      try {
        parseAttestedBody(bytes(body));
        expect.unreachable();
      } catch (error) {
        expect((error as EvidenceError).code).toBe("attested_body_refused");
      }
    });
  });
  const quotes = [
    new Uint8Array(0),
    Uint8Array.from([4, 0, 2, 0, 0, 0, 0, 0, ...new Uint8Array(40)]),
    Uint8Array.from([3, 0, 2, 0, 0x81, 0, 0, 0, ...new Uint8Array(1000)]),
    Uint8Array.from([4, 0, 1, 0, 0x81, 0, 0, 0, ...new Uint8Array(1000)]),
    Uint8Array.from([5, 0, 2, 0, 0x81, 0, 0, 0, ...new Uint8Array(40), 1, 0, 0x48, 0x02, 0, 0]),
  ];
  quotes.forEach((raw, i) => {
    it(`a quote that is not a TDX quote is refused (${i})`, () => {
      try {
        parseTdxQuote(raw);
        expect.unreachable();
      } catch (error) {
        expect((error as EvidenceError).code).toBe("quote_refused");
      }
    });
  });
  it("a v5 quote with a TD report parses", () => {
    const v4 = b64decodeValidate(vec.entry(bound()).get("quote") as string);
    const v5 = Uint8Array.from([5, 0, ...v4.subarray(2, 48), 2, 0, 0x48, 0x02, 0, 0, ...v4.subarray(48)]);
    const a = parseTdxQuote(v5);
    const b = parseTdxQuote(v4);
    expect([a.mrtd, a.rtmr3, a.reportData]).toEqual([b.mrtd, b.rtmr3, b.reportData]);
  });
});

describe("the chute-wide answer", () => {
  it("names each instance's status", () => {
    const c = unbound();
    const body = new JsonObject(c.answer);
    body.set("failed_instance_ids", ["11111111-1111-1111-1111-111111111111"]);
    body.set("excluded_instance_ids", ["22222222-2222-2222-2222-222222222222"]);
    const parsed = parseChuteEvidence(bytes(body), c.chuteId);
    expect(chuteEntryStatus(parsed, c.instanceId)).toBe("entry");
    expect(chuteEntryStatus(parsed, "11111111-1111-1111-1111-111111111111")).toBe("failed");
    expect(chuteEntryStatus(parsed, "22222222-2222-2222-2222-222222222222")).toBe("excluded");
    expect(chuteEntryStatus(parsed, "33333333-3333-3333-3333-333333333333")).toBe("missing");
  });
  const changes: ((b: JsonObject, e: JsonObject) => void)[] = [
    (b, e) => b.set("evidence", [e, e]),
    (b, e) => b.set("failed_instance_ids", [e.get("instance_id")!]),
    (b) => b.set("failed_instance_ids", ["x", "x"]),
    (b) => b.set("excluded_instance_ids", "x"),
    (_, e) => e.delete("instance_id"),
    (b) => b.set("evidence", obj([])),
    (_, e) => e.set("tee_type", "snp"),
  ];
  changes.forEach((change, i) => {
    it(`a malformed chute answer is refused whole (${i})`, () => {
      const c = unbound();
      const e = vec.entry(c);
      const body = obj([["evidence", [e]], ["failed_instance_ids", []], ["excluded_instance_ids", []]]);
      change(body, e);
      expect(() => parseChuteEvidence(bytes(body), c.chuteId)).toThrow(ChuteEvidenceError);
    });
  });
  it("needs a chute id", () => {
    expect(() => parseChuteEvidence(bytes(unbound().answer), "")).toThrow(ChuteEvidenceError);
  });
});

describe("the measurement list and image digests", () => {
  it("the recorded list parses", () => {
    const rows = vec.measurementList();
    expect(rows.rows.length).toBe(67);
    expect(new Set(rows.rows.map((r) => r.version))).toEqual(new Set(["1.4.0", "1.4.1", "1.5.0", "1.6.0"]));
  });
  const changes: ((rows: JsonObject[]) => void)[] = [
    (rows) => rows.splice(0),
    (rows) => rows[0]!.set("mrtd", "00"),
    (rows) => rows[0]!.set("rtmr3", null),
    (rows) => rows[0]!.set("gpu_count", -1),
    (rows) => rows[0]!.set("gpu_count", true),
    (rows) => rows[0]!.set("gpu_count", new PyFloat(8)),
    (rows) => rows[0]!.set("nvswitch_count", "4"),
    (rows) => rows[0]!.set("expected_gpus", "h200"),
    (rows) => rows[0]!.set("version", 1),
    (rows) => (rows as JsonValue[]).push("row"),
  ];
  changes.forEach((change, i) => {
    it(`a malformed list is refused whole (${i})`, () => {
      expect(() => vec.measurementList(change)).toThrow(MeasurementListError);
    });
  });
  for (const source of ["", "x".repeat(201)]) {
    it(`a list names its source (${source.length})`, () => {
      expect(() => parseMeasurements(utf8Encode("[]"), source)).toThrow(MeasurementListError);
    });
  }
  it("a list that is not a list is refused", () => {
    expect(() => parseMeasurements(utf8Encode("{}"), "live")).toThrow(MeasurementListError);
  });
  it("the recorded image digests parse", () => {
    const c = bound();
    const digests = vec.imageDigests();
    expect(imageDigest(digests, c.chuteId, c.meta.get("version") as string)).toBe((vec.entry(c).get("workload") as JsonObject).get("image_digest"));
    expect(imageDigest(digests, c.chuteId, "another")).toBeNull();
  });
  const bad = [
    '[{"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:00"}]}]',
    '[{"chute_id": "c", "versions": [{"version": "v"}]}]',
    '[{"chute_id": "c"}]',
    `[{"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:${"a".repeat(64)}"}]}, {"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:${"b".repeat(64)}"}]}]`,
  ];
  bad.forEach((items, i) => {
    it(`a malformed image digest list is refused (${i})`, () => {
      expect(() => parseImageDigests(utf8Encode(`{"items": ${items}}`))).toThrow(ImageDigestsError);
    });
  });
});

describe("keys, nonces, NVIDIA's request and key set", () => {
  it("the listed key must be canonical ML-KEM-768", () => {
    expect(e2ePublicKey(vec.PLACEHOLDER_KEY).length).toBe(1184);
    for (const badKey of [vec.PLACEHOLDER_KEY.replace(/=+$/, ""), vec.PLACEHOLDER_KEY + "\n", b64encode(new Uint8Array(1185)), 1]) {
      try {
        e2ePublicKey(badKey);
        expect.unreachable();
      } catch (error) {
        expect((error as InferenceEvidenceError).code).toBe("key_refused");
      }
    }
  });
  it("nonces have the sent form", () => {
    expect(checkNonce("ab".repeat(32))).toBe("ab".repeat(32));
    expect(() => checkNonce("AB".repeat(32))).toThrow(InferenceEvidenceError);
  });
  it("the GPU request is NVIDIA's form, byte for byte", () => {
    const c = bound();
    const e = vec.entry(c);
    const request = parse(new TextDecoder().decode(gpuRequest(e.get("gpu_evidence"), "ab".repeat(32)))) as JsonObject;
    expect([request.get("nonce"), request.get("arch"), request.get("claims_version")]).toEqual(["ab".repeat(32), "HOPPER", "3.0"]);
    expect((request.get("evidence_list") as JsonValue[]).length).toBe(8);
    expect(sha256Hex(gpuRequest(e.get("gpu_evidence"), Array.from(c.n, (b) => b.toString(16).padStart(2, "0")).join("")))).toBe(c.meta.get("nras_request_sha256"));
    expect(() => gpuRequest(e.get("gpu_evidence"), "AB".repeat(32))).toThrow(GpuVerdictError);
    expect(() => gpuRequest([], "ab".repeat(32))).toThrow(GpuVerdictError);
  });
  it("the NRAS key set must name keys", () => {
    expect(() => parseGpuKeys(utf8Encode('{"keys": []}'))).toThrow(GpuVerdictError);
    expect(() => parseGpuKeys(utf8Encode("[]"))).toThrow(GpuVerdictError);
  });
});

describe("CPython's primitives", () => {
  it("SHA-256 matches WebCrypto on every length around the block size", async () => {
    for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 1000, 70_001]) {
      const data = new Uint8Array(length).map((_, i) => (i * 7 + length) & 0xff);
      const expected = Buffer.from(await webcrypto.subtle.digest("SHA-256", data)).toString("hex");
      expect(sha256Hex(data)).toBe(expected);
    }
  });
  it("strict base64 refuses what binascii's strict mode refuses", () => {
    for (const bad of ["=AAA", "AB=C", "AB===", "ABCD=", "A", "AB", "AB=", "AB C", "é"]) expect(() => b64decodeValidate(bad)).toThrow();
    expect(Array.from(b64decodeValidate("AB=="))).toEqual([0]);
    expect(Array.from(b64decodeValidate("QR=="))).toEqual([0x41]);
    expect(Array.from(b64decodeLenient("A B=="))).toEqual([0]);
  });
  it("PyJWT's segment decoding is canonical", () => {
    expect(Array.from(jwtSegmentDecode("QQ"))).toEqual([0x41]);
    expect(Array.from(jwtSegmentDecode("QQ=="))).toEqual([0x41]);
    for (const bad of ["QR", "QQ=", "Q", "QQ===", "Q!Q"]) expect(() => jwtSegmentDecode(bad)).toThrow();
  });
  it("JSON reads integers exactly and floats as floats", () => {
    expect(parse("12345678901234567890")).toBe(12345678901234567890n);
    expect(parse("1.0")).toBeInstanceOf(PyFloat);
    expect(pyEquals(parse("1.0"), 1)).toBe(true);
    expect(pyEquals(true, 1)).toBe(true);
    expect(pyEquals(parse('{"a": [1, 2]}'), parse('{"a": [1, 2.0]}'))).toBe(true);
    expect(() => parse('{"a": 1, "a": 2}', { uniqueKeys: true })).toThrow();
    expect((parse('{"a": 1, "a": 2}') as JsonObject).get("a")).toBe(2);
    expect(() => parse("NaN", { noConstants: true })).toThrow();
    expect(() => parse("01")).toThrow();
    expect(() => parse("﻿{}")).toThrow();
    expect(parse('"\\ud800\\u0041"')).toBe("\ud800A");
    expect(() => parse("[".repeat(9997) + "]".repeat(9997))).not.toThrow();
    expect(() => parse("[".repeat(9998) + "]".repeat(9998))).toThrow();
    // What reads parsed values goes as deep as the parser, without exhausting the call stack.
    const deep = parse("[".repeat(9997) + "]".repeat(9997));
    expect(dumps(deep, { sortKeys: true, separators: [",", ":"] })).toBe("[".repeat(9997) + "]".repeat(9997));
    expect(pyEquals(deep, parse("[".repeat(9997) + "]".repeat(9997)))).toBe(true);
    expect(pyEquals(deep, parse("[".repeat(9996) + "]".repeat(9996)))).toBe(false);
  });
  it("json.dumps and repr(float) match CPython", () => {
    expect(dumps(obj([["b", 1], ["a", [true, null, "é\n"]]]))).toBe('{"b": 1, "a": [true, null, "\\u00e9\\n"]}');
    expect(dumps(obj([["b", 1], ["a", "é"]]), { sortKeys: true, separators: [",", ":"], ensureAscii: false })).toBe('{"a":"é","b":1}');
    const cases: [number, string][] = [
      [1, "1.0"],
      [0.1, "0.1"],
      [1e16, "1e+16"],
      [1234567890123456, "1234567890123456.0"],
      [0.0001, "0.0001"],
      [0.00001, "1e-05"],
      [-0, "-0.0"],
      [1.5e300, "1.5e+300"],
      [123.456, "123.456"],
    ];
    for (const [x, repr] of cases) expect(floatRepr(x)).toBe(repr);
  });
});

describe("certificates as cryptography reads them", () => {
  const der = () => b64decodeValidate(vec.entry(bound()).get("certificate") as string);
  it("refuses a version cryptography does not read", () => {
    const cert = der();
    const at = indexOf(cert, Uint8Array.from([0xa0, 0x03, 0x02, 0x01, 0x02]));
    expect(at).toBeGreaterThan(0);
    cert[at + 4] = 1;
    expect(() => parseCertificate(cert)).toThrow(CertificateError);
  });
  it("cannot read an RSA key whose parameters are not NULL", () => {
    const cert = der();
    const at = indexOf(cert, Uint8Array.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]));
    expect(at).toBeGreaterThan(0);
    cert[at + 9] = 0x04;
    expect(() => canonicalSpki(parseCertificate(cert))).toThrow(CertificateError);
  });
  it("reports a key WebCrypto cannot import as unreadable", async () => {
    const spki = parseCertificate(der()).spki;
    await expect(verifyEcdsaRaw(spki, "1.3.132.0.34", "SHA-384", new Uint8Array(1), new Uint8Array(96))).rejects.toBeInstanceOf(CertificateError);
  });
});

function indexOf(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}
