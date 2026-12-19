// The checks on real production evidence, each recorded case as recorded and each one-field change
// (the TypeScript side of tests/unit/test_inference_evidence_checks.py, same cases and changes).

import { describe, expect, it } from "vitest";
import { b64decodeValidate, b64encode } from "../src/b64.js";
import { CHECKS, PROFILE, checkGpu, nvidiaMayBeAsked, verdictRecord, type QuoteVerifier } from "../src/checks.js";
import { parseChuteEvidence } from "../src/chuteEvidence.js";
import { matchRow } from "../src/measurements.js";
import { utf8Encode } from "../src/bytes.js";
import { ChuteEvidenceError } from "../src/chuteEvidence.js";
import { keyBinding } from "../src/common.js";
import { parseTdxQuote } from "../src/evidence.js";
import { JsonObject, dumps, parse } from "../src/json.js";
import { parseCertificate } from "../src/x509.js";
import { readFileSync } from "node:fs";
import {
  appraise,
  CLOCK_SKEW_SECONDS,
  deviceBindingRefusal,
  gpuModelRefusal,
  gpuRequest,
  hopperFabricRefusal,
  MAX_REQUEST_BYTES,
  POLICY_SHA256,
  parseGpuKeys,
  reportNonceRefusal,
  timeRefusal,
  tokenExpiry,
} from "../src/nras/nras.js";
import { chainIdentity } from "../src/nras/chain.js";
import type { JsonValue } from "../src/json.js";
import { parseGpuReport, switchPdiSet } from "../src/nras/spdm.js";
import { extractTdxV4QeIsvSvn, TdxPolicyError } from "../src/tdx/policy.js";
import * as rd from "../src/reportData.js";
import { obj } from "../src/json.js";
import { toHex } from "../src/bytes.js";
import * as vec from "./vectors.js";

const ALL_PASS = Object.fromEntries(CHECKS.map((id) => [id, "pass"]));
const bound = () => vec.load("h200-1.6.0");
const unbound = () => vec.load("h200-1.5.0");
const failing = (v: Awaited<ReturnType<typeof vec.verify>>) => new Set(Object.entries(vec.results(v)).filter(([, r]) => r === "fail").map(([id]) => id));

function gpuFlipped(e: JsonObject): JsonObject {
  const raw = e.get("gpu_evidence_raw");
  const gpus = (typeof raw === "string" ? parse(raw) : e.get("gpu_evidence")) as JsonObject[];
  const report = b64decodeValidate(gpus[0]!.get("evidence") as string);
  report[report.length - 1] = report[report.length - 1]! ^ 1;
  gpus[0]!.set("evidence", b64encode(report));
  e.set("gpu_evidence", gpus);
  if (typeof raw === "string") e.set("gpu_evidence_raw", dumps(gpus));
  return e;
}

function signatureFlipped(e: JsonObject): JsonObject {
  const sig = b64decodeValidate(e.get("signature") as string);
  sig[10] = sig[10]! ^ 1;
  e.set("signature", b64encode(sig));
  return e;
}

function certificateFlipped(e: JsonObject): JsonObject {
  const der = b64decodeValidate(e.get("certificate") as string);
  const spki = parseCertificate(der).spki;
  const at = indexOf(der, spki) + Math.floor(spki.length / 2);
  der[at] = der[at]! ^ 1;
  e.set("certificate", b64encode(der));
  return e;
}

function indexOf(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

const MUTATIONS: Record<string, [(e: JsonObject) => JsonObject, string[]]> = {
  report_data_key_slot: [(e) => vec.flipQuote(e, vec.REPORT_DATA), ["I3", "I4", "I5"]],
  report_data_certificate_slot: [(e) => vec.flipQuote(e, vec.REPORT_DATA + 40), ["I3", "I5"]],
  mrtd: [(e) => vec.flipQuote(e, vec.MRTD), ["I3", "I5", "I6"]],
  td_attributes_debug: [(e) => vec.flipQuote(e, vec.TD_ATTRIBUTES), ["I3", "I5"]],
  signature: [signatureFlipped, ["I5"]],
  certificate: [certificateFlipped, ["I5"]],
  gpu_evidence: [gpuFlipped, ["I4", "I5", "I7"]],
  workload: [(e) => (e.set("workload", obj([...(e.get("workload") as JsonObject), ["config_id", "00000000-0000-0000-0000-000000000000"]])), e), ["I4", "I5", "P8"]],
};

describe("as recorded", () => {
  for (const name of vec.CASES) {
    it(`${name} passes`, async () => {
      const c = vec.load(name);
      const v = await vec.verify(c);
      const expected = { ...ALL_PASS };
      if (rd.layout((c.meta.get("measurement") as JsonObject).get("version") as string) === rd.UNBOUND) expected.P8 = "not_applicable";
      expect(vec.results(v)).toEqual(expected);
      expect([v.verdict, v.code]).toEqual(["pass", "ok"]);
      expect(v.measurement?.name).toBe((c.meta.get("measurement") as JsonObject).get("name"));
      expect(v.tcbStatus).toBe("UpToDate");
    });
    it(`${name}: the per-instance answer passes as the chute entry does`, async () => {
      const c = vec.load(name);
      const e = vec.entry(c);
      e.delete("instance_id");
      expect((await vec.verify(c, { entry: e, asBytes: true })).verdict).toBe("pass");
    });
  }

  it("the unbound case computes the key binding from the listed key", async () => {
    const c = unbound();
    const quote = b64decodeValidate(vec.entry(c).get("quote") as string);
    expect(toHex(quote.subarray(vec.REPORT_DATA, vec.REPORT_DATA + 32))).toBe(toHex(keyBinding(c.nonce, c.key)));
    const v = await vec.verify(c);
    expect(v.layout).toBe("unbound");
    expect(v.workload).toBeNull();
    expect(v.gpu?.mode).toBe("ppcie-per-gpu");
  });

  it("the bound case binds the workload and both evidence texts", async () => {
    const c = bound();
    const v = await vec.verify(c);
    expect(v.layout).toBe("bound");
    expect(v.workload?.config_id).toBe(c.meta.get("config_id"));
    expect(v.measurement?.nvswitch_count).toBe(4);
  });

  it("the one-GPU pod names its shared VM", async () => {
    const v = await vec.verify(vec.load("pro6000-1.5.0-one-gpu"));
    expect(v.verdict).toBe("pass");
    expect(v.gpu?.mode).toBe("nvle");
    expect(v.gpu?.oneGpu).toBe(true);
    expect(v.detail).toContain("shared VM: 1 of 8 GPUs attested");
  });

  it("the verdict record", async () => {
    const c = bound();
    const v = await vec.verify(c, { now: c.at + 5000, maxAge: 600 });
    const record = verdictRecord(v) as Record<string, any>;
    expect(record.profile).toBe(PROFILE);
    expect(record.verified_at).toBe(new Date(c.at + 5000).toISOString().replace(".000Z", "Z"));
    expect(record.valid_until).toBe(new Date(c.at + 605_000).toISOString().replace(".000Z", "Z"));
    expect(record.measurement_list.rows).toBe(67);
    expect(record.gpu.verifier).toBe("nras");
    expect(record.gpu.policy_sha256).toBe(POLICY_SHA256);
  });
});

describe("one byte, one refusal", () => {
  for (const [name, [change, expected]] of Object.entries(MUTATIONS)) {
    it(`${name} (bound)`, async () => {
      const c = bound();
      const v = await vec.verify(c, { entry: change(vec.entry(c)) });
      for (const id of expected) expect(failing(v)).toContain(id);
      expect(v.verdict).toBe("fail");
      expect(v.validUntil).toBe(v.verifiedAt);
    });
  }
  for (const name of ["report_data_key_slot", "mrtd", "signature", "gpu_evidence"]) {
    it(`${name} (unbound)`, async () => {
      const c = unbound();
      const [change, expected] = MUTATIONS[name]!;
      const v = await vec.verify(c, { entry: change(vec.entry(c)) });
      for (const id of name === "gpu_evidence" ? expected.filter((x) => x !== "I4") : expected) expect(failing(v)).toContain(id);
      expect(v.verdict).toBe("fail");
    });
  }

  it("the debug bit names its code", async () => {
    const c = bound();
    const v = await vec.verify(c, { entry: vec.flipQuote(vec.entry(c), vec.TD_ATTRIBUTES) });
    expect(v.checks.I3.code).toBe("debug");
    expect(v.code).toBe("debug");
  });

  for (const form of ["truncated", "zeroed", "empty"]) {
    it(`a ${form} quote is refused whole`, async () => {
      const c = bound();
      const e = vec.entry(c);
      const raw = b64decodeValidate(e.get("quote") as string);
      e.set("quote", b64encode(form === "truncated" ? raw.subarray(0, raw.length >> 1) : form === "zeroed" ? new Uint8Array(raw.length) : new Uint8Array(0)));
      const v = await vec.verify(c, { entry: e, asBytes: true });
      expect(v.verdict).toBe("fail");
      for (const id of CHECKS.slice(1)) expect(v.checks[id].result).toBe("fail");
      await expect(vec.verify(c, { entry: e })).rejects.toBeInstanceOf(ChuteEvidenceError);
    });
  }
});

describe("substitution and replay", () => {
  for (const name of vec.CASES) {
    it(`another listed key is refused (${name})`, async () => {
      const v = await vec.verify(vec.load(name), { e2ePubkey: vec.OTHER_KEY });
      expect([v.checks.I4.result, v.checks.I7.result, v.checks.I3.result, v.code]).toEqual(["fail", "fail", "pass", "key_binding"]);
    });
    it(`recorded evidence under a fresh nonce is refused (${name})`, async () => {
      const v = await vec.verify(vec.load(name), { nonce: "ab".repeat(32) });
      expect([v.checks.I4.result, v.checks.I5.result, v.verdict]).toEqual(["fail", "fail", "fail"]);
    });
  }
  it("a request with another nonce is refused", async () => {
    expect((await vec.verify(bound(), { requestedNonce: "cd".repeat(32) })).checks.I2.result).toBe("fail");
  });
  for (const nonce of ["AB".repeat(32), "ab".repeat(31), "zz".repeat(32)]) {
    it(`a nonce not of the sent form is refused (${nonce.slice(0, 4)})`, async () => {
      expect((await vec.verify(bound(), { nonce, requestedNonce: nonce })).checks.I2.result).toBe("fail");
    });
  }
  it("evidence naming another instance is refused", async () => {
    const v = await vec.verify(bound(), { instanceId: "00000000-0000-0000-0000-000000000000" });
    expect([v.checks.I1.result, v.code]).toEqual(["fail", "not_listed"]);
  });
  it("a chute answer asked for another chute is refused", async () => {
    expect((await vec.verify(bound(), { chuteIdAsked: "00000000-0000-0000-0000-000000000000" })).checks.I1.result).toBe("fail");
  });
  for (const key of ["", "not base64", b64encode(new Uint8Array(1183))]) {
    it(`a listed key that is not an ML-KEM-768 key is refused (${key.length})`, async () => {
      expect((await vec.verify(bound(), { e2ePubkey: key })).checks.I1.result).toBe("fail");
    });
  }
  it("an instance of another chute is refused by its workload", async () => {
    const other = "00000000-0000-0000-0000-000000000000";
    const v = await vec.verify(bound(), { chuteId: other, chuteIdAsked: other });
    expect([v.checks.P8.result, v.checks.I4.result, v.code]).toEqual(["fail", "pass", "workload"]);
  });
});

const relabel = (name: string, fields: [string, any][]) => (rows: JsonObject[]) => {
  for (const row of rows) if (row.get("name") === name) for (const [k, v] of fields) row.set(k, v);
};
const rowName = (c: vec.Case) => (c.meta.get("measurement") as JsonObject).get("name") as string;

describe("the layouts", () => {
  it.each([
    ["1.6.0", "bound"],
    ["1.6.0-rc1", "bound"],
    ["1.10.0", "bound"],
    ["2.0.0", "bound"],
    ["1.5.9", "unbound"],
    ["1.4.1", "unbound"],
    ["", "unbound"],
    [null, "unbound"],
    ["v1.6.0", "unbound"],
  ])("version %s is %s", (version, expected) => {
    expect(rd.layout(version)).toBe(expected);
  });
  it("a bound quote read in the unbound layout is refused", async () => {
    const c = bound();
    const v = await vec.verify(c, { measurements: vec.measurementList(relabel(rowName(c), [["version", "1.5.9"]])) });
    expect([v.checks.I4.result, v.checks.P8.result]).toEqual(["fail", "not_applicable"]);
  });
  it("an unbound quote read in the bound layout is refused", async () => {
    const c = unbound();
    const v = await vec.verify(c, { measurements: vec.measurementList(relabel(rowName(c), [["version", "1.6.0"], ["nvswitch_count", 0]])) });
    expect([v.checks.I4.result, v.checks.P8.result]).toEqual(["fail", "fail"]);
  });
  for (const count of [null, 0, 3, 5]) {
    it(`a bound quote needs the row's NVSwitch count (${count})`, async () => {
      const c = bound();
      expect((await vec.verify(c, { measurements: vec.measurementList(relabel(rowName(c), [["nvswitch_count", count]])) })).checks.I4.result).toBe("fail");
    });
  }
  it("a bound quote without its evidence texts is refused", async () => {
    const c = bound();
    const e = vec.entry(c);
    e.set("nvswitch_evidence_raw", null);
    const v = await vec.verify(c, { entry: e });
    expect([v.checks.I4.result, v.checks.I5.result]).toEqual(["fail", "fail"]);
  });
});

describe("measurements, Intel and NVIDIA", () => {
  it("no measurement list is unavailable", async () => {
    const v = await vec.verify(bound(), { measurements: null });
    expect([v.checks.I6.result, v.checks.I4.result, v.checks.I7.result, v.verdict, v.code]).toEqual(["unproven", "unproven", "unproven", "unavailable", "unavailable"]);
  });
  it("a list without the quote's row is refused", async () => {
    const c = bound();
    const v = await vec.verify(c, { measurements: vec.measurementList((rows) => rows.splice(0, rows.length, ...rows.filter((r) => r.get("name") !== rowName(c) || r.get("version") !== "1.6.0"))) });
    expect([v.checks.I6.result, v.code]).toEqual(["fail", "measurement"]);
  });
  it("a pinned list is recorded as its source", async () => {
    const v = await vec.verify(bound(), { measurements: vec.measurementList(undefined, "file:pinned.json") });
    expect(v.verdict).toBe("pass");
    expect(v.measurementList?.source).toBe("file:pinned.json");
  });
  it("no, stale or malformed collateral is unavailable", async () => {
    const c = bound();
    expect((await vec.verify(c, { collateral: null })).checks.I3.result).toBe("unproven");
    expect((await vec.verify(c, { at: c.at + 400 * 86_400_000 })).checks.I3.result).toBe("unproven");
    expect((await vec.verify(c, { collateral: "{}" })).checks.I3.result).toBe("unproven");
  });
  it("no NVIDIA answer, or one without a verdict, is unavailable", async () => {
    const c = bound();
    expect((await vec.verify(c, { gpu: null })).checks.I7.result).toBe("unproven");
    for (const changes of [{ status: 503 }, { status: null, error: "timeout" }, { keys: null }]) {
      expect((await vec.verify(c, { gpu: vec.gpuAnswer(c, changes) })).checks.I7.result).toBe("unproven");
    }
  });
  it("an NVIDIA answer read after its tokens expired is refused", async () => {
    const c = bound();
    const v = await vec.verify(c, { gpu: vec.gpuAnswer(c, { answeredAt: vec.gpuAnswer(c).answeredAt + 7200 }) });
    expect([v.checks.I7.result, v.code]).toEqual(["fail", "gpu"]);
  });
  it("another key set or another instance's answer is refused", async () => {
    const c = bound();
    const other = vec.load("pro6000-1.5.0-one-gpu");
    expect((await vec.verify(c, { gpu: vec.gpuAnswer(c, { keys: parseGpuKeys(other.jwks) }) })).checks.I7.result).toBe("fail");
    expect((await vec.verify(c, { gpu: vec.gpuAnswer(c, { body: other.nrasAnswer }) })).checks.I7.result).toBe("fail");
  });
  it("more GPUs than the row, or GPUs of another type, are refused", async () => {
    const c = bound();
    expect((await vec.verify(c, { measurements: vec.measurementList(relabel(rowName(c), [["gpu_count", 4]])) })).checks.I7.result).toBe("fail");
    expect((await vec.verify(c, { measurements: vec.measurementList(relabel(rowName(c), [["expected_gpus", ["b300"]]])) })).checks.I7.result).toBe("fail");
  });
});

describe("the workload", () => {
  it("no listed config_id leaves it unproven; another one is refused", async () => {
    const c = bound();
    const none = await vec.verify(c, { configId: null });
    expect([none.checks.P8.result, none.verdict]).toEqual(["unproven", "unavailable"]);
    expect((await vec.verify(c, { configId: "00000000-0000-0000-0000-000000000000" })).checks.P8.result).toBe("fail");
  });
  it("the image digest pin", async () => {
    const c = bound();
    const digests = vec.imageDigests();
    const pinned = await vec.verify(c, { imageDigests: digests });
    expect([pinned.verdict, pinned.imageDigestPinned]).toEqual(["pass", true]);
    expect((await vec.verify(c, { imageDigests: digests, version: "no-such-version" })).checks.P8.result).toBe("unproven");
    expect((await vec.verify(c, { imageDigests: digests, version: null })).checks.P8.result).toBe("unproven");
    digests.digests.set(JSON.stringify([c.chuteId, c.meta.get("version")]), "sha256:" + "0".repeat(64));
    expect((await vec.verify(c, { imageDigests: digests })).checks.P8.result).toBe("fail");
  });
  it("requiring workload binding refuses an unbound quote and admits a bound one", async () => {
    const v = await vec.verify(unbound(), { requireWorkloadBinding: true });
    expect([v.checks.P8.result, v.code]).toEqual(["fail", "workload"]);
    expect((await vec.verify(bound(), { requireWorkloadBinding: true })).verdict).toBe("pass");
  });
  it("a workload id without UTF-8 is refused", async () => {
    const c = bound();
    const e = vec.entry(c);
    e.set("workload", obj([...(e.get("workload") as JsonObject), ["chute_id", "\ud800x"]]));
    await expect(vec.verify(c, { entry: e })).rejects.toBeInstanceOf(ChuteEvidenceError);
    expect((await vec.verify(c, { entry: e, asBytes: true })).verdict).toBe("fail");
  });
});

describe("Intel's report and policy (stand-in verifier)", () => {
  function td10(quoteB64: string): JsonObject {
    const q = parseTdxQuote(b64decodeValidate(quoteB64));
    return obj([
      ["mr_td", q.mrtd.toLowerCase()],
      ["rt_mr0", q.rtmr0.toLowerCase()],
      ["rt_mr1", q.rtmr1.toLowerCase()],
      ["rt_mr2", q.rtmr2.toLowerCase()],
      ["rt_mr3", q.rtmr3.toLowerCase()],
      ["report_data", toHex(q.reportData)],
      ["td_attributes", toHex(q.tdAttributes)],
    ]);
  }
  const standIn = (report: JsonObject, failing: string[] = []): QuoteVerifier => async () => ({
    verified: obj([]),
    checks: ["tcb_status", "advisories", "td_attributes", "not_debug"].map((name) => ({ name, passed: !failing.includes(name), detail: "stand-in" })),
    freshness: [],
    fallback: false,
    status: failing.includes("tcb_status") ? "OutOfDate" : "UpToDate",
    td10: report,
    passed: failing.length === 0,
  });

  it("the stand-in report of the quote passes", async () => {
    const c = bound();
    expect((await vec.verify(c, { verifyQuote: standIn(td10(vec.entry(c).get("quote") as string)) })).verdict).toBe("pass");
  });
  for (const field of ["mr_td", "rt_mr3", "report_data", "td_attributes"]) {
    it(`a verified report that differs from the parsed quote is refused (${field})`, async () => {
      const c = bound();
      const report = td10(vec.entry(c).get("quote") as string);
      report.set(field, "00".repeat((report.get(field) as string).length / 2));
      const v = await vec.verify(c, { verifyQuote: standIn(report) });
      expect([v.checks.I3.result, v.code]).toEqual(["fail", "quote_invalid"]);
    });
  }
  for (const [failingChecks, code] of [
    [["tcb_status"], "tcb"],
    [["advisories"], "tcb"],
    [["td_attributes"], "quote_invalid"],
  ] as const) {
    it(`the TDX policy's refusal names its code (${failingChecks[0]})`, async () => {
      const c = bound();
      const v = await vec.verify(c, { verifyQuote: standIn(td10(vec.entry(c).get("quote") as string), [...failingChecks]) });
      expect([v.checks.I3.result, v.code]).toEqual(["fail", code]);
    });
  }
  it("a non-debug attribute bit flip fails Intel's signature", async () => {
    const c = bound();
    const v = await vec.verify(c, { entry: vec.flipQuote(vec.entry(c), vec.TD_ATTRIBUTES + 4) });
    expect([v.checks.I3.result, v.checks.I3.code]).toEqual(["fail", "quote_invalid"]);
  });
});

describe("valid_until", () => {
  it("is capped by NVIDIA's token and the collateral", async () => {
    const c = bound();
    const expiry = tokenExpiry(c.nrasAnswer)! * 1000;
    expect((await vec.verify(c, { maxAge: 10 * 86400 })).validUntil).toBe(expiry);
    const short = await vec.verify(c, { maxAge: 60 });
    expect(short.validUntil).toBe(short.verifiedAt + 60_000);
  });
  it("max_age must be a positive number of seconds", async () => {
    await expect(vec.verify(bound(), { maxAge: 0 })).rejects.toThrow();
  });
});

describe("the GPUs' model, board and answer (as chutes_attest/inference_evidence/nras.py)", () => {
  const gpus = (c: vec.Case) => vec.entry(c).get("gpu_evidence") as JsonObject[];
  const hex = (bytes: Uint8Array) => toHex(bytes);

  it("reads the model from the identity certificate's chip and the report's CHIP_INFO", () => {
    const pod = gpus(vec.load("pro6000-1.5.0-one-gpu"));
    const hopper = gpus(bound());
    expect(gpuModelRefusal(pod, ["pro_6000"])).toBeNull();
    expect(gpuModelRefusal(pod, ["b200", "pro_6000"])).toBeNull();
    expect(gpuModelRefusal(pod, ["b200"])).toContain("GB20X");
    expect(gpuModelRefusal(hopper, ["h200"])).toBeNull();
    expect(gpuModelRefusal(hopper, ["no-such-type"])).not.toBeNull();
    const models = parse(readFileSync(`${vec.ASSETS}gpu-models.json`, "utf8")) as JsonObject;
    const of = (name: string) => (models.get(name) as JsonObject).get("gpu_evidence") as JsonObject[];
    expect(gpuModelRefusal(of("b200"), ["b200"])).toBeNull();
    expect(gpuModelRefusal(of("b300"), ["b300"])).toBeNull();
    expect(gpuModelRefusal(of("b200"), ["b300", "pro_6000"])).toContain("not a GPU of the row's types");
    expect(gpuModelRefusal(of("b300"), ["b200", "pro_6000"])).toContain("not a GPU of the row's types");
    expect(gpuModelRefusal(pod, ["b200", "b300"])).toContain("not a GPU of the row's types");
  });

  it("refuses a Hopper row of another count than a whole board", async () => {
    for (const c of [bound(), unbound()]) {
      const seven = gpus(c).slice(0, 7);
      const answer = vec.gpuAnswer(c, { request: gpuRequest(seven, hex(c.n)) });
      const verdict = await appraise(seven, hex(c.n), answer, 7);
      expect([verdict.result, verdict.detail.includes("Protected-PCIe board of 8")]).toEqual(["fail", true]);
      for (const count of [7, 9]) {
        const verdict = await appraise(gpus(c), hex(c.n), vec.gpuAnswer(c), count);
        expect(verdict.result).toBe("fail");
        expect(verdict.detail).toContain("Protected-PCIe board of 8");
      }
      expect((await appraise(gpus(c), hex(c.n), vec.gpuAnswer(c), 8)).result).toBe("pass");
    }
  });

  it("refuses a Hopper row of seven before NVIDIA is asked", async () => {
    for (const c of [bound(), unbound()]) {
      const body = new JsonObject([
        ["evidence", [vec.entry(c)]],
        ["failed_instance_ids", []],
        ["excluded_instance_ids", []],
      ]);
      const evidence = parseChuteEvidence(utf8Encode(dumps(body), true), c.chuteId).entries[0]!;
      const row = matchRow(vec.measurementList(), evidence.quote)!;
      for (const [gpusOf, count] of [
        [evidence.gpuEvidence.slice(0, 7), 7],
        [evidence.gpuEvidence, 9],
      ] as const) {
        const [check, verdict] = await checkGpu({ ...evidence, gpuEvidence: [...gpusOf] }, { ...row, gpuCount: count }, c.n, null);
        expect([check.result, verdict, check.detail.includes("board of 8")]).toEqual(["fail", null, true]);
      }
      expect((await checkGpu(evidence, row, c.n, null))[0].result).toBe("unproven");
    }
  });

  it("reads each Hopper GPU's signed links to the same four switches", () => {
    const reports = gpus(bound()).map((g) => parseGpuReport(b64decodeValidate(g.get("evidence") as string)));
    expect(new Set(reports.map((r) => switchPdiSet(r).join(","))).size).toBe(1);
    expect(switchPdiSet(reports[0]!).length).toBe(4);
    expect(hopperFabricRefusal(reports)).toBeNull();
    const other = { ...reports[0]!, switchPdis: [...reports[0]!.switchPdis.slice(0, -1), new Uint8Array(8).fill(1)] };
    expect(hopperFabricRefusal([other, ...reports.slice(1)])).toContain("same 4 NVSwitches");
    const one = toHex(reports[0]!.switchPdis[0]!);
    const fewer = { ...reports[0]!, switchPdis: reports[0]!.switchPdis.filter((p) => toHex(p) !== one) };
    expect(switchPdiSet(fewer).length).toBe(3);
    expect(hopperFabricRefusal(reports.map(() => fewer))).toContain("same 4 NVSwitches");
  });

  it("binds each GPU's token to its leaf certificate and model", () => {
    const identities = gpus(bound()).map((g) => chainIdentity(b64decodeValidate(g.get("certificate") as string)));
    const claims = identities.map(
      (i) =>
        new Map<string, JsonValue>([
          ["ueid", i.leafCertificateSerial],
          ["hwmodel", i.identityCertificateCn.split(" ")[0]!],
        ]),
    );
    expect(deviceBindingRefusal(claims, identities)).toBeNull();
    for (const [name, value, reason] of [
      ["ueid", null, "(ueid)"],
      ["ueid", "1", "(ueid)"],
      ["hwmodel", "GB100", `names model "GB100"`],
      ["hwmodel", null, "names model null"],
    ] as const) {
      const changed = [new Map([...claims[0]!, [name, value]]), ...claims.slice(1)];
      expect(deviceBindingRefusal(changed, identities)).toContain(reason);
    }
  });

  it("checks each report's SPDM request nonce itself", async () => {
    for (const name of vec.CASES) {
      const c = vec.load(name);
      expect(reportNonceRefusal(gpus(c), hex(c.n))).toBeNull();
      expect(reportNonceRefusal(gpus(c), "00".repeat(32))).toContain("SPDM request nonce");
      const verdict = await appraise(gpus(c), "00".repeat(32), vec.gpuAnswer(c), 8);
      expect([verdict.result, verdict.detail.includes("SPDM request nonce")]).toEqual(["fail", true]);
    }
  });

  it("judges NVIDIA's tokens at the time of the answer", async () => {
    const c = bound();
    const recorded = vec.gpuAnswer(c).answeredAt;
    const early = await vec.verify(c, { gpu: vec.gpuAnswer(c, { answeredAt: recorded - CLOCK_SKEW_SECONDS - 60 }) });
    expect([early.checks.I7.result, early.verdict]).toEqual(["unproven", "unavailable"]);
    expect(early.checks.I7.detail).toContain("the local clock is behind NVIDIA's");
    expect([early.checks.I7.code, early.code, early.gpu?.clockBehind]).toEqual(["clock", "clock", true]);
    expect((await vec.verify(c, { gpu: null })).code).toBe("unavailable");
    // Another undecided check keeps the verdict's code unavailable.
    const mixed = await vec.verify(c, { configId: null, gpu: vec.gpuAnswer(c, { answeredAt: recorded - CLOCK_SKEW_SECONDS - 60 }) });
    expect([mixed.checks.I7.code, mixed.checks.P8.result, mixed.code]).toEqual(["clock", "unproven", "unavailable"]);
    // A malformed time is a failure even after a future one.
    const fake = (claims: Record<string, unknown>) => `e30.${b64encode(utf8Encode(JSON.stringify(claims))).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_")}.sig`;
    expect(timeRefusal([fake({ iat: 4_000_000_000 })], parse("{\"keys\": []}"), [], 0)?.[0]).toBe("unavailable");
    expect(timeRefusal([fake({ iat: 4_000_000_000 }), fake({ iat: "soon" })], parse("{\"keys\": []}"), [], 0)?.[0]).toBe("fail");
    expect((await vec.verify(c, { gpu: vec.gpuAnswer(c, { answeredAt: recorded - CLOCK_SKEW_SECONDS }) })).checks.I7.result).toBe("pass");
    const answer = parse(new TextDecoder().decode(c.nrasAnswer)) as JsonValue[];
    const tokens = [(answer[0] as string[])[1]!, ...((answer[1] as JsonObject).values() as Iterable<string>)];
    const keys = parse(new TextDecoder().decode(c.jwks)) as JsonObject;
    const key = (keys.get("keys") as JsonObject[])[0]!;
    const signer = parseCertificate(b64decodeValidate((key.get("x5c") as string[])[0]!));
    const kid = key.get("kid") as string;
    expect(timeRefusal(tokens, keys, [kid], recorded)).toBeNull();
    const late = timeRefusal(tokens, keys, [kid], signer.notAfter + CLOCK_SKEW_SECONDS + 1);
    expect([late?.[0], late?.[1].includes("no longer valid")]).toEqual(["fail", true]);
    const ahead = timeRefusal([], keys, [kid], signer.notBefore - CLOCK_SKEW_SECONDS - 1);
    expect([ahead?.[0], ahead?.[1].includes("not yet valid")]).toEqual(["unavailable", true]);
  });

  it("bounds the NRAS request", () => {
    const c = bound();
    expect(gpuRequest(gpus(c), hex(c.n)).length).toBeLessThanOrEqual(MAX_REQUEST_BYTES);
  });

  it("asks NVIDIA only after I1-I6 pass", async () => {
    for (const name of vec.CASES) {
      const c = vec.load(name);
      expect(nvidiaMayBeAsked(await vec.verify(c, { gpu: null }))).toBe(true);
      expect(nvidiaMayBeAsked(await vec.verify(c))).toBe(false);
      for (const [mutation, [change]] of Object.entries(MUTATIONS)) {
        if (mutation === "workload" && name !== "h200-1.6.0") continue;
        expect(nvidiaMayBeAsked(await vec.verify(c, { gpu: null, entry: change(vec.entry(c)) }))).toBe(false);
      }
      for (const extra of [{ collateral: null }, { measurements: null }, { e2ePubkey: vec.OTHER_KEY }, { checkGpus: false }]) {
        expect(nvidiaMayBeAsked(await vec.verify(c, { gpu: null, ...extra }))).toBe(false);
      }
    }
  });

  it("reads a v5 quote's QE report at its own offsets", () => {
    const v4 = b64decodeValidate(vec.entry(bound()).get("quote") as string);
    const expected = extractTdxV4QeIsvSvn(v4);
    const v5 = (type: number, size: number, padding: number) => {
      const out = new Uint8Array(v4.length + 6 + padding);
      out.set(v4.subarray(0, 48));
      out[0] = 5;
      out[1] = 0;
      const view = new DataView(out.buffer);
      view.setUint16(48, type, true);
      view.setUint32(50, size, true);
      out.set(v4.subarray(48, 48 + 584), 54);
      out.set(v4.subarray(48 + 584), 54 + 584 + padding);
      return out;
    };
    expect(extractTdxV4QeIsvSvn(v5(2, 584, 0))).toBe(expected);
    expect(extractTdxV4QeIsvSvn(v5(3, 648, 64))).toBe(expected);
    expect(() => extractTdxV4QeIsvSvn(v5(2, 648, 64))).toThrow(TdxPolicyError);
    const v3 = v4.slice();
    v3[0] = 3;
    expect(() => extractTdxV4QeIsvSvn(v3)).toThrow(TdxPolicyError);
  });
});
