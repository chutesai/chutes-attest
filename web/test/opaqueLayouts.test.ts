// The two layouts of a GPU report's opaque data (src/nras/spdm.ts) and what each asks NVIDIA for: the
// recorded reports, and the same fields behind the header. The changed reports carry their old
// signatures, which NVIDIA checks and this package does not.

import { describe, expect, it } from "vitest";
import { b64decodeValidate, b64encode } from "../src/b64.js";
import { toHex } from "../src/bytes.js";
import { JsonObject, obj, parse } from "../src/json.js";
import { appraise, gpuModelRefusal, gpuRequest, GpuVerdictError, packagedPolicy, POLICY_4_SHA256 } from "../src/nras/nras.js";
import { hasHeader, parseGpuReport, SpdmError, UnknownLayout } from "../src/nras/spdm.js";
import * as vec from "./vectors.js";

const HEADER = [0x4e, 0x56, 0x44, 0x41, 0x4f, 0x44, 0, 0, 2, 0, 0, 0];
const VERSION = 34;
const board = () => vec.load("h200-1.6.0");
const gpus = (c: vec.Case) => vec.entry(c).get("gpu_evidence") as JsonObject[];
const reportOf = (entry: JsonObject) => b64decodeValidate(entry.get("evidence") as string);

/** The report with its fields behind ``header``, each with a value type; ``change`` edits the bytes. */
function behind(header: number[], report: Uint8Array, change = (data: number[]) => data): Uint8Array {
  const at = 37 + 8 + (report[42]! | (report[43]! << 8) | (report[44]! << 16)) + 32;
  const end = at + 2 + (report[at]! | (report[at + 1]! << 8));
  let data = [...header];
  for (let position = at + 2; position < end; ) {
    const size = report[position + 2]! | (report[position + 3]! << 8);
    data.push(...report.subarray(position, position + 2), 0x85, 0, ...report.subarray(position + 2, position + 4 + size));
    position += 4 + size;
  }
  data = change(data);
  return Uint8Array.from([...report.subarray(0, at), data.length & 0xff, data.length >> 8, ...data, ...report.subarray(end)]);
}

const entryBehind = (header: number[], entry: JsonObject) => obj([...entry].map(([key, value]) => [key, key === "evidence" ? b64encode(behind(header, reportOf(entry))) : value]));
const claimsVersion = (list: JsonObject[], nonce: string) => (parse(new TextDecoder().decode(gpuRequest(list, nonce))) as JsonObject).get("claims_version");

describe("the two layouts of a report's opaque data", () => {
  it("read to the same fields, the version from the header", () => {
    for (const name of vec.CASES) {
      for (const entry of gpus(vec.load(name))) {
        const report = reportOf(entry);
        const old = parseGpuReport(report);
        expect([hasHeader(report), old.opaqueDataVersion]).toEqual([false, 1n]);
        const headed = behind(HEADER, report);
        expect(hasHeader(headed)).toBe(true);
        expect(parseGpuReport(headed)).toEqual({ ...old, opaqueDataVersion: 2n });
        expect(parseGpuReport(behind([...HEADER.slice(0, 9), 7, 9, 1], report))).toEqual({ ...old, opaqueDataVersion: 2n });
        const twice = behind(HEADER, report, (data) => [...data, VERSION, 0, 0x86, 0, 2, 0, 0, 2]);
        expect(() => parseGpuReport(twice)).toThrow(new SpdmError("opaque-data type 34 occurs more than once"));
      }
    }
  });

  it("ask for claims version 3.0 and 4.0, and never for both at once", () => {
    const c = board();
    const nonce = toHex(c.n);
    const list = gpus(c);
    const headed = list.map((entry) => entryBehind(HEADER, entry));
    expect([claimsVersion(list, nonce), claimsVersion(headed, nonce)]).toEqual(["3.0", "4.0"]);
    expect(() => gpuRequest([headed[0]!, ...list.slice(1)], nonce)).toThrow(new GpuVerdictError("the GPUs' reports have opaque data in different layouts"));
  });

  it("take no other profile or major version", async () => {
    const c = board();
    const nonce = toHex(c.n);
    for (const [offset, value, said] of [
      [8, 0, "version 0.0.0, profile 0"],
      [8, 1, "version 1.0.0, profile 0"],
      [8, 3, "version 3.0.0, profile 0"],
      [6, 1, "version 2.0.0, profile 1"],
      [7, 1, "version 2.0.0, profile 256"],
    ] as const) {
      const header = HEADER.map((byte, index) => (index === offset ? value : byte));
      const list = gpus(c).map((entry, index) => (index === 5 ? entryBehind(header, entry) : entryBehind(HEADER, entry)));
      const message = `GPU 5's report has opaque data of ${said}, and this version of chutes-attest reads version 2, profile 0`;
      expect(() => gpuRequest(list, nonce)).toThrow(new UnknownLayout(message));
      expect(() => gpuModelRefusal(list, ["h200"])).toThrow(new UnknownLayout(message));
      const answer = { request: new Uint8Array(0), status: null, body: new Uint8Array(0), answeredAt: 0, keys: null };
      const verdict = await appraise(list, nonce, answer, 8);
      expect([verdict.result, verdict.detail, verdict.appraised]).toEqual(["unavailable", message, false]);
      // Decided without the layout: the reports answer another nonce.
      expect((await appraise(list, "00".repeat(32), answer, 8)).result).toBe("fail");
    }
  });

  it("refuse a header or a field that is cut off", () => {
    const report = reportOf(gpus(board())[0]!);
    for (const length of [6, 9, 11]) {
      const cut = behind(HEADER, report, (data) => data.slice(0, length));
      expect(() => hasHeader(cut)).toThrow(new SpdmError("the header of the opaque data is cut off"));
      expect(() => parseGpuReport(cut)).toThrow(new SpdmError("the header of the opaque data is cut off"));
    }
    expect(() => parseGpuReport(behind(HEADER, report, (data) => data.slice(0, -1)))).toThrow(SpdmError);
    expect(() => parseGpuReport(behind(HEADER, report, (data) => [...data, 0]))).toThrow(SpdmError);
    expect(hasHeader(report.subarray(0, 100))).toBe(false);
  });

  it("are appraised under the policy of the version asked for", async () => {
    const c = board();
    const nonce = toHex(c.n);
    const list = gpus(c).map((entry) => entryBehind(HEADER, entry));
    const recorded = { ...vec.gpuAnswer(c), request: gpuRequest(list, nonce) };
    const verdict = await appraise(list, nonce, recorded, 8);
    expect([verdict.result, verdict.claimsVersion, verdict.policySha256]).toEqual(["fail", "4.0", POLICY_4_SHA256]);
    expect(verdict.detail).toContain("x-nvidia-ver is not 4.0");
    const other = await appraise(list, nonce, recorded, 8, packagedPolicy("3.0"));
    expect([other.result, other.appraised]).toEqual(["unavailable", false]);
  });
});
