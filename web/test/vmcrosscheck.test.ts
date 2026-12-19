// The TDX VM endpoint check agrees with its Python reference (tools/vm_reference.py: chutes-vm-sdk's
// vm_verify for the listing, the /attest reader, REPORTDATA, the documents and the match, and
// chutes-attest's I3 for the quote): on every scenario both reach the same code, the same row
// results and codes, the same registers, key, TCB status, advisories, matched entry and expiry.
// Needs the repository's Python test environment (make venv, or CHUTES_ATTEST_PYTHON) and a
// checkout of chutesai/chutes-vm-sdk at the commit tools/vm_reference.py pins (CHUTES_VM_SDK).

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { b64decodeValidate } from "../src/b64.js";
import { fromHex } from "../src/bytes.js";
import { offlineQuoteVerifier } from "../src/checks.js";
import { evaluateVmEndpoint, parseVmListing, vmRefusal, VmEndpointError, type VmEndpointResult } from "../src/vmEndpoint.js";
import { ensureDcap } from "./vectors.js";
import { standIn } from "./vmVectors.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const PYTHON = process.env.CHUTES_ATTEST_PYTHON ?? join(REPO, ".venv/bin/python");
const SDK = process.env.CHUTES_VM_SDK ?? "";

interface Scenario {
  name: string;
  inputs: Record<string, any>;
  result: Record<string, any>;
}

let scenarios: Scenario[] = [];
let blobs: Record<string, string> = {};
let dir = "";

beforeAll(async () => {
  if (!existsSync(PYTHON)) throw new Error(`the cross-check needs chutes-attest's Python test environment: ${PYTHON} (make venv, or set CHUTES_ATTEST_PYTHON)`);
  if (!SDK || !existsSync(join(SDK, "chutes/endpoint/vm_verify.py"))) {
    throw new Error("the VM endpoint cross-check needs a checkout of chutesai/chutes-vm-sdk named by CHUTES_VM_SDK (tools/vm_reference.py pins its commit)");
  }
  dir = mkdtempSync(join(tmpdir(), "attest-vm-crosscheck-"));
  const out = join(dir, "vm-reference.json");
  execFileSync(PYTHON, [join(REPO, "web/tools/vm_reference.py"), out], { cwd: REPO, stdio: "inherit", env: { ...process.env, CHUTES_VM_SDK: SDK } });
  const value = JSON.parse(readFileSync(out, "utf8"));
  scenarios = value.scenarios;
  blobs = value.blobs;
  await ensureDcap();
}, 600_000);

afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

const blob = (digest: string): Uint8Array => b64decodeValidate(blobs[digest]!);

/** What verifyVmEndpointInstance does with the scenario's bytes, with the collateral given. */
async function run(inputs: Record<string, any>): Promise<VmEndpointResult> {
  let listing;
  try {
    listing = parseVmListing(blob(inputs.listing), inputs.endpoint_id);
  } catch (error) {
    if (error instanceof VmEndpointError) return vmRefusal(inputs.instance_id, "listing_invalid", error.message);
    throw error;
  }
  return evaluateVmEndpoint({
    listing,
    instanceId: inputs.instance_id,
    attest: blob(inputs.attest),
    nonce: fromHex(inputs.nonce),
    measurementKeys: inputs.keys,
    machineTypes: inputs.machine_types,
    collateral: inputs.collateral,
    at: inputs.at,
    fetchedAt: inputs.fetched_at,
    maxAge: inputs.max_age,
    verifyQuote: inputs.quote_verifier.kind === "offline" ? offlineQuoteVerifier() : standIn(inputs.quote_verifier),
  });
}

const canonical = (value: unknown): string =>
  JSON.stringify(value, (_, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort()) : v));

describe("the TDX VM endpoint check agrees with its Python reference", () => {
  it("covers every code the check decides and the vectors' cases", () => {
    expect(scenarios.length).toBeGreaterThan(200);
    expect(new Set(scenarios.map((s) => s.result.code))).toEqual(
      new Set(["ok", "listing_invalid", "not_listed", "attest_invalid", "quote_invalid", "debug", "tcb", "binding", "machine_type", "measurements_unsigned", "measurements_unmatched", "unavailable"]),
    );
    expect(scenarios.filter((s) => s.name.startsWith("document case: ")).length).toBe(17);
    expect(scenarios.filter((s) => s.name.startsWith("match case: ")).length).toBe(17);
    expect(scenarios.filter((s) => s.name.startsWith("REPORTDATA of a wrong form: ")).length).toBe(6);
    expect(scenarios.filter((s) => s.name.startsWith("attest refused by the gate's vectors: ")).length).toBe(6);
    expect(scenarios.filter((s) => s.inputs.quote_verifier.kind === "offline").length).toBeGreaterThanOrEqual(8);
  });

  it("on every scenario", async () => {
    const mismatches: string[] = [];
    for (const s of scenarios) {
      const got = await run(s.inputs);
      const ts = {
        code: got.code,
        verified: got.verified,
        rows: got.details.rows.map((row) => [row.row, row.status, row.code]),
        public_key_b64: got.details.publicKeyB64,
        registers: got.details.registers,
        tcb_status: got.details.tcbStatus,
        advisory_ids: got.details.advisoryIds,
        matched: got.details.matched,
        valid_until: got.validUntil,
      };
      for (const [field, value] of Object.entries(ts)) {
        if (canonical(value) !== canonical(s.result[field])) mismatches.push(`${s.name}: ${field} TS=${JSON.stringify(value)} PY=${JSON.stringify(s.result[field])}`);
      }
      if (got.verified !== (got.code === "ok")) mismatches.push(`${s.name}: verified without ok`);
    }
    expect(mismatches).toEqual([]);
  }, 600_000);
});
