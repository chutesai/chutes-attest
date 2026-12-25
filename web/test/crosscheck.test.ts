// The two verifiers agree: chutes-attest's Python profile (tools/reference.py) and this package
// run on the same bytes, every recorded case and every change, and reach the same verdict, code,
// per-check results and record. Needs the repository's Python test environment (``make venv``),
// or CHUTES_ATTEST_PYTHON naming its interpreter.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { b64decodeValidate } from "../src/b64.js";
import { checkGpu, nvidiaMayBeAsked, verdictRecord, verifyWithBinding, type Binding, type VerifyInferenceArgs } from "../src/checks.js";
import { ChuteEvidenceError, parseChuteEvidence } from "../src/chuteEvidence.js";
import { keyBinding } from "../src/common.js";
import { parseMeasurements, type ImageDigests } from "../src/measurements.js";
import { gpuAttested, gpuRecord, gpuScopeText, parseGpuKeys } from "../src/nras/nras.js";
import { pinnedPolicy } from "../src/nras/policy.js";
import { fromHex } from "../src/bytes.js";
import { parse } from "../src/json.js";
import { evaluateTdxVerdict, resolveTcbViaModuleIdentity, TdxPolicyError } from "../src/tdx/policy.js";
import { TdxQuoteRejected, VerifierUnavailable, verifyTdxQuoteOffline } from "../src/tdx/verify.js";
import { ensureDcap } from "./vectors.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const PYTHON = process.env.CHUTES_ATTEST_PYTHON ?? join(REPO, ".venv/bin/python");

interface Scenario {
  scenario: string;
  case: string;
  inputs: Record<string, any> | null;
  verdict?: Record<string, any>;
  raises?: string;
  refused_body?: { chute_body: string; chute_parsed_for: string };
}

let scenarios: Scenario[] = [];
let tdx: Record<string, any>[] = [];
let policy: { resolve: Record<string, any>[]; verdicts: Record<string, any>[] } = { resolve: [], verdicts: [] };
let hopper: Record<string, any>[] = [];
let blobs: Record<string, string> = {};
let dir = "";

beforeAll(async () => {
  if (!existsSync(PYTHON)) {
    throw new Error(`the cross-check needs chutes-attest's Python test environment: ${PYTHON} (make venv, or set CHUTES_ATTEST_PYTHON)`);
  }
  dir = mkdtempSync(join(tmpdir(), "attest-crosscheck-"));
  const out = join(dir, "reference.json");
  execFileSync(PYTHON, [join(REPO, "web/tools/reference.py"), out], { cwd: REPO, stdio: "inherit" });
  const value = JSON.parse(readFileSync(out, "utf8"));
  scenarios = value.scenarios;
  tdx = value.tdx;
  policy = value.policy;
  hopper = value.hopper;
  blobs = value.blobs;
  await ensureDcap();
}, 600_000);

afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

const blob = (digest: string | null): Uint8Array | null => (digest === null ? null : b64decodeValidate(blobs[digest]!));

function args(inputs: Record<string, any>): { evidence: any; args: VerifyInferenceArgs; binding: Binding } {
  let evidence: any;
  if (inputs.evidence.document !== undefined) {
    evidence = blob(inputs.evidence.document)!;
  } else {
    const answer = parseChuteEvidence(blob(inputs.evidence.chute_body)!, inputs.evidence.chute_parsed_for);
    evidence = answer.entries.find((e) => e.instanceId === inputs.evidence.entry)!;
  }
  let imageDigests: ImageDigests | null = null;
  if (inputs.image_digests !== null) {
    imageDigests = { digests: new Map(inputs.image_digests.map(([c, v, d]: string[]) => [JSON.stringify([c, v]), d])), sha256: "" };
  }
  const gpu = inputs.gpu;
  const binding = inputs.binding;
  return {
    evidence,
    args: {
      nonce: inputs.nonce,
      requestedNonce: inputs.requested_nonce ?? undefined,
      chuteId: inputs.chute_id,
      instanceId: inputs.instance_id,
      e2ePubkey: inputs.e2e_pubkey,
      configId: inputs.config_id,
      version: inputs.version,
      chuteIdAsked: inputs.chute_id_asked,
      measurements: inputs.measurements === null ? null : parseMeasurements(blob(inputs.measurements.raw)!, inputs.measurements.source),
      imageDigests,
      collateral: inputs.collateral,
      gpu:
        gpu === null
          ? null
          : {
              request: blob(gpu.request)!,
              status: gpu.status,
              body: blob(gpu.body)!,
              answeredAt: gpu.answered_at,
              keys: gpu.keys === null ? null : parseGpuKeys(blob(gpu.keys)!),
              error: gpu.error,
            },
      at: Date.parse(inputs.at),
      now: inputs.now === null ? undefined : Date.parse(inputs.now),
      requireWorkloadBinding: inputs.require_workload_binding,
      maxAge: inputs.max_age,
      checkGpus: inputs.check_gpus,
    },
    binding:
      binding === null
        ? keyBinding
        : (nonce: string, key: string) =>
            key === binding.key && nonce === binding.nonce ? Uint8Array.from(binding.n.match(/../g).map((h: string) => parseInt(h, 16))) : keyBinding(nonce, key),
  };
}

const plain = (value: unknown): unknown => JSON.parse(JSON.stringify(value, (_, v) => (typeof v === "bigint" ? Number(v) : v)));
/** JSON with sorted object keys, for comparing values regardless of key order. */
const canonical = (value: unknown): string =>
  JSON.stringify(value, (_, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort()) : v));

describe("the TypeScript verifier agrees with the Python profile", () => {
  it("covers every recorded case and every change", () => {
    expect(scenarios.length).toBeGreaterThan(220);
    for (const name of [
      "evidence_certificate_x509_v2",
      "gpu_certificate_x509_v2",
      "deep_unread_field_chute",
      "deep_unread_field_bytes",
      "gpu_model_not_row",
      "gpu_model_one_of_row",
      "gpu_report_nonce_flipped",
      "gpu_report_nonce_flipped_no_answer",
      "nvidia_answer_before_its_tokens",
      "nvidia_answer_within_the_skew",
    ]) {
      expect(scenarios.filter((s) => s.scenario === name).length).toBe(3);
    }
    expect(new Set(scenarios.map((s) => s.case))).toEqual(new Set(["h200-1.5.0", "h200-1.6.0", "pro6000-1.5.0-one-gpu"]));
    const verdicts = new Set(scenarios.map((s) => s.verdict?.verdict));
    expect(verdicts).toEqual(new Set(["pass", "fail", "unavailable", undefined]));
  });

  it("on every scenario", async () => {
    const mismatches: string[] = [];
    for (const s of scenarios) {
      const label = `${s.scenario} [${s.case}]`;
      if (s.raises !== undefined) {
        if (s.raises === "ChuteEvidenceError" && s.refused_body) {
          let thrown: unknown = null;
          try {
            parseChuteEvidence(blob(s.refused_body.chute_body)!, s.refused_body.chute_parsed_for);
          } catch (error) {
            thrown = error;
          }
          if (!(thrown instanceof ChuteEvidenceError)) mismatches.push(`${label}: Python refused the chute answer, TypeScript did not`);
          continue;
        }
        mismatches.push(`${label}: Python raised ${s.raises}`);
        continue;
      }
      const { evidence, args: a, binding } = args(s.inputs!);
      const verdict = await verifyWithBinding(evidence, a, binding);
      const ts = plain(verdictRecord(verdict)) as Record<string, any>;
      ts.check_codes = Object.fromEntries(Object.entries(verdict.checks).map(([id, c]) => [id, c.code]));
      // The order a verifier that asks NVIDIA itself keeps: asked only when the verdict without an
      // answer says so.
      ts.nvidia_may_be_asked = nvidiaMayBeAsked(await verifyWithBinding(evidence, { ...a, gpu: null }, binding));
      const py = s.verdict!;
      for (const field of [
        "verdict",
        "code",
        "checks",
        "check_codes",
        "verified_at",
        "valid_until",
        "quote_sha256",
        "evidence_sha256",
        "tcb_status",
        "measurement",
        "measurement_list",
        "layout",
        "workload",
        "gpu",
        "gpu_mode",
        "gpu_attested",
        "attested_workload",
        "nvidia_may_be_asked",
        "profile",
        "chute_id",
        "instance_id",
      ]) {
        if (canonical(ts[field]) !== canonical(py[field])) {
          mismatches.push(`${label}: ${field} TS=${JSON.stringify(ts[field])} PY=${JSON.stringify(py[field])}`);
        }
      }
      if (py.verdict === "pass" && ts.detail !== py.detail) mismatches.push(`${label}: detail TS=${ts.detail} PY=${py.detail}`);
    }
    expect(mismatches).toEqual([]);
  }, 600_000);

  it("on one Hopper GPU, a whole board and the sets between them", async () => {
    const mismatches: string[] = [];
    for (const item of hopper) {
      const a = item.answer;
      const [check, verdict] = await checkGpu(
        { gpuEvidence: parse(JSON.stringify(item.gpus)), nvswitchEvidenceRaw: item.nvswitch_raw } as any,
        { name: "row", expectedGpus: ["h200"], gpuCount: item.row.gpu_count, nvswitchCount: item.row.nvswitch_count } as any,
        fromHex(item.nonce),
        a === null
          ? null
          : { request: blob(a.request)!, status: 200, body: blob(a.body)!, answeredAt: a.at, keys: parseGpuKeys(blob(a.keys)!), error: null },
        pinnedPolicy(item.policy),
      );
      const got = {
        result: check.result,
        mode: verdict?.mode ?? null,
        attested: verdict === null ? null : plain(gpuAttested(verdict)),
        scope: verdict === null ? null : gpuScopeText(verdict),
        record: verdict === null ? null : plain(gpuRecord(verdict)),
        detail: check.result === "fail" ? null : check.detail,
      };
      const want = { result: item.result, mode: item.mode, attested: item.attested, scope: item.scope, record: item.record, detail: item.result === "fail" ? null : item.detail };
      if (canonical(got) !== canonical(want)) mismatches.push(`${item.name}: TS=${canonical(got)} PY=${canonical(want)}`);
    }
    expect(mismatches).toEqual([]);
    const passed = hopper.filter((item) => item.result === "pass").map((item) => item.name);
    expect(passed).toEqual([
      "one, row of 1, switches 0 [], asked True",
      "one, row of 1, switches None None, asked True",
      "a whole board, row of 8, switches 4 [], asked True",
      "one with a header, row of 1, switches 0 [], asked True",
      "one with a header, row of 1, switches None None, asked True",
      "one of a later minor version, row of 1, switches 0 [], asked True",
      "one of a later minor version, row of 1, switches None None, asked True",
      "a whole board with headers, row of 8, switches 4 [], asked True",
      "one whose version field differs, row of 1, switches 0 [], asked True",
      "one whose version field differs, row of 1, switches None None, asked True",
      "one without the version field, row of 1, switches 0 [], asked True",
      "one without the version field, row of 1, switches None None, asked True",
      "one, 3.0 answer, row of 1, switches 0 [], asked True",
      "one, 3.0 answer, row of 1, switches None None, asked True",
      "one, another version on the GPU, row of 1, switches 0 [], asked True",
      "one, another version on the GPU, row of 1, switches None None, asked True",
      "one, no version on the GPU, row of 1, switches 0 [], asked True",
      "one, no version on the GPU, row of 1, switches None None, asked True",
      "one, no signed revocation answer, row of 1, switches 0 [], asked True",
      "one, no signed revocation answer, row of 1, switches None None, asked True",
      "one, no fresh revocation answer, row of 1, switches 0 [], asked True",
      "one, no fresh revocation answer, row of 1, switches None None, asked True",
      "one, neither stated, row of 1, switches 0 [], asked True",
      "one, neither stated, row of 1, switches None None, asked True",
      "one with a header, 4.0 answer, row of 1, switches 0 [], asked True",
      "one with a header, 4.0 answer, row of 1, switches None None, asked True",
      "a whole board with headers, 4.0 answer, row of 8, switches 4 [], asked True",
    ]);
    // A header of an unknown version is no verdict on every row that takes the evidence.
    const unproven = hopper.filter((item) => item.name.startsWith("one of an ") && item.row.gpu_count === 1 && item.row.nvswitch_count !== 4 && item.nvswitch_raw !== "[{}]" && item.nvswitch_raw !== "{}");
    expect(unproven.length).toBe(12);
    expect(new Set(unproven.map((item) => item.result))).toEqual(new Set(["unproven"]));
    // Without a signed and fresh revocation answer there is no verdict, and any other miss fails.
    const revocation = (kinds: string[]) => hopper.filter((item) => item.name.startsWith("one with a header, ") && kinds.some((kind) => item.name.includes(`, ${kind}, row of 1, switches 0 [], asked True`))).map((item) => item.result);
    expect(revocation(["no signed revocation answer", "no fresh revocation answer", "neither stated", "neither, and refused for it"])).toEqual(["unproven", "unproven", "unproven", "unproven"]);
    expect(revocation(["neither, and debug on", "neither, and no revocation status", "neither, and no chain", "neither, and another device"])).toEqual(["fail", "fail", "fail", "fail"]);
  });

  it("verifies every recorded quote as the Python DCAP layer does", async () => {
    expect(tdx.length).toBe(28);
    const mismatches: string[] = [];
    for (const item of tdx) {
      const label = `${item.quote} ${item.variant}`;
      let got: Record<string, unknown>;
      try {
        const verdict = await verifyTdxQuoteOffline(blob(item.raw)!, item.collateral, item.now);
        got = {
          status: verdict.status,
          fallback: verdict.fallback,
          checks: verdict.checks.map((c) => [c.name, c.passed]),
          td10: plain(Object.fromEntries(verdict.td10)),
          advisory_ids: plain(verdict.verified.get("advisory_ids") ?? []),
        };
      } catch (error) {
        if (!(error instanceof VerifierUnavailable || error instanceof TdxQuoteRejected)) throw error;
        got = { raises: error instanceof VerifierUnavailable ? "VerifierUnavailable" : "TdxQuoteRejected" };
      }
      const want = item.raises !== undefined ? { raises: item.raises } : { status: item.status, fallback: item.fallback, checks: item.checks, td10: item.td10, advisory_ids: item.advisory_ids };
      if (canonical(got) !== canonical(want)) mismatches.push(`${label}: TS=${canonical(got)} PY=${canonical(want)}`);
    }
    expect(mismatches).toEqual([]);
  });

  it("resolves TCB levels by module identity, and reads verdict documents, as the Python policy does", () => {
    expect(policy.resolve.length).toBeGreaterThan(60);
    const mismatches: string[] = [];
    for (const item of policy.resolve) {
      let got: unknown;
      try {
        got = plain(
          resolveTcbViaModuleIdentity({
            tcbInfoJson: item.tcb_info,
            qeIdentityJson: item.qe_identity,
            teeTcbSvn: item.args.tee_tcb_svn,
            cpuSvn: item.args.cpu_svn,
            pceSvn: item.args.pce_svn,
            mrSignerSeam: fromHex(item.args.mr_signer_seam),
            seamAttributes: fromHex(item.args.seam_attributes),
            rawQuote: blob(item.raw)!,
          }),
        );
      } catch (error) {
        if (!(error instanceof TdxPolicyError)) throw error;
        got = "TdxPolicyError";
      }
      const want = item.raises ?? item.result;
      if (canonical(got) !== canonical(want)) mismatches.push(`${item.case} ${item.variant}: TS=${canonical(got)} PY=${canonical(want)}`);
    }
    for (const item of policy.verdicts) {
      const got = evaluateTdxVerdict(parse(JSON.stringify(item.document)), item.allow, item.accepted).map((c) => [c.name, c.passed]);
      if (canonical(got) !== canonical(item.checks)) mismatches.push(`verdict ${JSON.stringify(item.document)}: TS=${canonical(got)} PY=${canonical(item.checks)}`);
    }
    expect(mismatches).toEqual([]);
  });
});
