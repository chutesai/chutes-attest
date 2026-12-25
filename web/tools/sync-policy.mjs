// Copy the packaged GPU appraisal policies (chutes_attest/inference_evidence/nvattest/policy/
// gpu_claims_v3.json and chutes_attest/policy/gpu_claims_v4.json) into src/nras/policyText.ts as their
// exact text. `--check` compares instead.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const read = (path) => readFileSync(fileURLToPath(new URL(`../../chutes_attest/${path}`, import.meta.url)), "utf8");
const target = fileURLToPath(new URL("../src/nras/policyText.ts", import.meta.url));
const out =
  "// Written by tools/sync-policy.mjs: the exact text of chutes_attest/inference_evidence/nvattest/\n" +
  "// policy/gpu_claims_v3.json, whose sha256 nras.ts pins (POLICY_SHA256).\n" +
  `export const POLICY_TEXT = ${JSON.stringify(read("inference_evidence/nvattest/policy/gpu_claims_v3.json"))};\n` +
  "// The exact text of chutes_attest/policy/gpu_claims_v4.json (POLICY_4_SHA256).\n" +
  `export const POLICY_4_TEXT = ${JSON.stringify(read("policy/gpu_claims_v4.json"))};\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== out) {
    console.error("src/nras/policyText.ts differs from the packaged policies; run node tools/sync-policy.mjs");
    process.exit(1);
  }
} else {
  writeFileSync(target, out);
}
