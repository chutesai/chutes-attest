// Copy the packaged GPU appraisal policy (chutes_attest/inference_evidence/nvattest/policy/
// gpu_claims_v3.json) into src/nras/policyText.ts as its exact text. `--check` compares instead.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../../chutes_attest/inference_evidence/nvattest/policy/gpu_claims_v3.json", import.meta.url));
const target = fileURLToPath(new URL("../src/nras/policyText.ts", import.meta.url));
const text = readFileSync(source, "utf8");
const out =
  "// Written by tools/sync-policy.mjs: the exact text of chutes_attest/inference_evidence/nvattest/\n" +
  "// policy/gpu_claims_v3.json, whose sha256 nras.ts pins (POLICY_SHA256).\n" +
  `export const POLICY_TEXT = ${JSON.stringify(text)};\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== out) {
    console.error("src/nras/policyText.ts differs from the packaged policy; run node tools/sync-policy.mjs");
    process.exit(1);
  }
} else {
  writeFileSync(target, out);
}
