// What the package is made of: the pinned dcap-qvl module (no imports, the release the Python
// verifier pins), the pinned trust roots and policy, and no network or eval of its own.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DCAP_WASM_SHA256, dcapVersion, loadDcap } from "../src/dcap/dcap.js";
import { POLICY_4_SHA256, POLICY_SHA256, packagedPolicy } from "../src/nras/nras.js";
import { policyAnchors } from "../src/nras/policy.js";
import { POLICY_4_TEXT, POLICY_TEXT } from "../src/nras/policyText.js";
import { sha256Hex } from "../src/sha256.js";
import { INTEL_SGX_ROOT_CA_DER, INTEL_SGX_ROOT_CA_SHA256 } from "../src/tdx/verify.js";
import { utf8Encode } from "../src/bytes.js";
import * as vec from "./vectors.js";

const WEB = fileURLToPath(new URL("..", import.meta.url));
const REPO = fileURLToPath(new URL("../../", import.meta.url));

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sources(path) : path.endsWith(".ts") ? [path] : [];
  });
}

describe("the dcap-qvl module", () => {
  it("is the pinned build of dcap-qvl 0.5.3 and imports nothing", async () => {
    const bytes = readFileSync(vec.WASM);
    expect(sha256Hex(bytes)).toBe(DCAP_WASM_SHA256);
    const module = new WebAssembly.Module(bytes);
    expect(WebAssembly.Module.imports(module)).toEqual([]);
    const lock = readFileSync(`${WEB}dcap-wasm/Cargo.lock`, "utf8");
    expect(lock).toMatch(/name = "dcap-qvl"\nversion = "0\.5\.3"/);
    await vec.ensureDcap();
    expect(await dcapVersion()).toBe("0.5.3");
  });

  it("loads only the pinned bytes", async () => {
    const bytes = readFileSync(vec.WASM);
    const changed = new Uint8Array(bytes);
    changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
    await expect(loadDcap(changed)).rejects.toThrow(/not the pinned/);
  });
});

describe("the trust roots and the policy", () => {
  it("pins Intel's SGX root as the Python verifier does", () => {
    expect(sha256Hex(INTEL_SGX_ROOT_CA_DER)).toBe(INTEL_SGX_ROOT_CA_SHA256);
    const python = readFileSync(`${REPO}chutes_attest/intel_root.py`, "utf8");
    expect(python).toContain(INTEL_SGX_ROOT_CA_SHA256);
  });

  it("carries the packaged GPU appraisal policy byte for byte", () => {
    const python = readFileSync(`${REPO}chutes_attest/inference_evidence/nvattest/policy/gpu_claims_v3.json`, "utf8");
    expect(POLICY_TEXT).toBe(python);
    expect(sha256Hex(utf8Encode(POLICY_TEXT))).toBe(POLICY_SHA256);
    expect(packagedPolicy().sha256).toBe(POLICY_SHA256);
    expect([...policyAnchors(packagedPolicy())].sort()).toEqual([
      "2df8907cf4d6c277b855d407ec178a649930a8e73f7294e8fce66e6ee27c5175",
      "38e3daf3cdbd5243bb15dd7993edcdd83a7238cb6745b980f8f3bf0a31a0d343",
    ]);
    const nras = readFileSync(`${REPO}chutes_attest/inference_evidence/nras.py`, "utf8");
    expect(nras).toContain(`POLICY_SHA256 = "${POLICY_SHA256}"`);
    expect(POLICY_4_TEXT).toBe(readFileSync(`${REPO}chutes_attest/policy/gpu_claims_v4.json`, "utf8"));
    expect(packagedPolicy("4.0").sha256).toBe(POLICY_4_SHA256);
    expect(policyAnchors(packagedPolicy("4.0"))).toEqual(policyAnchors(packagedPolicy()));
    expect(nras).toContain(`POLICY_4_SHA256 = "${POLICY_4_SHA256}"`);
  });
});

describe("the third-party licences", () => {
  it("name every crate dcap-qvl brings into the module, with their texts, and ship in the package", () => {
    const text = readFileSync(`${WEB}THIRD_PARTY_LICENSES`, "utf8");
    for (const crate of ["dcap-qvl 0.5.3", "ring 0.17.14", "dcap-qvl-webpki 0.103.4+dcap.1", "serde_json 1.0.149", "x509-cert 0.2.5"]) {
      expect(text).toContain(`  - ${crate} `);
    }
    expect(text).toContain("Permission is hereby granted");
    expect(text).toContain("Apache License");
    expect(text).toContain("The Rust standard library");
    const manifest = JSON.parse(readFileSync(`${WEB}package.json`, "utf8"));
    expect(manifest.files).toContain("THIRD_PARTY_LICENSES");
  });
});

describe("the sources", () => {
  it("open no connection and evaluate no code of their own", () => {
    for (const path of sources(`${WEB}src`)) {
      const text = readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      for (const forbidden of [/\bfetch\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /importScripts/, /\beval\(/, /new Function\(/, /from "node:/]) {
        expect([path, forbidden.test(text)]).toEqual([path, false]);
      }
    }
  });
});
