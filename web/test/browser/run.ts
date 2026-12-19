// Runs the verifier on the recorded cases inside a browser (a page or a worker): the dcap module
// compiled from same-origin bytes, WebCrypto for the signatures, every input fetched from the test
// server. ``runVm`` runs the TDX VM endpoint check: its pass (Intel's verifier a stand-in;
// WebCrypto's Ed25519 and SHA-512) and the genuine GCP quote under Intel DCAP. Used by csp.test.ts.

import { loadDcap } from "../../src/dcap/dcap.js";
import { verifyWithBinding } from "../../src/checks.js";
import { parseChuteEvidence } from "../../src/chuteEvidence.js";
import { keyBinding } from "../../src/common.js";
import { parse, type JsonObject } from "../../src/json.js";
import { parseMeasurements } from "../../src/measurements.js";
import { gpuRequest, parseGpuKeys } from "../../src/nras/nras.js";
import { offlineQuoteVerifier } from "../../src/checks.js";
import { dcapLoaded } from "../../src/dcap/dcap.js";
import { evaluateVmEndpoint, parseVmListing } from "../../src/vmEndpoint.js";
import { documentItem, ENDPOINT_ID, registersOf, standIn, vmFixtures } from "../vmCommon.js";

const CASES = ["h200-1.5.0", "h200-1.6.0", "pro6000-1.5.0-one-gpu"];
const PLACEHOLDER = btoa(String.fromCharCode(...new Uint8Array(1184).fill(0x5a)));

async function bytes(path: string): Promise<Uint8Array> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

const text = async (path: string) => new TextDecoder().decode(await bytes(path));

async function gunzip(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function runAll(): Promise<Record<string, unknown>> {
  await loadDcap(fetch("/dcap.wasm"));
  const measurements = parseMeasurements(await bytes("/fixtures/tdx-measurements.json"), "live");
  const out: Record<string, unknown> = {};
  for (const name of CASES) {
    const base = `/fixtures/${name}/`;
    const meta = parse(await text(`${base}case.json`)) as JsonObject;
    const answerBytes = await gunzip(await bytes(`${base}chute-evidence.json.gz`));
    const chuteId = meta.get("chute_id") as string;
    const instanceId = meta.get("instance_id") as string;
    const nonce = meta.get("nonce") as string;
    let key = PLACEHOLDER;
    let binding: ((n: string, k: string) => Uint8Array) | undefined;
    if (meta.get("listing") === true) {
      const listing = parse(await text(`${base}listing.json`)) as JsonObject;
      key = (listing.get("instances") as JsonObject[]).find((i) => i.get("instance_id") === instanceId)!.get("e2e_pubkey") as string;
    } else {
      const n = Uint8Array.from((meta.get("gpu_challenge") as string).match(/../g)!.map((h) => parseInt(h, 16)));
      binding = (a, b) => (b === PLACEHOLDER && a === nonce ? n : keyBinding(a, b));
    }
    const n = binding ? binding(nonce, key) : keyBinding(nonce, key);
    const answer = parseChuteEvidence(answerBytes, chuteId);
    const evidence = answer.entries.find((e) => e.instanceId === instanceId)!;
    const verdict = await verifyWithBinding(evidence, {
      nonce,
      chuteId,
      instanceId,
      e2ePubkey: key,
      configId: (meta.get("config_id") as string | undefined) ?? null,
      version: (meta.get("version") as string | undefined) ?? null,
      measurements,
      collateral: await text(`${base}collateral.json`),
      gpu: {
        request: gpuRequest(evidence.gpuEvidence, Array.from(n, (b) => b.toString(16).padStart(2, "0")).join("")),
        status: 200,
        body: await bytes(`${base}nras-answer.json`),
        answeredAt: Math.floor(Date.parse(meta.get("nras_answered_at") as string) / 1000),
        keys: parseGpuKeys(await bytes(`${base}nras-jwks.json`)),
      },
      at: Date.parse(meta.get("evidence_at") as string),
      chuteIdAsked: chuteId,
    }, binding ?? keyBinding);
    out[name] = { verdict: verdict.verdict, code: verdict.code, layout: verdict.layout, checks: Object.fromEntries(Object.entries(verdict.checks).map(([k, v]) => [k, v.result])) };
  }
  return out;
}

export async function runVm(): Promise<Record<string, unknown>> {
  const json = async (path: string) => JSON.parse(await text(path));
  const f = vmFixtures(await json("/vm-fixtures/reportdata.json"), await json("/vm-fixtures/measurements.json"), await json("/vm-fixtures/quote.json"));
  const out: Record<string, unknown> = {};
  const gcpAt = Math.floor(Date.parse(JSON.parse(await text("/gcp-fixtures/collateral.json")).fetched_at) / 1000) * 1000;
  const base = {
    listing: parseVmListing(f.listingBytes(), ENDPOINT_ID),
    endpointId: ENDPOINT_ID,
    instanceId: f.INSTANCE.instance_id,
    nonce: f.NONCE1,
    measurementKeys: [f.KEY1],
    machineTypes: ["c3-standard-4"],
    collateral: JSON.stringify(JSON.parse(await text("/gcp-fixtures/documents.json")).documents.dcap),
    at: gcpAt,
  };
  try {
    const pass = await evaluateVmEndpoint({ ...base, attest: f.attestBody(f.PLAIN), verifyQuote: standIn() });
    const unsigned = await evaluateVmEndpoint({ ...base, attest: f.attestBody(f.PLAIN), measurementKeys: [f.KEY2], verifyQuote: standIn() });
    out.pass = { verified: pass.verified, code: pass.code, unsigned: unsigned.code };
  } catch (error) {
    out.passError = `${(error as Error).name}: ${(error as Error).message}`;
  }
  try {
    if (!dcapLoaded()) await loadDcap(fetch("/dcap.wasm"));
    const genuine = await bytes("/gcp-fixtures/quote.bin");
    const document = f.measurementDocument([{ machine_type: "c3-standard-4", ...registersOf(genuine) }]);
    const listing = f.baseListing();
    listing.measurements = [documentItem(document, await f.sign("measurement-key-1", document))];
    const result = await evaluateVmEndpoint({ ...base, listing: parseVmListing(f.listingBytes(listing), ENDPOINT_ID), attest: f.attestBody(genuine), verifyQuote: offlineQuoteVerifier() });
    out.genuine = { code: result.code, rows: Object.fromEntries(result.details.rows.map((r) => [r.row, r.status])), tcbStatus: result.details.tcbStatus };
  } catch (error) {
    out.genuineError = `${(error as Error).name}: ${(error as Error).message}`;
  }
  return out;
}
