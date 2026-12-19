// verifyInstance end to end with a stub fetcher that serves Intel's PCS and NVIDIA's NRAS answers
// as recorded: the collateral it assembles is the recorded one, every request goes through the
// fetcher (and carries no content), and failures and timeouts are answers, never exceptions.

import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { fromHex, utf8Encode } from "../src/bytes.js";
import { dumps, JsonObject, parse } from "../src/json.js";
import { answerFor } from "../src/verify.js";
import { createVerifierCache, verifyInstance, type VerifyOptions } from "../src/verify.js";
import type { FetchInit } from "../src/fetcher.js";
import { fetchCollateral } from "../src/tdx/collateral.js";
import { b64decodeValidate, b64encode } from "../src/b64.js";
import * as vec from "./vectors.js";

const ROOT_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

interface Logged {
  url: string;
  init: FetchInit;
}

function response(status: number, body: Uint8Array, headers: Record<string, string> = {}) {
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { status, headers: { get: (name: string) => lower.get(name.toLowerCase()) ?? null }, arrayBuffer: async () => body.slice().buffer };
}

/** A fetcher serving the case's collateral as Intel's PCS does, and NVIDIA's recorded answers. */
function stub(c: vec.Case, log: Logged[], options: { pccs?: boolean; failNras?: boolean; hang?: boolean } = {}) {
  const collateral = parse(c.collateral) as JsonObject;
  const text = (name: string) => collateral.get(name) as string;
  const enc = (name: string) => encodeURIComponent(text(name));
  return async (url: string, init: FetchInit) => {
    log.push({ url, init });
    if (options.hang) return new Promise<never>(() => {});
    const path = url.replace(/^https:\/\/[^/]+/, "").replace(/^\/relay/, "");
    if (path.startsWith("/sgx/certification/v4/pckcrl?")) return response(200, fromHex(text("pck_crl")), { "SGX-PCK-CRL-Issuer-Chain": enc("pck_crl_issuer_chain") });
    if (path.startsWith("/tdx/certification/v4/tcb?fmspc=")) {
      const body = `{"tcbInfo":${text("tcb_info")},"signature":"${text("tcb_info_signature")}"}`;
      return response(200, utf8Encode(body), { "TCB-Info-Issuer-Chain": enc("tcb_info_issuer_chain") });
    }
    if (path.startsWith("/tdx/certification/v4/qe/identity")) {
      const body = `{"enclaveIdentity":${text("qe_identity")},"signature":"${text("qe_identity_signature")}"}`;
      return response(200, utf8Encode(body), { "SGX-Enclave-Identity-Issuer-Chain": enc("qe_identity_issuer_chain") });
    }
    if (path === "/sgx/certification/v4/rootcacrl") {
      return options.pccs ? response(200, utf8Encode(text("root_ca_crl"))) : response(404, new Uint8Array());
    }
    if (url === ROOT_CRL_URL) return response(200, fromHex(text("root_ca_crl")));
    if (url.endsWith("/v4/attest/gpu")) {
      if (options.failNras) throw new Error("connection refused");
      return response(200, c.nrasAnswer);
    }
    if (url.endsWith("/.well-known/jwks.json")) return response(200, c.jwks);
    return response(404, new Uint8Array());
  };
}

function optionsFor(c: vec.Case, log: Logged[], extra: Partial<VerifyOptions> = {}, stubOptions = {}): VerifyOptions {
  return { nonce: c.nonce, e2ePubkey: c.key, measurements: vec.measurementsBytes(), fetcher: stub(c, log, stubOptions), now: c.at, ...extra };
}

const chuteAnswer = (c: vec.Case) => utf8Encode(dumps(c.answer), true);

const originalFetch = globalThis.fetch;

beforeAll(async () => {
  await vec.ensureDcap();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("verifyInstance", () => {
  it("verifies a listed instance with collateral and NVIDIA's answer fetched through the fetcher", async () => {
    globalThis.fetch = (() => {
      throw new Error("the package used the global fetch");
    }) as typeof fetch;
    const c = vec.load("h200-1.5.0");
    const log: Logged[] = [];
    const result = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at }, optionsFor(c, log));
    expect(result.verified).toBe(true);
    expect(result.code).toBe("ok");
    expect(result.level).toBe("vm");
    expect(result.details.layout).toBe("unbound");
    expect(result.details.gpuMode).toBe("ppcie-per-gpu");
    expect(result.validUntil?.getTime()).toBe(c.at + 900_000);
    const urls = log.map((l) => l.url.split("?")[0]);
    expect(urls.sort()).toEqual(
      [
        "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl",
        "https://api.trustedservices.intel.com/tdx/certification/v4/tcb",
        "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
        ROOT_CRL_URL,
        "https://nras.attestation.nvidia.com/v4/attest/gpu",
        "https://nras.attestation.nvidia.com/.well-known/jwks.json",
      ].sort(),
    );
    // The only request body is NVIDIA's GPU request: the GPU evidence under n, nothing else.
    const posted = log.filter((l) => l.init.body !== undefined);
    expect(posted.length).toBe(1);
    const sent = parse(new TextDecoder().decode(posted[0]!.init.body)) as JsonObject;
    expect([...sent.keys()]).toEqual(["nonce", "evidence_list", "arch", "claims_version"]);
  });

  it("assembles the collateral Intel's PCS serves into the recorded collateral", async () => {
    for (const name of vec.CASES) {
      const c = vec.load(name);
      const quote = b64decodeValidate(vec.entry(c).get("quote") as string);
      const fetched = await fetchCollateral(quote, { fetcher: stub(c, []) });
      const recorded = parse(c.collateral) as JsonObject;
      const got = parse(fetched.collateralJson) as JsonObject;
      for (const key of recorded.keys()) expect(got.get(key)).toEqual(recorded.get(key));
    }
  });

  it("reads a PCCS's hex root CRL as dcap-qvl does", async () => {
    const c = vec.load("h200-1.6.0");
    const log: Logged[] = [];
    const quote = b64decodeValidate(vec.entry(c).get("quote") as string);
    const fetched = await fetchCollateral(quote, { fetcher: stub(c, log, { pccs: true }), pccsUrl: "https://pccs.example/relay/" });
    expect((parse(fetched.collateralJson) as JsonObject).get("root_ca_crl")).toEqual((parse(c.collateral) as JsonObject).get("root_ca_crl"));
    expect(log.some((l) => l.url === ROOT_CRL_URL)).toBe(false);
  });

  it("refuses a bound instance whose listed key it cannot bind, without asking NVIDIA", async () => {
    const c = vec.load("h200-1.6.0");
    const log: Logged[] = [];
    const result = await verifyInstance(
      { chuteId: c.chuteId, instanceId: c.instanceId, configId: c.meta.get("config_id") as string, chuteEvidence: chuteAnswer(c), fetchedAt: c.at },
      optionsFor(c, log),
    );
    expect([result.verified, result.code, result.level]).toEqual([false, "key_binding", null]);
    expect(result.details.checks?.I3.result).toBe("pass");
    expect(log.some((l) => l.url.includes("nvidia"))).toBe(false);
  });

  it("names a strong level only for a bound, digest-pinned pass", async () => {
    const c = vec.load("h200-1.6.0");
    const pinned = answerFor(await vec.verify(c, { imageDigests: vec.imageDigests() }), false);
    expect([pinned.verified, pinned.level, pinned.details.imageDigestPinned]).toEqual([true, "strong", true]);
    // The workload the TD attested: only on a pass, and only of a quote that binds it.
    const signed = vec.entry(c).get("workload") as JsonObject;
    expect(pinned.details.workload).toEqual({ chute_id: signed.get("chute_id"), config_id: signed.get("config_id"), image_digest: signed.get("image_digest") });
    const refused = answerFor(await vec.verify(c, { e2ePubkey: vec.OTHER_KEY }), false);
    expect([refused.verified, refused.details.workload]).toEqual([false, null]);
    const unpinned = answerFor(await vec.verify(c), false);
    expect([unpinned.verified, unpinned.level]).toEqual([true, "vm"]);
    const old = answerFor(await vec.verify(vec.load("h200-1.5.0"), { imageDigests: vec.imageDigests() }), false);
    expect([old.verified, old.level, old.details.workload]).toEqual([true, "vm", null]);
  });

  it("answers unavailable when NVIDIA cannot be reached, and timeout when nothing answers", async () => {
    const c = vec.load("h200-1.5.0");
    const evidence = { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at };
    const down = await verifyInstance(evidence, optionsFor(c, [], {}, { failNras: true }));
    expect([down.verified, down.code]).toEqual([false, "unavailable"]);
    expect(down.details.checks?.I7.result).toBe("unproven");
    const hung = await verifyInstance(evidence, optionsFor(c, [], { timeoutMs: 200 }, { hang: true }));
    expect([hung.verified, hung.code]).toEqual([false, "timeout"]);
  });

  it("answers unavailable for an instance the chute's evidence fails, excludes or lacks", async () => {
    const c = vec.load("h200-1.5.0");
    const other = "11111111-1111-1111-1111-111111111111";
    for (const [field, expected] of [
      ["failed_instance_ids", "failed"],
      ["excluded_instance_ids", "excluded"],
    ] as const) {
      const body = new JsonObject(c.answer);
      body.set(field, [other]);
      const result = await verifyInstance({ chuteId: c.chuteId, instanceId: other, chuteEvidence: utf8Encode(dumps(body)) }, optionsFor(c, []));
      expect([result.code, result.reason.includes(expected)]).toEqual(["unavailable", true]);
    }
    const missing = await verifyInstance({ chuteId: c.chuteId, instanceId: "33333333-3333-3333-3333-333333333333", chuteEvidence: chuteAnswer(c) }, optionsFor(c, []));
    expect(missing.code).toBe("unavailable");
  });

  it("verifies the per-instance answer, and reuses fetched collateral and keys", async () => {
    const c = vec.load("h200-1.5.0");
    const log: Logged[] = [];
    const cache = createVerifierCache();
    const e = vec.entry(c);
    const document = utf8Encode(dumps(e));
    for (let i = 0; i < 2; i++) {
      const result = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, document, fetchedAt: c.at }, optionsFor(c, log, { cache, now: c.at }));
      expect(result.verified).toBe(true);
    }
    expect(log.filter((l) => l.url.includes("pckcrl")).length).toBe(1);
    expect(log.filter((l) => l.url.includes("jwks")).length).toBe(1);
    expect(log.filter((l) => l.url.includes("attest/gpu")).length).toBe(2);
  });

  it("refuses evidence that does not parse, and a missing fetcher", async () => {
    const c = vec.load("h200-1.5.0");
    const broken = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, document: utf8Encode("{}") }, optionsFor(c, []));
    expect([broken.verified, broken.code]).toEqual([false, "quote_invalid"]);
    const noFetcher = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, document: utf8Encode("{}") }, { ...optionsFor(c, []), fetcher: undefined as never });
    expect(noFetcher.code).toBe("unavailable");
  });

  it("says when the GPU check is off", async () => {
    const c = vec.load("h200-1.5.0");
    const log: Logged[] = [];
    const result = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at }, optionsFor(c, log, { gpu: "off" }));
    expect([result.verified, result.details.gpuMode, result.details.checks?.I7.result]).toEqual([true, "off", "not_applicable"]);
    expect(log.some((l) => l.url.includes("nvidia"))).toBe(false);
  });

  it("dates the verdict from the evidence's fetch time, never later than now, and refuses stale evidence", async () => {
    const c = vec.load("h200-1.5.0");
    const evidence = { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c) };
    const future = await verifyInstance({ ...evidence, fetchedAt: c.at + 3_600_000 }, optionsFor(c, []));
    expect([future.verified, future.validUntil?.getTime()]).toEqual([true, c.at + 900_000]);
    const stale = await verifyInstance({ ...evidence, fetchedAt: c.at - 901_000 }, optionsFor(c, []));
    expect([stale.verified, stale.code]).toEqual([false, "unavailable"]);
  });

  it("falls back to the instance's own evidence when the chute's evidence lacks it", async () => {
    const c = vec.load("h200-1.5.0");
    const body = new JsonObject(c.answer);
    body.set("evidence", []);
    const result = await verifyInstance(
      { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: utf8Encode(dumps(body)), document: utf8Encode(dumps(vec.entry(c))), fetchedAt: c.at },
      optionsFor(c, []),
    );
    expect([result.verified, result.code]).toEqual([true, "ok"]);
  });

  it("raises the collateral's evaluation floor on request", async () => {
    const c = vec.load("h200-1.5.0");
    const evidence = { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at };
    const raised = await verifyInstance(evidence, optionsFor(c, [], { minTcbEvaluationDataNumber: 1000 }));
    expect([raised.verified, raised.code, raised.details.checks?.I3.result]).toEqual([false, "unavailable", "unproven"]);
    const lowered = await verifyInstance(evidence, optionsFor(c, [], { minTcbEvaluationDataNumber: 1 }));
    expect(lowered.verified).toBe(true);
  });

  it("stops reading an answer past its bound", async () => {
    const c = vec.load("h200-1.5.0");
    let pulled = 0;
    const endless = (url: string) => {
      if (!url.includes("pckcrl")) return Promise.resolve(response(404, new Uint8Array()));
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulled++;
          controller.enqueue(new Uint8Array(1 << 20));
        },
      });
      return Promise.resolve({ ...response(200, new Uint8Array()), body });
    };
    const result = await verifyInstance(
      { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at },
      { ...optionsFor(c, []), fetcher: endless },
    );
    expect(result.code).toBe("unavailable");
    expect(pulled).toBeLessThan(10);
  });

  it("answers clock when the device's clock is behind NVIDIA's answer", async () => {
    const c = vec.load("h200-1.5.0");
    const answered = Date.parse(c.meta.get("nras_answered_at") as string);
    const now = answered - 200_000;
    const result = await verifyInstance(
      { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: now },
      optionsFor(c, [], { now }),
    );
    expect([result.verified, result.code]).toEqual([false, "clock"]);
    expect(result.reason).toContain("the local clock is behind NVIDIA's");
    expect(result.details.checks?.I7.code).toBe("clock");
  });

  it("asks NVIDIA only after the TD's own checks pass, and says what NVIDIA attested", async () => {
    const c = vec.load("h200-1.5.0");
    const asked = (log: Logged[]) => log.filter((l) => l.url.endsWith("/v4/attest/gpu")).length;
    // A quote Intel's signature does not cover (I3), and an attested body its certificate's key
    // did not sign (I5): refused without a request to NVIDIA.
    const flipped = vec.flipQuote(vec.entry(c), 48 + 584 + 4 + 10);
    const signature = vec.entry(c);
    const raw = b64decodeValidate(signature.get("signature") as string);
    raw[10] = raw[10]! ^ 1;
    signature.set("signature", b64encode(raw));
    for (const changed of [flipped, signature]) {
      const answer = new JsonObject([
        ["evidence", [changed]],
        ["failed_instance_ids", []],
        ["excluded_instance_ids", []],
      ]);
      const log: Logged[] = [];
      const result = await verifyInstance(
        { chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: utf8Encode(dumps(answer), true), fetchedAt: c.at },
        optionsFor(c, log),
      );
      expect(result.verified).toBe(false);
      expect(result.details.gpu).toBeNull();
      expect(asked(log)).toBe(0);
    }
    const log: Logged[] = [];
    const result = await verifyInstance({ chuteId: c.chuteId, instanceId: c.instanceId, chuteEvidence: chuteAnswer(c), fetchedAt: c.at }, optionsFor(c, log));
    expect(result.verified).toBe(true);
    expect(result.details.gpu).toEqual({ attested: 8, of: 8, mode: "ppcie-per-gpu", one_gpu: false });
    expect(asked(log)).toBe(1);
  });
});
