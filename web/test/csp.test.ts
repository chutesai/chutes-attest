// The package in a real browser (Chromium, Playwright) under the chat's Content-Security-Policy:
// the dcap module compiles with 'wasm-unsafe-eval' and without 'unsafe-eval', in a page and in a
// module worker, and every recorded case passes there; without 'wasm-unsafe-eval' it does not
// compile (the policy is enforced, so the first result means something).

import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { chromium, type Browser } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const WEB = fileURLToPath(new URL("..", import.meta.url));
const ASSETS = fileURLToPath(new URL("../../tests/assets/inference/", import.meta.url));
const SERVED: Record<string, string> = {
  "/fixtures/": ASSETS,
  "/vm-fixtures/": fileURLToPath(new URL("./vm-endpoint/", import.meta.url)),
  "/gcp-fixtures/": fileURLToPath(new URL("../../tests/assets/gcp_tdx_offline/", import.meta.url)),
};
const POLICIES: Record<string, string> = {
  ok: "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'",
  "no-wasm": "default-src 'none'; script-src 'self'; connect-src 'self'; worker-src 'self'",
};

let server: Server;
let origin = "";
let browser: Browser;

async function bundle(entry: string): Promise<string> {
  const result = await build({ entryPoints: [`${WEB}test/browser/${entry}`], bundle: true, format: "esm", platform: "browser", target: "es2022", write: false, minify: true });
  return result.outputFiles[0]!.text;
}

beforeAll(async () => {
  const page = await bundle("page.ts");
  const worker = await bundle("worker.ts");
  for (const code of [page, worker]) {
    expect(code).not.toMatch(/\beval\(|new Function\(/);
  }
  const wasm = readFileSync(`${WEB}dcap/dcap.wasm`);
  server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    const csp = POLICIES[url.searchParams.get("csp") ?? "ok"] ?? POLICIES.ok!;
    const send = (type: string, body: string | Uint8Array, policy = true) => {
      response.writeHead(200, { "Content-Type": type, ...(policy ? { "Content-Security-Policy": csp } : {}) });
      response.end(body);
    };
    if (url.pathname === "/") return send("text/html", '<!doctype html><script type="module" src="/page.js"></script>');
    if (url.pathname === "/page.js") return send("text/javascript", page, false);
    if (url.pathname === "/worker.js") return send("text/javascript", worker);
    if (url.pathname === "/dcap.wasm") return send("application/wasm", wasm, false);
    for (const [prefix, dir] of Object.entries(SERVED)) {
      if (!url.pathname.startsWith(prefix)) continue;
      const path = url.pathname.slice(prefix.length);
      if (path.includes("..")) return response.writeHead(400).end();
      try {
        return send("application/octet-stream", readFileSync(`${dir}${path}`), false);
      } catch {
        return response.writeHead(404).end();
      }
    }
    response.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  origin = `http://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`;
  browser = await chromium.launch();
}, 120_000);

afterAll(async () => {
  await browser?.close();
  server?.close();
});

async function resultFor(policy: string): Promise<Record<string, any>> {
  const page = await browser.newPage();
  try {
    await page.goto(`${origin}/?csp=${policy}`);
    await page.waitForFunction(() => (globalThis as { __result?: unknown }).__result !== undefined, undefined, { timeout: 60_000 });
    return (await page.evaluate(() => (globalThis as { __result?: unknown }).__result)) as Record<string, any>;
  } finally {
    await page.close();
  }
}

describe("under a CSP with 'wasm-unsafe-eval' and no 'unsafe-eval'", () => {
  it("every recorded case passes in the page and in a module worker", async () => {
    const result = await resultFor("ok");
    expect(result.pageError).toBeUndefined();
    expect(result.violations).toEqual([]);
    for (const where of [result.page, result.worker.result]) {
      expect(Object.keys(where).sort()).toEqual(["h200-1.5.0", "h200-1.6.0", "pro6000-1.5.0-one-gpu"]);
      for (const verdict of Object.values(where) as { verdict: string; code: string }[]) {
        expect([verdict.verdict, verdict.code]).toEqual(["pass", "ok"]);
      }
    }
    expect(result.page["h200-1.6.0"].layout).toBe("bound");
    // The TDX VM endpoint check: its pass (WebCrypto Ed25519 and SHA-512; Intel's verifier a
    // stand-in) and the genuine GCP quote under Intel DCAP, whose binding fails by design.
    for (const vm of [result.vm, result.worker.vm]) {
      expect(vm.pass).toEqual({ verified: true, code: "ok", unsigned: "measurements_unsigned" });
      expect(vm.genuine).toEqual({
        code: "binding",
        rows: { listing: "pass", evidence: "pass", quote: "pass", binding: "fail", machine_type: "pass", measurements: "pass" },
        tcbStatus: "UpToDate",
      });
    }
  });

  it("without 'wasm-unsafe-eval' the module does not compile", async () => {
    const result = await resultFor("no-wasm");
    expect(result.page).toBeUndefined();
    expect(result.pageError).toMatch(/CompileError|wasm|WebAssembly/i);
    expect(result.worker.workerError).toMatch(/CompileError|wasm|WebAssembly/i);
    // The VM endpoint check's own cryptography is WebCrypto's: it runs without the module, and
    // only the quote verification needs it.
    for (const vm of [result.vm, result.worker.vm]) {
      expect(vm.pass).toEqual({ verified: true, code: "ok", unsigned: "measurements_unsigned" });
      expect(vm.genuineError).toMatch(/CompileError|wasm|WebAssembly/i);
    }
  });
});
