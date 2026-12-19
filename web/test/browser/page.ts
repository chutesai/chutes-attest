import { runAll, runVm } from "./run.js";

const result: Record<string, unknown> = { violations: [] as string[] };
document.addEventListener("securitypolicyviolation", (event) => {
  (result.violations as string[]).push(`${event.violatedDirective} ${event.blockedURI}`);
});
const csp = new URL(location.href).searchParams.get("csp") ?? "ok";

async function main(): Promise<void> {
  try {
    result.page = await runAll();
  } catch (error) {
    result.pageError = `${(error as Error).name}: ${(error as Error).message}`;
  }
  try {
    result.vm = await runVm();
  } catch (error) {
    result.vm = { error: `${(error as Error).name}: ${(error as Error).message}` };
  }
  result.worker = await new Promise((resolve) => {
    const worker = new Worker(`/worker.js?csp=${csp}`, { type: "module" });
    worker.onmessage = (event) => resolve(event.data);
    worker.onerror = (event) => resolve({ workerError: event.message || "error" });
  });
  (globalThis as { __result?: unknown }).__result = result;
}

void main();
