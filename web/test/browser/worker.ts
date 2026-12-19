import { runAll, runVm } from "./run.js";

const vm = () => runVm().catch((error: Error) => ({ error: `${error.name}: ${error.message}` }));

runAll().then(
  async (result) => postMessage({ result, vm: await vm() }),
  async (error: Error) => postMessage({ workerError: `${error.name}: ${error.message}`, vm: await vm() }),
);
