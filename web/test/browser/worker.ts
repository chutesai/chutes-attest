import { runAll } from "./run.js";

runAll().then(
  (result) => postMessage({ result }),
  (error: Error) => postMessage({ workerError: `${error.name}: ${error.message}` }),
);
