// Build the package: TypeScript to dist/ (ES modules and declarations), dcap.wasm beside them,
// and a check that the module is the pinned one.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("..", import.meta.url));
const dist = `${web}dist`;
rmSync(dist, { recursive: true, force: true });
execFileSync(process.execPath, [`${web}node_modules/typescript/bin/tsc`, "-p", `${web}tsconfig.build.json`], { stdio: "inherit" });
const wasm = readFileSync(`${web}dcap/dcap.wasm`);
const digest = createHash("sha256").update(wasm).digest("hex");
const pin = readFileSync(`${web}src/dcap/pin.ts`, "utf8");
if (!pin.includes(`"${digest}"`)) throw new Error(`dcap/dcap.wasm is ${digest}, not the pinned module (src/dcap/pin.ts)`);
copyFileSync(`${web}dcap/dcap.wasm`, `${dist}/dcap.wasm`);
copyFileSync(`${web}../LICENSE`, `${dist}/LICENSE`);
copyFileSync(`${web}../NOTICE`, `${dist}/NOTICE`);
copyFileSync(`${web}THIRD_PARTY_LICENSES`, `${dist}/THIRD_PARTY_LICENSES`);
if (!existsSync(`${dist}/index.js`)) throw new Error("the build wrote no dist/index.js");
console.log(`dist/ written; dcap.wasm ${digest}`);
