// The npm tarball carries what a page needs and what the licences require: the code, the
// WebAssembly module, the licence and notice files, and THIRD_PARTY_LICENSES.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("..", import.meta.url));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const [pack] = JSON.parse(execFileSync(npm, ["pack", "--dry-run", "--json"], { cwd: web, encoding: "utf8" }));
const files = new Set(pack.files.map((f) => f.path));
const required = ["THIRD_PARTY_LICENSES", "dist/THIRD_PARTY_LICENSES", "dist/LICENSE", "dist/NOTICE", "dist/dcap.wasm", "dist/index.js", "dist/index.d.ts", "README.md"];
const missing = required.filter((path) => !files.has(path));
if (missing.length) {
  console.error(`the npm tarball lacks ${missing.join(", ")}`);
  process.exit(1);
}
console.log(`${pack.filename}: ${pack.files.length} files, ${pack.size} bytes; ${required.join(", ")} present`);
