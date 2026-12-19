// The package's size as a browser loads it: the bundled, minified JavaScript (esbuild, every
// module of dist/) and the WebAssembly module, raw and compressed.
import { build } from "esbuild";
import { readFileSync } from "node:fs";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("..", import.meta.url));
const result = await build({
  entryPoints: [`${web}dist/index.js`],
  bundle: true,
  minify: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  write: false,
});
const js = result.outputFiles[0].contents;
const wasm = readFileSync(`${web}dist/dcap.wasm`);
const row = (name, bytes) =>
  `${name.padEnd(28)} ${String(bytes.length).padStart(8)} B raw  ${String(gzipSync(bytes, { level: 9 }).length).padStart(8)} B gzip  ${String(brotliCompressSync(bytes).length).padStart(8)} B brotli`;
console.log(row("JavaScript (minified)", js));
console.log(row("dcap.wasm", wasm));
