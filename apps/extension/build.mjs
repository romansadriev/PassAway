// Bundles the extension into dist/ (load it via chrome://extensions → "Load unpacked").
// Run `npm run wasm` first whenever core-wasm changes.
import { build } from "esbuild";
import { cp, mkdir, rm, access } from "node:fs/promises";

const out = "dist";

try {
  await access("pkg/passaway_core_wasm_bg.wasm");
} catch {
  console.error("pkg/ is missing: run `npm run wasm` first");
  process.exit(1);
}

await rm(out, { recursive: true, force: true });
await mkdir(`${out}/wasm`, { recursive: true });

const common = { bundle: true, target: "chrome120", logLevel: "info", legalComments: "none" };

await build({ ...common, entryPoints: { background: "src/background.ts" }, format: "esm", outdir: out });
await build({
  ...common,
  entryPoints: {
    content: "src/content.ts",
    "page-webauthn": "src/page-webauthn.ts",
    popup: "src/popup.ts",
    offscreen: "src/offscreen.ts",
  },
  format: "iife",
  outdir: out,
});

await cp("static", out, { recursive: true });
await cp("pkg/passaway_core_wasm_bg.wasm", `${out}/wasm/passaway_core_wasm_bg.wasm`);
console.log(`built ${out}/`);
