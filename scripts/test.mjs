// Runs test/*.test.ts with Node's built-in test runner. The sources are bundled with esbuild (already installed as
// wrangler's dependency) because they use extensionless imports, which Node cannot load as TypeScript directly.
// Only Node-safe modules are tested (no cloudflare:workers imports).
import { build } from "esbuild";
import { readdirSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";

const out = ".wrangler/tests";
rmSync(out, { recursive: true, force: true });
const entries = readdirSync("test").filter((f) => f.endsWith(".test.ts")).map((f) => `test/${f}`);
await build({ entryPoints: entries, bundle: true, platform: "node", format: "esm", target: "node22", outdir: out, outExtension: { ".js": ".mjs" }, loader: { ".wasm": "empty" }, logLevel: "warning" }); // the QuickJS engine is not run here
const files = readdirSync(out).filter((f) => f.endsWith(".mjs")).map((f) => `${out}/${f}`);
const r = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(r.status ?? 1);
