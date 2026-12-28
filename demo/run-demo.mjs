import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "tsup";

const tmpDir = fs.mkdtempSync(path.join(process.cwd(), ".demo-tmp-"));
try {
  await build({
    entry: { poc: path.resolve("demo/poc.ts") },
    outDir: tmpDir,
    format: ["esm"],
    target: "node24",
    bundle: true,
    silent: true,
    outExtension: () => ({ js: ".mjs" }),
  });
  const mod = await import(pathToFileURL(path.join(tmpDir, "poc.mjs")).href);
  await mod.runPocDemo();
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
