import fs from "node:fs";
import path from "node:path";
import { build } from "tsup";

const root = process.cwd();
const distDir = path.join(root, "dist");

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

await build({
  entry: {
    extension: path.join(root, "src", "extension.ts"),
    worker: path.join(root, "src", "worker.ts"),
  },
  outDir: distDir,
  format: ["cjs"],
  target: "node20",
  platform: "node",
  external: ["vscode"],
  bundle: true,
  splitting: false,
  sourcemap: false,
  clean: false,
  outExtension: () => ({ js: ".cjs" }),
});

console.log("Built VS Code extension bundle in dist/");
