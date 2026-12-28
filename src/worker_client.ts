import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { ParseResultPayload } from "./types.js";
import type { WorkerRequest, WorkerResponse } from "./worker.js";

interface WorkerOptions {
  customRootPaths?: string[];
  workerScriptPath?: string;
  timeoutMs?: number;
}

function bundledWorkerPath(): string {
  const directory = typeof __dirname === "string" ? __dirname : path.dirname(fileURLToPath(import.meta.url));
  const adjacentWorker = path.join(directory, "worker.cjs");
  if (existsSync(adjacentWorker)) return adjacentWorker;
  const builtWorker = path.join(directory, "../dist/worker.cjs");
  return existsSync(builtWorker) ? builtWorker : path.join(directory, "worker.ts");
}

function startWorker(workerPath: string, request: WorkerRequest): Worker {
  if (!workerPath.endsWith(".ts")) return new Worker(workerPath, { workerData: request });

  // Bundle the TypeScript entry point inside the worker when running from source.
  const bootstrap = `
    const { workerData } = require("node:worker_threads");
    const { createRequire } = require("node:module");
    const { dirname } = require("node:path");
    const entryRequire = createRequire(workerData.workerPath);
    const { buildSync } = entryRequire("esbuild");
    const { outputFiles } = buildSync({
      entryPoints: [workerData.workerPath], bundle: true, platform: "node", format: "cjs", write: false,
    });
    const execute = require("node:vm").compileFunction(outputFiles[0].text,
      ["require", "module", "exports", "__filename", "__dirname"], { filename: workerData.workerPath });
    const entryModule = { exports: {} };
    execute(entryRequire, entryModule, entryModule.exports, workerData.workerPath, dirname(workerData.workerPath));
  `;
  return new Worker(bootstrap, { eval: true, execArgv: [], workerData: { ...request, workerPath } });
}

export async function parseSarifInWorker(
  filePaths: string[],
  options: WorkerOptions = {},
): Promise<ParseResultPayload> {
  const workerPath = options.workerScriptPath ? path.resolve(options.workerScriptPath) : bundledWorkerPath();
  const worker = startWorker(workerPath, { filePaths, customRootPaths: options.customRootPaths });
  const timeoutMs = options.timeoutMs ?? 30_000;
  try {
    return await new Promise<ParseResultPayload>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`SARIF worker timed out after ${timeoutMs} ms`)), timeoutMs);
      worker.once("message", (response: WorkerResponse) => {
        clearTimeout(timeout);
        if (response?.ok === true && response.payload) resolve(response.payload);
        else if (response?.ok === false) reject(new Error(response.error));
        else reject(new Error("SARIF worker sent an invalid response"));
      });
      worker.once("error", (error) => {
        clearTimeout(timeout);
        reject(error);
      });
      worker.once("exit", (code) => {
        clearTimeout(timeout);
        reject(new Error(`SARIF worker exited before sending a result (code ${code})`));
      });
    });
  } finally {
    await worker.terminate();
  }
}
