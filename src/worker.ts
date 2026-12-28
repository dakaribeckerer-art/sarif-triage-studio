import { readFile } from "node:fs/promises";
import { parentPort, workerData } from "node:worker_threads";
import { parseSarifDocuments } from "./parser.js";
import type { ParseResultPayload } from "./types.js";

export type WorkerRequest = { customRootPaths?: string[] } & (
  { rawJsonInputs: string[] } | { filePaths: string[] }
);

export type WorkerResponse = { ok: true; payload: ParseResultPayload } | { ok: false; error: string };

async function parseRequest(request: WorkerRequest): Promise<WorkerResponse> {
  try {
    const rawJsonInputs = "rawJsonInputs" in request ? request.rawJsonInputs
      : await Promise.all(request.filePaths.map((filePath) => readFile(filePath, "utf8")));
    const payload = parseSarifDocuments(rawJsonInputs, { customRootPaths: request.customRootPaths });
    return { ok: true, payload };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

if (parentPort) {
  const port = parentPort;
  const respond = async (request: WorkerRequest) => port.postMessage(await parseRequest(request));
  if (workerData == null) port.on("message", respond);
  else void respond(workerData);
}
