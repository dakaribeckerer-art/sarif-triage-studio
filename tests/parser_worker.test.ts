import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { Worker } from "node:worker_threads";
import { build } from "esbuild";
import { afterEach, describe, expect, it, vi } from "vitest";
import { isKevCve } from "../src/kev.js";
import { compareSarifBaselines, computeSarifTrimFingerprint, filterFindings, parseSarifDocuments, SarifParseError } from "../src/parser.js";
import { normalizeSarifUri, resolveWorkspaceFilePath } from "../src/path_mapper.js";
import { parseSarifInWorker } from "../src/worker_client.js";

const workerReplies = vi.hoisted(() => [] as number[]);
vi.mock("node:worker_threads", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:worker_threads")>();
  return {
    ...actual,
    Worker: class extends actual.Worker {
      constructor(...args: ConstructorParameters<typeof actual.Worker>) {
        super(...args);
        const id = this.threadId;
        this.once("message", () => workerReplies.push(id));
      }
    },
  };
});

const runnerUri = "/home/runner/work/demo/demo/src/app.ts";
const cve = "CVE-2021-44228";
const tempDirectories: string[] = [];

function makeTempDirectory(): string {
  const dir = mkdtempSync(path.join(process.cwd(), ".sarif-parser-test-"));
  tempDirectories.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirectories.splice(0)) rmSync(dir, { recursive: true, force: true });
  workerReplies.length = 0;
});

function document(tool: string, results: unknown[], options: { rules?: unknown[]; run?: object } = {}): string {
  return JSON.stringify({
    version: "2.1.0",
    runs: [{ tool: { driver: { name: tool, rules: options.rules } }, results, ...options.run }],
  });
}

function location(uri: string, startLine: number, uriBaseId?: string) {
  return { physicalLocation: { artifactLocation: { uri, uriBaseId }, region: { startLine } } };
}

function result(ruleId: string, uri = runnerUri, line = 42, message = ruleId) {
  return { ruleId, message: { text: message }, locations: [location(uri, line)] };
}

describe("SARIF parsing", () => {
  it("matches the SarifTrim SHA-256 input, including ID priority and sorting", () => {
    const hashPrefix = (input: string) => createHash("sha256").update(input).digest("hex").slice(0, 16);
    expect(computeSarifTrimFingerprint("src/app.ts", 42, ["CWE-89"], [], "sql-injection"))
      .toBe(hashPrefix("src/app.ts|14|CWE-89"));
    expect(computeSarifTrimFingerprint("src/app.ts", 44, ["CWE-89"], ["CVE-2025-55182", cve], "x"))
      .toBe(hashPrefix(`src/app.ts|14|${cve},CVE-2025-55182`));
    expect(computeSarifTrimFingerprint("src/app.ts", -3, [], [], "  SQL-Injection ", 0))
      .toBe(hashPrefix("src/app.ts|0|sql-injection"));
  });

  it("maps runner, Windows, source-root, and custom paths to a local workspace file", () => {
    const tempDir = makeTempDirectory();
    const workspaceRoot = path.join(tempDir, "workspace");
    const config = { workspaceRoot, customRootPaths: ["file:///C:/agent/repo", "/mnt/cache/repo"] };
    const app = path.join(workspaceRoot, "src/app.ts");
    mkdirSync(path.dirname(app), { recursive: true });
    writeFileSync(app, "export {};");

    for (const uri of [runnerUri, "%SRCROOT%/src/app.ts", "/github/workspace/src/app.ts", "/workspace/src/app.ts",
      "/builds/demo/demo/src/app.ts", "/opt/atlassian/pipelines/agent/build/src/app.ts", "file:///c:/AGENT/REPO/src/app.ts",
      "C:\\agent\\repo\\src\\app.ts", "/mnt/cache/repo/%2e%2e/%2e%2e/src/app.ts"]) {
      const normalized = normalizeSarifUri(uri, undefined, undefined, config.customRootPaths);
      expect(normalized).toBe("src/app.ts");
      expect(resolveWorkspaceFilePath(normalized, config)).toBe(app);
    }
    expect(normalizeSarifUri("app%20title.ts", "SOURCE", { SOURCE: "file:///github/workspace/src/" }))
      .toBe("src/app title.ts");
    expect(normalizeSarifUri("file:///opt/checkout/src/app.ts", "SOURCE", { SOURCE: "file:///opt/checkout/" }))
      .toBe("src/app.ts");
    expect(normalizeSarifUri("/mnt/cache/repository/src/app.ts", undefined, undefined, config.customRootPaths))
      .toBe("mnt/cache/repository/src/app.ts");
    expect(resolveWorkspaceFilePath("different/checkout/src/app.ts", config)).toBe(app);
    expect(resolveWorkspaceFilePath("missing.ts", config)).toBeNull();
    const outside = path.join(tempDir, "outside.ts");
    writeFileSync(outside, "export {};");
    symlinkSync(outside, path.join(workspaceRoot, "src/link.ts"));
    expect(resolveWorkspaceFilePath("src/link.ts", config)).toBeNull();
    expect(resolveWorkspaceFilePath("../outside.ts", config)).toBeNull();
  });

  it("deduplicates across tools and resolves artifact indexes, base IDs, and code flows", () => {
    const semgrep = document("Semgrep", [{
      ...result("example.log-injection", runnerUri, 42, `Log injection involving ${cve}`),
      codeFlows: [{ threadFlows: [{ locations: [
        { location: { ...location("app.ts", 12, "SRC"), message: { text: "Untrusted input" } } },
        { location: location(runnerUri, 42) },
      ] }] }],
    }, {
      ...result("ignored-rule", runnerUri, 90), suppressions: [{ kind: "inSource", status: "accepted" }],
    }], {
      rules: [{ id: "example.log-injection", properties: { tags: ["external/cwe/cwe-117"] } }],
      run: { originalUriBaseIds: { ROOT: { uri: "file:///opt/checkout/" }, SRC: { uri: "src/", uriBaseId: "ROOT" } } },
    });
    const trivy = document("Trivy", [{
      ruleIndex: 0,
      message: { text: "Vulnerable Log4j library" },
      locations: [{ physicalLocation: { artifactLocation: { index: 0 }, region: { startLine: 43 } } }],
    }], {
      rules: [{ id: cve, properties: { "security-severity": "10.0", tags: ["CWE-502"] } }],
      run: { artifacts: [{ location: { uri: "%SRCROOT%/src/app.ts" } }] },
    });
    const parsed = parseSarifDocuments([semgrep, trivy]);
    expect(parsed).toMatchObject({ totalRawResults: 3, duplicateCount: 1, tools: ["Semgrep", "Trivy"] });
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.findings[0]).toMatchObject({
      normPath: "src/app.ts", severity: "CRITICAL", duplicateCount: 1,
      tools: ["Semgrep", "Trivy"], ruleIds: ["example.log-injection", cve],
      cweIds: ["CWE-117", "CWE-502"], cveIds: [cve], isKev: true, suppressed: false,
      codeFlow: [
        { filePath: "src/app.ts", startLine: 12, endLine: 12, message: "Untrusted input" },
        { filePath: "src/app.ts", startLine: 42, endLine: 42, message: "" },
      ],
    });
    expect(parsed.findings[1]).toMatchObject({ suppressed: true, severity: "MEDIUM", isKev: false });
    expect(filterFindings(parsed.findings, { includeSuppressed: true })).toEqual(parsed.findings);
    expect(filterFindings(parsed.findings, {})).toEqual([parsed.findings[0]]);
    expect(filterFindings(parsed.findings, { severities: ["CRITICAL"], kevOnly: true, tools: ["trivy"], searchQuery: "cwe-502" }))
      .toEqual([parsed.findings[0]]);
    expect(filterFindings(parsed.findings, { severities: ["HIGH"] })).toEqual([]);
  });

  it("compares stable fingerprints and returns the current data for unchanged findings", () => {
    const baseline = parseSarifDocuments([document("Semgrep", [result("old-rule"), result("same-rule", runnerUri, 43)])]);
    const current = parseSarifDocuments([document("CodeQL", [result("same-rule", "%SRCROOT%/src/app.ts", 44), result("new-rule")])]);
    expect(compareSarifBaselines(baseline.findings, current.findings)).toEqual({
      newFindings: [current.findings[1]],
      fixedFindings: [baseline.findings[0]],
      unchangedFindings: [current.findings[0]],
    });
  });

  it("recognizes additional KEV entries and reports invalid SARIF with its input index", () => {
    const extraKevSet = new Set(["CVE-2026-12345"]);
    expect(isKevCve(["cve-2025-55182"])).toBe(true);
    expect(isKevCve(["CVE-2026-12345"])).toBe(false);
    const raw = document("Trivy", [result("CVE-2026-12345")]);
    expect(parseSarifDocuments([raw], { extraKevSet }).findings[0]?.isKev).toBe(true);
    expect(() => parseSarifDocuments([raw, '{"version":"2.0.0","runs":[]}']))
      .toThrow(new SarifParseError("SARIF document 2: Expected a SARIF 2.1.0 document with a runs property"));
    expect(() => parseSarifDocuments(["{"])).toThrow(SarifParseError);
  });
});

describe("SARIF parser worker", () => {
  it("propagates parse failures and forwards custom roots into the TypeScript worker", async () => {
    const fixture = path.join(makeTempDirectory(), "input.sarif");
    const workerScriptPath = path.resolve("src/worker.ts");
    writeFileSync(fixture, document("Semgrep", [result("example-rule", "/tmp/checkouts/custom/src/app.ts")]));
    const parsed = await parseSarifInWorker([fixture], { customRootPaths: ["/tmp/checkouts/custom"], workerScriptPath });
    expect(parsed.findings[0]?.normPath).toBe("src/app.ts");
    writeFileSync(fixture, "{");
    await expect(parseSarifInWorker([fixture], { workerScriptPath })).rejects.toThrow(/SARIF document 1/);
    expect(workerReplies).toHaveLength(2);
    expect(workerReplies.every((id) => id > 0)).toBe(true);
  });

  it("accepts raw SARIF via workerData and messages in the compiled entry point", async () => {
    const workerScriptPath = path.join(makeTempDirectory(), "worker.cjs");
    await build({
      entryPoints: ["src/worker.ts"], outfile: workerScriptPath, bundle: true, platform: "node", format: "cjs",
    });
    const rawJsonInputs = [document("Trivy", [result(cve, "/mnt/cache/repo/src/app.ts")])];
    const request = { rawJsonInputs, customRootPaths: ["/mnt/cache/repo"] };
    for (const workerData of [request, undefined]) {
      const worker = new Worker(workerScriptPath, { workerData });
      try {
        const reply = new Promise((resolve, reject) => {
          worker.once("message", resolve);
          worker.once("error", reject);
          worker.once("exit", (code) => reject(new Error(`Worker exited with code ${code}`)));
        });
        if (!workerData) worker.postMessage(request);
        await expect(reply).resolves.toMatchObject({
          ok: true, payload: { findings: [{ normPath: "src/app.ts", isKev: true }] },
        });
      } finally {
        await worker.terminate();
      }
    }
    expect(workerReplies).toHaveLength(2);
    expect(workerReplies.every((id) => id > 0)).toBe(true);
  });

  it("parses about 15 MiB on a real worker thread in under two seconds while the calling thread stays responsive", async () => {
    const fixture = path.join(makeTempDirectory(), "large.sarif");
    const context = " Scanner context for this dependency and its source location.".repeat(24);
    const semgrepEntry = JSON.stringify(result("dependency-rule", runnerUri, 42, `${cve}${context}`));
    const trivyEntry = JSON.stringify(result(cve, runnerUri, 43, `Vulnerable dependency.${context}`));
    const perTool = Math.floor(15 * 1024 * 1024 / (semgrepEntry.length + trivyEntry.length + 2));
    const entries = (entry: string) => `${`${entry},`.repeat(perTool - 1)}${entry}`;
    const raw = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep"}},"results":[${entries(semgrepEntry)}]},{"tool":{"driver":{"name":"Trivy"}},"results":[${entries(trivyEntry)}]}]}`;
    writeFileSync(fixture, raw);

    const start = performance.now();
    let lastTick = start;
    let longestGap = 0;
    let ticks = 0;
    const heartbeat = setInterval(() => {
      const now = performance.now();
      longestGap = Math.max(longestGap, now - lastTick);
      lastTick = now;
      ticks++;
    }, 5);
    try {
      const parsed = await parseSarifInWorker([fixture], { timeoutMs: 2000 });
      const end = performance.now();
      const elapsed = end - start;
      longestGap = Math.max(longestGap, end - lastTick);
      expect(workerReplies).toHaveLength(1);
      expect(workerReplies[0]).toBeGreaterThan(0);
      expect(parsed).toMatchObject({ totalRawResults: perTool * 2, duplicateCount: perTool * 2 - 1 });
      expect(parsed.findings).toMatchObject([{ normPath: "src/app.ts", isKev: true, tools: ["Semgrep", "Trivy"] }]);
      expect(elapsed).toBeLessThan(2000);
      expect(ticks).toBeGreaterThan(1);
      expect(longestGap).toBeLessThan(100);
      console.log(`Worker parsed ${Buffer.byteLength(raw)} bytes and ${perTool * 2} results in ${elapsed.toFixed(1)} ms (${parsed.parseTimeMs.toFixed(1)} ms parsing). Longest 5 ms heartbeat gap: ${longestGap.toFixed(1)} ms.`);
    } finally {
      clearInterval(heartbeat);
    }
  });
});
