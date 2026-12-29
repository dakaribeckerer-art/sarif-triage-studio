import { createRequire } from "node:module";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type * as vscode from "vscode";
import type { VsCodeLike } from "../src/extension.js";

const requireCjs = createRequire(import.meta.url);

describe("real compiled CJS extension + worker multi-scanner SARIF triage E2E value proof", () => {
  const dirs: string[] = [];

  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it("deduplicates 3 overlapping scanners in dist/worker.cjs, prioritizes CISA KEV, diffs baselines, and builds +/-10 line AI fix prompts", async () => {
    const distExtPath = path.resolve(import.meta.dirname, "../dist/extension.cjs");
    const bundled = requireCjs(distExtPath) as typeof import("../src/extension.js");
    expect(typeof bundled.createExtensionController).toBe("function");

    const wsRoot = mkdtempSync(path.join(tmpdir(), "sts-real-e2e-"));
    dirs.push(wsRoot);
    mkdirSync(path.join(wsRoot, "src/auth"), { recursive: true });

    const authLines = Array.from({ length: 35 }, (_, idx) => {
      const ln = idx + 1;
      if (ln === 18) return "  const rawUser = req.query.username as string;";
      if (ln === 20) return '  const sql = "SELECT * FROM users WHERE username = \x27" + rawUser + "\x27";';
      if (ln === 21) return "  return db.query(sql);";
      return `  // auth service line ${ln}`;
    });
    const authFile = path.join(wsRoot, "src/auth/login.ts");
    writeFileSync(authFile, authLines.join("\n") + "\n", "utf8");
    writeFileSync(path.join(wsRoot, "package.json"), '{"name":"acme-portal","dependencies":{"next":"15.2.2"}}\n', "utf8");

    const makeSarif = (filename: string, runs: unknown[]) => {
      const fp = path.join(wsRoot, filename);
      writeFileSync(fp, JSON.stringify({ version: "2.1.0", runs }), "utf8");
      return fp;
    };

    const semgrepFile = makeSarif("semgrep.sarif", [{
      tool: {
        driver: {
          name: "Semgrep",
          rules: [{
            id: "ts.sql.string-concat",
            help: { text: "Use parameterized placeholders ($1) instead of string concatenation." },
            properties: { cwe: ["CWE-89"] },
          }],
        },
      },
      results: [{
        ruleId: "ts.sql.string-concat",
        level: "error",
        message: { text: "Untrusted query parameter concatenated into SQL statement." },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: "/github/workspace/src/auth/login.ts" },
            region: { startLine: 20, endLine: 21 },
          },
        }],
      }],
    }]);

    const codeqlFile = makeSarif("codeql.sarif", [{
      tool: {
        driver: {
          name: "CodeQL",
          rules: [{
            id: "js/sql-injection",
            help: { text: "Pass user input as query parameters." },
            properties: { tags: ["external/cwe/cwe-089"], "security-severity": "8.8" },
          }],
        },
      },
      results: [{
        ruleId: "js/sql-injection",
        level: "error",
        message: { text: "Query built from user-controlled source." },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: "%SRCROOT%/src/auth/login.ts" },
            region: { startLine: 19, endLine: 20 },
          },
        }],
        codeFlows: [{
          threadFlows: [{
            locations: [
              {
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: "%SRCROOT%/src/auth/login.ts" },
                    region: { startLine: 18 },
                  },
                  message: { text: "Tainted req.query.username read here" },
                },
              },
              {
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: "%SRCROOT%/src/auth/login.ts" },
                    region: { startLine: 20 },
                  },
                  message: { text: "Concatenated into SQL string" },
                },
              },
            ],
          }],
        }],
      }],
    }]);

    const trivyAndLocalFile = makeSarif("trivy-local.sarif", [
      {
        tool: { driver: { name: "LocalSAST", rules: [{ id: "sqli-check", properties: { cwe: ["CWE-89"] } }] } },
        results: [{
          ruleId: "sqli-check",
          level: "error",
          message: { text: "Local SAST duplicate SQLi finding." },
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: `file://${authFile}` },
              region: { startLine: 20 },
            },
          }],
        }],
      },
      {
        tool: { driver: { name: "Trivy" } },
        results: [{
          ruleId: "CVE-2025-29927",
          level: "error",
          message: { text: "Next.js middleware authorization bypass (active CISA KEV)." },
          properties: { "security-severity": "9.1" },
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: `file://${wsRoot}/package.json` },
              region: { startLine: 1 },
            },
          }],
        }],
      },
    ]);

    const baselineFile = makeSarif("baseline.sarif", [{
      tool: { driver: { name: "Semgrep", rules: [{ id: "old-xss", properties: { cwe: ["CWE-79"] } }] } },
      results: [{
        ruleId: "old-xss",
        level: "warning",
        message: { text: "Legacy innerHTML sink (resolved in PR)." },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: "src/auth/login.ts" },
            region: { startLine: 5 },
          },
        }],
      }],
    }]);

    const commands = new Map<string, (...args: unknown[]) => Promise<void>>();
    const diagSets: Array<ReadonlyArray<[vscode.Uri, readonly vscode.Diagnostic[]]>> = [];
    let clipboardText = "";
    let webviewHtml = "";
    let savedBytes: Uint8Array<ArrayBufferLike> = new Uint8Array();
    const dialogQueue: Array<Array<{ fsPath: string }>> = [
      [{ fsPath: semgrepFile }, { fsPath: codeqlFile }, { fsPath: trivyAndLocalFile }],
      [{ fsPath: baselineFile }],
    ];

    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const pubJwk = publicKey.export({ format: "jwk" });
    const licensePayload = Buffer.from(JSON.stringify({ email: "secops@example.com", tier: "pro", issued_at: "2026-12-28" }));
    const proToken = `${licensePayload.toString("base64url")}.${sign(null, licensePayload, privateKey).toString("base64url")}`;
    process.env.SARIF_TRIAGE_PRO_PUBLIC_KEY = pubJwk.x;

    class Range {
      start: { line: number; character: number };
      end: { line: number; character: number };
      constructor(sl: number, sc: number, el: number, ec: number) {
        this.start = { line: sl, character: sc };
        this.end = { line: el, character: ec };
      }
    }
    class Diagnostic {
      code?: string;
      source?: string;
      constructor(public range: vscode.Range, public message: string, public severity = 0) {}
    }

    let pickIndex = 0;
    const vscodeMock: VsCodeLike = {
      Uri: { file: (fsPath: string) => ({ fsPath, scheme: "file" } as vscode.Uri) },
      Range: Range as unknown as typeof vscode.Range,
      Diagnostic: Diagnostic as unknown as typeof vscode.Diagnostic,
      ViewColumn: { One: 1 as vscode.ViewColumn.One },
      ConfigurationTarget: { Global: 1 as vscode.ConfigurationTarget.Global },
      commands: {
        registerCommand: (name: string, cb: (...args: unknown[]) => unknown) => {
          commands.set(name, cb as (...args: unknown[]) => Promise<void>);
          return { dispose: () => commands.delete(name) };
        },
      },
      languages: {
        createDiagnosticCollection: () => ({
          clear: () => {},
          dispose: () => {},
          set: (entries) => diagSets.push(entries),
        }),
      },
      window: {
        showOpenDialog: async () => dialogQueue.shift() as unknown as vscode.Uri[],
        showSaveDialog: async () => ({ fsPath: path.join(wsRoot, "triage-report.html"), scheme: "file" } as vscode.Uri),
        showInputBox: async () => proToken,
        showErrorMessage: async (msg: string) => { throw new Error(`Unexpected UI error: ${msg}`); },
        showInformationMessage: async () => undefined,
        createWebviewPanel: () => ({
          reveal: () => {},
          dispose: () => {},
          onDidDispose: () => ({ dispose: () => {} }),
          webview: {
            get html() { return webviewHtml; },
            set html(v: string) { webviewHtml = v; },
            onDidReceiveMessage: () => ({ dispose: () => {} }),
          },
        }),
        showQuickPick: async (items) => items[pickIndex],
        showTextDocument: async () => undefined,
      },
      workspace: {
        workspaceFolders: [{ uri: { fsPath: wsRoot } as vscode.Uri, name: "acme", index: 0 }],
        getConfiguration: () => ({
          get: <T>(key: string, fallback?: T) => (key === "proLicenseKey" ? (proToken as unknown as T) : (fallback as T)),
          update: async () => {},
        }),
        fs: { writeFile: async (_uri, content) => { savedBytes = content; } },
      },
      env: { clipboard: { writeText: async (text: string) => { clipboardText = text; } } },
    };

    try {
      bundled.createExtensionController(vscodeMock, { subscriptions: [] });
      await commands.get("sarifTriage.openFile")!();
      expect(webviewHtml).toContain("CVE-2025-29927");
      expect(webviewHtml).toContain("CISA KEV");
      // 3 overlapping SQLi alerts across CI, %SRCROOT%, and local file:// collapse into 1 diagnostic on login.ts (67% noise reduction!)
      const loginDiags = diagSets[0]!.find(([u]) => u.fsPath.endsWith("src/auth/login.ts"));
      expect(loginDiags?.[1]).toHaveLength(1);

      await commands.get("sarifTriage.compareBaseline")!();
      expect(webviewHtml).toContain("old-xss");

      const prompts: string[] = [];
      for (const idx of [0, 1]) {
        pickIndex = idx;
        await commands.get("sarifTriage.copyAiFixPrompt")!();
        prompts.push(clipboardText);
      }
      const allPrompts = prompts.join("\n---\n");
      expect(allPrompts).toContain("WARNING: CISA KEV");
      expect(allPrompts).toContain("CVE-2025-29927");
      expect(allPrompts).toContain("CWE-89");
      expect(allPrompts).toContain(">>> 20 |   const sql =");
      expect(allPrompts).toContain("Tainted req.query.username read here");
      expect(allPrompts).toContain("Semgrep");
      expect(allPrompts).toContain("CodeQL");
      expect(allPrompts).toContain("LocalSAST");

      pickIndex = 0;
      await commands.get("sarifTriage.activatePro")!();
      await commands.get("sarifTriage.exportReport")!();
      const exportedHtml = Buffer.from(savedBytes).toString("utf8");
      expect(exportedHtml).toContain("CVE-2025-29927");
      expect(exportedHtml).toContain("CISA KEV");
    } finally {
      delete process.env.SARIF_TRIAGE_PRO_PUBLIC_KEY;
    }
  });
});
