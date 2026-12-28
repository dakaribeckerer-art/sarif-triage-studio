import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildAiFixPrompt } from "../src/ai_prompt.js";
import { exportStaticHtmlReport } from "../src/exporters.js";
import { compareSarifBaselines } from "../src/parser.js";
import { resolveWorkspaceFilePath } from "../src/path_mapper.js";
import { parseSarifInWorker } from "../src/worker_client.js";

export async function runPocDemo(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sarif-studio-poc-"));
  try {
    const srcDir = path.join(tmpDir, "src");
    fs.mkdirSync(srcDir, { recursive: true });
    const appLines = [
      'import express from "express";',
      'import { db } from "./db";',
      "const app = express();",
      "app.get('/users', async (req, res) => {",
      "  const q = String(req.query.name ?? '');",
      "  // Deliberate SQL injection fixture for SARIF Triage Studio demo",
      "  const rows = await db.query('SELECT * FROM users WHERE name = ' + q);",
      "  res.json(rows);",
      "});",
      "export default app;",
    ];
    fs.writeFileSync(path.join(srcDir, "app.ts"), appLines.join("\n"));

    const results: unknown[] = [
      {
        ruleId: "javascript.express.security.audit.sqli",
        level: "error",
        message: { text: "Unsanitized user input concatenated into SQL query (CWE-89)." },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: "/home/runner/work/demo/demo/src/app.ts" },
              region: { startLine: 7, endLine: 7 },
            },
          },
        ],
        properties: { "security-severity": "9.1", tags: ["CWE-89"] },
      },
      {
        ruleId: "CVE-2021-44228",
        level: "error",
        message: { text: "Log4j critical RCE vulnerability in dependency tree (CISA KEV)." },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: "%SRCROOT%/src/app.ts" },
              region: { startLine: 1, endLine: 1 },
            },
          },
        ],
        properties: { "security-severity": "10.0", tags: ["CVE-2021-44228", "CWE-502"] },
      },
    ];
    for (let i = 0; i < 9800; i++) {
      results.push({
        ruleId: `semgrep.rule.${i % 25}`,
        level: "warning",
        message: { text: `Synthetic benchmark finding #${i} `.padEnd(1400, "x") },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `/home/runner/work/demo/demo/src/mod_${i % 40}.ts` },
              region: { startLine: (i % 120) + 1, endLine: (i % 120) + 1 },
            },
          },
        ],
        properties: { tags: ["CWE-79"] },
      });
    }

    const sarifPath = path.join(tmpDir, "combined-15mb.sarif");
    const sarifJson = JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "Semgrep+Trivy", rules: [] } }, results }],
    });
    fs.writeFileSync(sarifPath, sarifJson, "utf8");
    const sizeMb = (Buffer.byteLength(sarifJson) / (1024 * 1024)).toFixed(2);

    console.log(`1) Parsing ${sizeMb} MB SARIF off main thread via Node.js worker_threads...`);
    const t0 = performance.now();
    const parsed = await parseSarifInWorker([sarifPath]);
    const wallMs = (performance.now() - t0).toFixed(1);
    console.log(
      `   Parsed ${parsed.totalRawResults} raw results -> ${parsed.findings.length} deduplicated ` +
        `(SarifTrim fingerprints) in ${wallMs} ms wall (${parsed.parseTimeMs.toFixed(1)} ms worker)!`,
    );

    const sqli = parsed.findings.find((f) => f.ruleId.includes("sqli"))!;
    const kev = parsed.findings.find((f) => f.isKev)!;
    const localPath = resolveWorkspaceFilePath(sqli.normPath, { workspaceRoot: tmpDir });
    console.log(`\n2) Smart CI Path Mapping:`);
    console.log(`   SARIF URI:   ${sqli.rawUri}`);
    console.log(`   Local file:  ${localPath}:${sqli.startLine}`);
    console.log(`   CISA KEV:    ${kev.ruleId} (isKev=${kev.isKev}, fingerprint=${kev.fingerprint})`);

    const diff = compareSarifBaselines([kev], [kev, sqli]);
    console.log(
      `\n3) Compare Baseline: new=${diff.newFindings.length}, fixed=${diff.fixedFindings.length}, unchanged=${diff.unchangedFindings.length}`,
    );

    const prompt = buildAiFixPrompt(sqli, { workspaceRoot: tmpDir });
    console.log(`\n4) Context-Rich AI Fix Prompt (${prompt.length} chars, excerpt):`);
    console.log(prompt.split("\n").slice(0, 12).map((l) => "   " + l).join("\n"));

    // Demonstrate offline Ed25519 Pro license verification + strict zero-JS static HTML export
    const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pubRaw = Buffer.from(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey)).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({ email: "demo@example.com", tier: "pro", issued_at: "2026-12-28T00:00:00Z" }),
    );
    const sig = Buffer.from(await globalThis.crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, payload));
    const licenseKey = `${payload.toString("base64url")}.${sig.toString("base64url")}`;
    const html = await exportStaticHtmlReport([sqli, kev], {
      title: "Demo Audit",
      comparison: diff,
      licenseKey,
      publicKeyB64Url: pubRaw,
    });
    console.log(
      `\n5) Pro Static HTML Export (Ed25519 verified): ${html.length} bytes, <script> tags=${html.includes("<script") ? "YES" : "0 (strict static HTML)"}`,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
