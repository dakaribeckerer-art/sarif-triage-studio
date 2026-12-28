import { generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { buildAiFixPrompt, extractSourceContext } from "../src/ai_prompt.js";
import { ExportError, exportCsvReport, exportMarkdownReport, exportStaticHtmlReport } from "../src/exporters.js";
import type { BaselineComparison, SarifFinding } from "../src/types.js";

const finding: SarifFinding = {
  fingerprint: "demo-fingerprint",
  toolName: "Semgrep",
  tools: ["Semgrep", "CodeQL"],
  ruleId: "sql-injection",
  ruleIds: ["sql-injection"],
  severity: "HIGH",
  level: "error",
  message: "Query uses untrusted input.",
  helpText: "Use a parameterized query.",
  rawUri: "file:///ci/build/project/src/app.ts",
  normPath: "ci/build/project/src/app.ts",
  startLine: 20,
  endLine: 22,
  cweIds: ["CWE-89"],
  cveIds: ["CVE-2021-44228"],
  isKev: true,
  suppressed: false,
  duplicateCount: 0,
  codeFlow: [
    { filePath: "src/handler.ts", startLine: 4, endLine: 4, message: "Input is read." },
    { filePath: "src/app.ts", startLine: 20, endLine: 22, message: "Input reaches the query." },
  ],
};

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const { x: publicKeyB64Url } = publicKey.export({ format: "jwk" });
if (!publicKeyB64Url) throw new Error("Missing Ed25519 public key");

function licensePayload(tier: string): Buffer {
  return Buffer.from(JSON.stringify({ email: "user@example.test", tier, issued_at: "2026-01-01" }));
}

function licenseToken(tier: string): string {
  const payload = licensePayload(tier);
  return payload.toString("base64url") + "." + sign(null, payload, privateKey).toString("base64url");
}

const licenseKey = licenseToken("pro");
const proLicense = { licenseKey, publicKeyB64Url };
const reportFinding = { ...finding, normPath: "src/app.ts" };
const comparison: BaselineComparison = {
  newFindings: [reportFinding],
  fixedFindings: [{ ...reportFinding, fingerprint: "fixed", message: "Resolved baseline finding." }],
  unchangedFindings: [],
};

describe("AI fix prompt", () => {
  it("uses the mapped workspace path and exactly ten source lines on each side", () => {
    const workspaceRoot = mkdtempSync(path.join(process.cwd(), ".sarif-prompt-test-"));
    try {
      mkdirSync(path.join(workspaceRoot, "src"));
      const filePath = path.join(workspaceRoot, "src", "app.ts");
      writeFileSync(filePath, Array.from({ length: 40 }, (_, index) => "source line " + (index + 1)).join("\r\n") + "\r\n");

      const prompt = buildAiFixPrompt(finding, { workspaceRoot, customRootPaths: ["/ci/build/project"] });
      expect(prompt).toContain("Rule ID: sql-injection");
      expect(prompt).toContain("Severity: HIGH");
      expect(prompt).toContain("Tools: Semgrep, CodeQL");
      expect(prompt).toContain("CWE-89");
      expect(prompt).toContain("CVE-2021-44228");
      expect(prompt).toContain("WARNING: CISA KEV");
      expect(prompt).toContain("Location: src/app.ts:20-22");
      expect(prompt).toContain(finding.message);
      expect(prompt).toContain(finding.helpText);
      expect(prompt).toContain("1. src/handler.ts:4 — Input is read.");
      expect(prompt).toContain("2. src/app.ts:20-22 — Input reaches the query.");
      expect(prompt).toContain("regression test");
      expect(prompt).toContain("Do not suppress the finding");

      const snippetLines = prompt.split("\n").filter((line) => /(?:^ {4}|^>>> )\d+ \| /.test(line));
      expect(snippetLines).toHaveLength(21);
      expect(snippetLines[0]).toBe("    10 | source line 10");
      expect(snippetLines[10]).toBe(">>> 20 | source line 20");
      expect(snippetLines[20]).toBe("    30 | source line 30");
      expect(extractSourceContext(filePath, 1, 2)).toMatchObject({ fromLine: 1, toLine: 3 });
      expect(extractSourceContext(filePath, 40)).toMatchObject({ fromLine: 30, toLine: 40 });
      expect(extractSourceContext(filePath, 41)).toBeNull();
    } finally {
      rmSync(workspaceRoot, { recursive: true, force: true });
    }
  });

  it("preserves finding details when the source file cannot be found", () => {
    const prompt = buildAiFixPrompt({ ...finding, rawUri: "absent.ts", normPath: "absent.ts", codeFlow: [] });
    expect(prompt).toContain("Location: absent.ts:20-22");
    expect(prompt).not.toContain("Source context");
    expect(prompt).not.toContain("Code-flow trace");
  });
});

describe("Pro report exports", () => {
  it.each([exportStaticHtmlReport, exportMarkdownReport, exportCsvReport])("gates $name with a verified Pro license", async (exportReport) => {
    const signature = licenseKey.split(".")[1];
    const tamperedLicense = licensePayload("free").toString("base64url") + "." + signature;
    await expect(exportReport([reportFinding], proLicense)).resolves.toEqual(expect.any(String));
    await expect(exportReport([reportFinding], { publicKeyB64Url })).rejects.toBeInstanceOf(ExportError);
    await expect(exportReport([reportFinding], { licenseKey })).rejects.toBeInstanceOf(ExportError);
    await expect(exportReport([reportFinding], { ...proLicense, licenseKey: tamperedLicense })).rejects.toThrow("Invalid Pro license");
    await expect(exportReport([reportFinding], { ...proLicense, licenseKey: licenseToken("free") })).rejects.toThrow("requires a Pro license tier");
  });

  it("renders escaped HTML with severity counts, KEV badges, and the baseline diff", async () => {
    const message = '<img src=x onerror="alert(1)"> & <script>bad()</script>';
    const html = await exportStaticHtmlReport([{ ...reportFinding, message }], {
      ...proLicense,
      title: 'Audit <review> "2026"',
      comparison,
    });

    expect(html).toMatch(/^<!doctype html>/i);
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<[^>]*\son[a-z]+\s*=/i);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt; &amp; &lt;script&gt;bad()&lt;/script&gt;");
    expect(html).toContain("<title>Audit &lt;review&gt; &quot;2026&quot;</title>");
    expect(html).toContain("<span>HIGH</span><strong>1</strong>");
    expect(html).toContain('<span class="kev">CISA KEV</span>');
    expect(html).toContain("<h2>Baseline Diff</h2>");
    expect(html).toContain("<h3>New (1)</h3>");
    expect(html).toContain("<h3>Fixed (1)</h3>");
    expect(html).toContain("<h3>Unchanged (0)</h3>");
    expect(html).toContain("Resolved baseline finding.");
  });

  it("renders Markdown tables with escaped pipes and multiline findings", async () => {
    const markdown = await exportMarkdownReport([{ ...reportFinding, message: "Input | output\n<em>trace</em>" }], {
      ...proLicense,
      title: "Audit report",
      comparison,
    });
    expect(markdown).toContain("# Audit report\n\n## Severity summary");
    expect(markdown).toContain("- HIGH: 1");
    expect(markdown).toContain("| Severity | Tools | Rule ID | Location | CWE / CVE | Message | Suppressed | CISA KEV |");
    expect(markdown).toContain("| HIGH | Semgrep, CodeQL | sql-injection | src/app.ts:20-22 | CWE-89, CVE-2021-44228 | Input \\| output<br>&lt;em&gt;trace&lt;/em&gt; | No | **CISA KEV** |");
    expect(markdown).toContain("## Baseline Diff\n\n### New (1)");
    expect(markdown).toContain("### Fixed (1)");
    expect(markdown).toContain("### Unchanged (0)");
  });

  it("preserves commas, quotes, and embedded CRLF with RFC 4180 quoting", async () => {
    const csv = await exportCsvReport([{ ...reportFinding, message: 'Unexpected, "quoted"\r\nsecond line' }], proLicense);
    expect(csv).toBe(
      "fingerprint,severity,tools,rule_id,cwe_cve,is_kev,suppressed,path,start_line,message\r\n"
      + 'demo-fingerprint,HIGH,"Semgrep, CodeQL",sql-injection,"CWE-89, CVE-2021-44228",true,false,src/app.ts,20,"Unexpected, ""quoted""\r\nsecond line"\r\n',
    );
  });
});
