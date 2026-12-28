import { readFileSync, realpathSync } from "node:fs";
import { relative, sep } from "node:path";
import { normalizeSarifUri, resolveWorkspaceFilePath } from "./path_mapper.js";
import type { SarifFinding } from "./types.js";

export function extractSourceContext(
  filePath: string,
  startLine: number,
  contextLines = 10,
): { snippet: string; fromLine: number; toLine: number } | null {
  if (!Number.isInteger(startLine) || startLine < 1 || !Number.isInteger(contextLines) || contextLines < 0) {
    return null;
  }

  let source: string;
  try {
    source = readFileSync(filePath, "utf8");
  } catch {
    return null;
  }

  const lines = source.split(/\r\n|[\r\n]/);
  if (lines.at(-1) === "") lines.pop();
  if (startLine > lines.length) return null;

  const fromLine = Math.max(1, startLine - contextLines);
  const toLine = Math.min(lines.length, startLine + contextLines);
  const lineNumberWidth = String(toLine).length;
  const snippet = lines.slice(fromLine - 1, toLine).map((line, index) => {
    const lineNumber = fromLine + index;
    const marker = lineNumber === startLine ? ">>>" : "   ";
    return `${marker} ${String(lineNumber).padStart(lineNumberWidth)} | ${line}`;
  }).join("\n");
  return { snippet, fromLine, toLine };
}

function formatLocation(filePath: string, startLine: number, endLine: number): string {
  const location = filePath || "Unknown file";
  if (startLine < 1) return location;
  return `${location}:${startLine}${endLine > startLine ? `-${endLine}` : ""}`;
}

export function buildAiFixPrompt(
  finding: SarifFinding,
  options: { workspaceRoot?: string; customRootPaths?: string[]; contextLines?: number } = {},
): string {
  const workspaceRoot = options.workspaceRoot ?? process.cwd();
  const customRootPaths = [...(options.customRootPaths ?? []), workspaceRoot];
  const mappedPath = normalizeSarifUri(finding.rawUri, undefined, undefined, customRootPaths);
  // Keep the parser's path when it resolved a URI base that is absent from rawUri.
  const normPath = mappedPath !== normalizeSarifUri(finding.rawUri) ? mappedPath : finding.normPath || mappedPath;
  const filePath = resolveWorkspaceFilePath(normPath, { workspaceRoot });
  const context = filePath ? extractSourceContext(filePath, finding.startLine, options.contextLines) : null;
  let localPath = normPath;
  if (filePath) {
    try {
      localPath = relative(realpathSync(workspaceRoot), filePath).split(sep).join("/");
    } catch {
      // The workspace can disappear after resolution. Keep the SARIF path in the prompt.
    }
  }

  const sections = [
    "# Fix this SARIF finding",
    [
      `- Rule ID: ${finding.ruleId || "Unknown"}`,
      `- Severity: ${finding.severity}`,
      `- Tools: ${finding.tools.join(", ") || finding.toolName}`,
      `- CWE: ${finding.cweIds.join(", ") || "None reported"}`,
      `- CVE: ${finding.cveIds.join(", ") || "None reported"}`,
      `- Location: ${formatLocation(localPath, finding.startLine, finding.endLine)}`,
    ].join("\n"),
    `## Finding message\n${finding.message}`,
    `## Rule guidance\n${finding.helpText || "No guidance provided by the tool."}`,
  ];
  if (finding.isKev) {
    sections.splice(1, 0, "> **WARNING: CISA KEV** — This finding is associated with a known exploited vulnerability.");
  }
  if (finding.codeFlow.length) {
    const steps = finding.codeFlow.map((step, index) => {
      const location = formatLocation(step.filePath, step.startLine, step.endLine);
      return `${index + 1}. ${location}${step.message ? ` — ${step.message}` : ""}`;
    });
    sections.push(`## Code-flow trace\n${steps.join("\n")}`);
  }
  if (context) {
    sections.push(`## Source context (lines ${context.fromLine}-${context.toLine})\n\n\`\`\`text\n${context.snippet}\n\`\`\``);
  }
  sections.push([
    "## Remediation instructions",
    "1. Verify the finding against the surrounding code and use the trace and rule guidance to identify the root cause.",
    "2. Make the smallest safe patch that fixes the root cause and preserves intended behavior.",
    "3. Add a regression test that fails before the patch and passes after it, then run the relevant tests.",
    "4. Do not suppress the finding, add an ignore rule, or disable security checks.",
  ].join("\n"));
  return sections.join("\n\n");
}
