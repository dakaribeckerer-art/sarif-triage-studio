import type { DiagnosticSeverity } from "vscode";
import { normalizeSarifUri, resolveWorkspaceFilePath } from "./path_mapper.js";
import type { PathMappingConfig, SarifFinding, Severity } from "./types.js";

interface DiagnosticEntry {
  startLine: number;
  endLine: number;
  severity: DiagnosticSeverity;
  message: string;
  code: string;
  source: string;
}

// VS Code's DiagnosticSeverity values, kept here so path grouping needs no extension host.
const severities: Record<Severity, DiagnosticSeverity> = {
  CRITICAL: 0,
  HIGH: 0,
  MEDIUM: 1,
  LOW: 2,
  INFO: 2,
};

function zeroBasedLine(line: number): number {
  return Number.isSafeInteger(line) && line > 0 ? line - 1 : 0;
}

export function findingLineRange(finding: SarifFinding) {
  const startLine = zeroBasedLine(finding.startLine);
  return { startLine, endLine: Math.max(startLine, zeroBasedLine(finding.endLine)) };
}

export function resolveFindingPath(finding: SarifFinding, config: PathMappingConfig): string | null {
  const roots = [...(config.customRootPaths ?? []), config.workspaceRoot];
  const mappedPath = normalizeSarifUri(finding.rawUri, undefined, undefined, roots);
  // The parsed path may have been resolved using an artifact URI base.
  const normPath = mappedPath !== normalizeSarifUri(finding.rawUri) ? mappedPath : finding.normPath || mappedPath;
  return resolveWorkspaceFilePath(normPath, config);
}

export function toDiagnosticEntries(
  findings: readonly SarifFinding[],
  config: PathMappingConfig,
): Map<string, DiagnosticEntry[]> {
  const entries = new Map<string, DiagnosticEntry[]>();
  const files = new Map<string, string | null>();
  for (const finding of findings) {
    if (finding.suppressed) continue;
    const key = JSON.stringify([finding.rawUri, finding.normPath]);
    let filePath = files.get(key);
    if (filePath === undefined) {
      filePath = resolveFindingPath(finding, config);
      files.set(key, filePath);
    }
    if (filePath === null) continue;
    const entry: DiagnosticEntry = {
      ...findingLineRange(finding),
      severity: severities[finding.severity],
      message: finding.message || finding.ruleId || "SARIF finding",
      code: finding.ruleId,
      source: `SARIF Triage (${finding.toolName})`,
    };
    const group = entries.get(filePath);
    if (group) group.push(entry);
    else entries.set(filePath, [entry]);
  }
  return entries;
}
