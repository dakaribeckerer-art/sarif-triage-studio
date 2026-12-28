export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

export interface CodeFlowStep {
  filePath: string;
  startLine: number;
  endLine: number;
  message: string;
}

export interface SarifFinding {
  fingerprint: string;
  toolName: string;
  tools: string[];
  ruleId: string;
  ruleIds: string[];
  severity: Severity;
  level: string;
  message: string;
  helpText: string;
  rawUri: string;
  normPath: string;
  startLine: number;
  endLine: number;
  cweIds: string[];
  cveIds: string[];
  isKev: boolean;
  suppressed: boolean;
  duplicateCount: number;
  codeFlow: CodeFlowStep[];
}

export interface ParseResultPayload {
  findings: SarifFinding[];
  totalRawResults: number;
  duplicateCount: number;
  parseTimeMs: number;
  tools: string[];
}

export interface BaselineComparison {
  newFindings: SarifFinding[];
  fixedFindings: SarifFinding[];
  unchangedFindings: SarifFinding[];
}

export interface FindingFilter {
  severities?: Severity[];
  tools?: string[];
  includeSuppressed?: boolean;
  kevOnly?: boolean;
  searchQuery?: string;
}

export interface PathMappingConfig {
  workspaceRoot: string;
  customRootPaths?: string[];
}
