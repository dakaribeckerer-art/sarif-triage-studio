import { createHash } from "node:crypto";
import { isKevCve } from "./kev.js";
import { normalizeSarifUri } from "./path_mapper.js";
import { SEVERITY_RANK } from "./types.js";
import type {
  BaselineComparison,
  CodeFlowStep,
  FindingFilter,
  ParseResultPayload,
  SarifFinding,
  Severity,
} from "./types.js";

interface ArtifactLocation {
  uri?: string;
  uriBaseId?: string;
  index?: number;
}

interface SarifMessage {
  text?: string;
  markdown?: string;
  id?: string;
  arguments?: string[];
}

interface SarifLocation {
  physicalLocation?: {
    artifactLocation?: ArtifactLocation;
    region?: { startLine?: number; endLine?: number };
  };
  message?: SarifMessage;
}

interface DescriptorReference {
  id?: string;
  index?: number;
  toolComponent?: { name?: string; index?: number };
}

interface SarifRule {
  id?: string;
  helpUri?: string;
  help?: SarifMessage;
  fullDescription?: SarifMessage;
  shortDescription?: SarifMessage;
  defaultConfiguration?: { level?: string };
  messageStrings?: Record<string, SarifMessage>;
  properties?: RuleProperties;
  relationships?: { target?: DescriptorReference }[];
}

interface RuleProperties {
  "security-severity"?: unknown;
  cwe?: unknown;
  cweIds?: unknown;
  cve?: unknown;
  cveIds?: unknown;
  tags?: unknown;
}

interface ToolComponent {
  name?: string;
  rules?: SarifRule[];
  taxa?: SarifRule[];
  globalMessageStrings?: Record<string, SarifMessage>;
}

interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  rule?: DescriptorReference;
  level?: string;
  message?: SarifMessage;
  locations?: SarifLocation[];
  codeFlows?: { threadFlows?: { locations?: { location?: SarifLocation }[] }[] }[];
  suppressions?: { status?: string }[];
  properties?: RuleProperties;
  taxa?: DescriptorReference[];
}

interface SarifRun {
  tool?: { driver?: ToolComponent; extensions?: ToolComponent[] };
  originalUriBaseIds?: Record<string, ArtifactLocation>;
  artifacts?: { location?: ArtifactLocation }[];
  taxonomies?: ToolComponent[];
  results?: SarifResult[] | null;
}

interface VulnerabilityIds {
  cweIds: Set<string>;
  cveIds: Set<string>;
}

export class SarifParseError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "SarifParseError";
  }
}

export function computeSarifTrimFingerprint(
  normPath: string,
  startLine: number,
  cweIds: readonly string[],
  cveIds: readonly string[],
  ruleId: string,
  lineWindow = 3,
): string {
  const canonicalId = (cveIds.length > 0 ? [...cveIds].sort()
    : cweIds.length > 0 ? [...cweIds].sort()
    : [ruleId.trim().toLowerCase()]).join(",");
  const lineBucket = Math.floor(Math.max(0, startLine) / Math.max(1, lineWindow ?? 3));
  return createHash("sha256").update(`${normPath}|${lineBucket}|${canonicalId}`).digest("hex").slice(0, 16);
}

function readDocument(rawJson: string): SarifRun[] {
  const document = JSON.parse(rawJson.replace(/^\uFEFF/, "")) as {
    version?: unknown;
    runs?: SarifRun[] | null;
  } | null;
  if (document?.version !== "2.1.0" || (document.runs !== null && !Array.isArray(document.runs))) {
    throw new SarifParseError("Expected a SARIF 2.1.0 document with a runs property");
  }
  return document.runs ?? [];
}

function isRelativeUri(uri: string): boolean {
  return !/^(?:[/\\]|%SRCROOT%(?=[/\\]|$)|[a-z][a-z\d+.-]*:)/i.test(uri);
}

function joinUriPaths(base: string, relative: string): string {
  return base && relative ? `${base.replace(/[/\\]+$/, "")}/${relative}` : base || relative;
}

function collectUriBases(locations: SarifRun["originalUriBaseIds"]) {
  const bases: Record<string, string> = Object.create(null);
  const references = new Map<string, { rootId: string; prefix: string }>();
  const visiting = new Set<string>();
  function resolve(id: string): { rootId: string; prefix: string } | undefined {
    const cached = references.get(id);
    if (cached) return cached;
    if (!locations || !Object.hasOwn(locations, id) || visiting.has(id)) return undefined;
    visiting.add(id);
    const location = locations[id];
    const uri = location?.uri ?? "";
    const parent = location?.uriBaseId && isRelativeUri(uri) ? resolve(location.uriBaseId) : undefined;
    visiting.delete(id);
    const reference = parent ? { rootId: parent.rootId, prefix: joinUriPaths(parent.prefix, uri) }
      : { rootId: id, prefix: "" };
    if (!parent) bases[id] = uri;
    references.set(id, reference);
    return reference;
  }
  for (const id of Object.keys(locations ?? {})) resolve(id);
  return { bases, references };
}

function messageText(message?: SarifMessage, template?: SarifMessage): string {
  const text = message?.text ?? message?.markdown ?? template?.text ?? template?.markdown ?? "";
  const args = message?.arguments;
  return args?.length ? text.replace(/\{(\d+)\}/g, (match, index: string) => args[Number(index)] ?? match) : text;
}

function severityOf(score: unknown, level: string): Severity {
  const value = typeof score === "number" || (typeof score === "string" && score.trim()) ? Number(score) : NaN;
  if (Number.isFinite(value) && value >= 0 && value <= 10) {
    if (value >= 9) return "CRITICAL";
    if (value >= 7) return "HIGH";
    if (value >= 4) return "MEDIUM";
    return value > 0 ? "LOW" : "INFO";
  }
  switch (level.toLowerCase()) {
    case "error": return "HIGH";
    case "warning": return "MEDIUM";
    case "note": return "LOW";
    default: return "INFO";
  }
}

function collectIds(ids: VulnerabilityIds, value: unknown, allowBareCwe = false): void {
  if (Array.isArray(value)) {
    for (const item of value) collectIds(ids, item, allowBareCwe);
  } else if (allowBareCwe && (typeof value === "number" || typeof value === "string") && /^\d+$/.test(String(value))) {
    ids.cweIds.add(`CWE-${String(value).replace(/^0+(?=\d)/, "")}`);
  } else if (typeof value === "string") {
    for (const match of value.matchAll(/\b(CWE|CVE)[-\s_]+(\d+(?:-\d+)?)(?![\w-])/gi)) {
      const number = match[2] ?? "";
      if (match[1]?.toUpperCase() === "CWE") {
        if (/^\d+$/.test(number)) ids.cweIds.add(`CWE-${number.replace(/^0+(?=\d)/, "")}`);
      } else if (/^\d{4}-\d{4,}$/.test(number)) {
        ids.cveIds.add(`CVE-${number}`);
      }
    }
  }
}

function collectProperties(ids: VulnerabilityIds, properties?: RuleProperties): void {
  if (!properties) return;
  collectIds(ids, properties.tags);
  collectIds(ids, properties.cweIds, true);
  collectIds(ids, properties.cveIds);
  collectIds(ids, properties.cwe, true);
  collectIds(ids, properties.cve);
}

function collectTaxon(ids: VulnerabilityIds, ref: DescriptorReference | undefined, run: SarifRun): void {
  if (!ref) return;
  const component = ref.toolComponent;
  const taxonomy = component?.index !== undefined ? run.taxonomies?.[component.index]
    : run.taxonomies?.find((entry) => entry.name === component?.name);
  const id = ref.id ?? (ref.index === undefined ? undefined : taxonomy?.taxa?.[ref.index]?.id);
  const name = component?.name ?? taxonomy?.name;
  collectIds(ids, id && /^\d+$/.test(id) && name?.toUpperCase() === "CWE" ? `CWE-${id}` : id);
}

function collectCodeFlow(
  result: SarifResult,
  locate: (location?: SarifLocation) => Pick<SarifFinding, "rawUri" | "normPath" | "startLine" | "endLine">,
): CodeFlowStep[] {
  const steps: CodeFlowStep[] = [];
  for (const codeFlow of result.codeFlows ?? []) {
    for (const thread of codeFlow.threadFlows ?? []) {
      for (const step of thread.locations ?? []) {
        if (!step.location) continue;
        const { normPath, startLine, endLine } = locate(step.location);
        steps.push({ filePath: normPath, startLine, endLine, message: messageText(step.location.message) });
      }
    }
  }
  return steps;
}

function mergeFindings(finding: SarifFinding, duplicate: SarifFinding): void {
  for (const tool of duplicate.tools) if (!finding.tools.includes(tool)) finding.tools.push(tool);
  for (const rule of duplicate.ruleIds) if (!finding.ruleIds.includes(rule)) finding.ruleIds.push(rule);
  for (const id of duplicate.cweIds) if (!finding.cweIds.includes(id)) finding.cweIds.push(id);
  for (const id of duplicate.cveIds) if (!finding.cveIds.includes(id)) finding.cveIds.push(id);
  if (SEVERITY_RANK[duplicate.severity] > SEVERITY_RANK[finding.severity]) {
    finding.severity = duplicate.severity;
    finding.level = duplicate.level;
  }
  if (!finding.codeFlow.length) finding.codeFlow = duplicate.codeFlow;
  if (!finding.helpText) finding.helpText = duplicate.helpText;
  finding.isKev ||= duplicate.isKev;
  finding.suppressed &&= duplicate.suppressed;
  finding.duplicateCount++;
}

interface ParseOptions {
  customRootPaths?: string[];
  extraKevSet?: ReadonlySet<string>;
}

function collectRun(
  run: SarifRun,
  options: ParseOptions,
  tools: Set<string>,
  findings: Map<string, SarifFinding>,
): number {
  const driver = run.tool?.driver;
  const toolName = driver?.name ?? "Unknown";
  tools.add(toolName);
  const uriBases = collectUriBases(run.originalUriBaseIds);
  const pathsByBase = new Map<string | undefined, Map<string, string>>();
  const rulesByComponent = new Map<ToolComponent, Map<string | undefined, SarifRule>>();
  const idsByRule = new Map<SarifRule, VulnerabilityIds>();

  function locate(location?: SarifLocation) {
    const physical = location?.physicalLocation;
    const artifact = physical?.artifactLocation;
    const indexed = artifact?.index === undefined ? undefined : run.artifacts?.[artifact.index]?.location;
    const rawUri = artifact?.uri ?? indexed?.uri ?? "";
    const baseId = artifact?.uriBaseId ?? indexed?.uriBaseId;
    const startLine = physical?.region?.startLine ?? 0;
    let paths = pathsByBase.get(baseId);
    if (!paths) pathsByBase.set(baseId, paths = new Map());
    let normPath = paths.get(rawUri);
    if (normPath === undefined) {
      const base = baseId ? uriBases.references.get(baseId) : undefined;
      const uri = base && isRelativeUri(rawUri) ? joinUriPaths(base.prefix, rawUri) : rawUri;
      normPath = rawUri ? normalizeSarifUri(uri, base?.rootId ?? baseId, uriBases.bases, options.customRootPaths) : "";
      paths.set(rawUri, normPath);
    }
    return { rawUri, normPath, startLine, endLine: physical?.region?.endLine ?? startLine };
  }

  const results = run.results ?? [];
  if (!Array.isArray(results)) throw new SarifParseError("Expected results to be an array");
  for (const result of results) {
    const componentRef = result.rule?.toolComponent;
    const component = componentRef?.index !== undefined && componentRef.index >= 0 ? run.tool?.extensions?.[componentRef.index]
      : componentRef?.name ? run.tool?.extensions?.find((entry) => entry.name === componentRef.name) ?? driver
      : driver;
    const index = result.rule?.index ?? result.ruleIndex;
    const givenRuleId = result.ruleId ?? result.rule?.id;
    let rule = index === undefined ? undefined : component?.rules?.[index];
    if (!rule && givenRuleId && component?.rules?.length) {
      let rules = rulesByComponent.get(component);
      if (!rules) {
        rules = new Map(component.rules.map((entry) => [entry.id, entry]));
        rulesByComponent.set(component, rules);
      }
      rule = rules.get(givenRuleId);
    }
    const ruleId = givenRuleId ?? rule?.id ?? "";
    const messageId = result.message?.id;
    const template = messageId ? rule?.messageStrings?.[messageId] ?? component?.globalMessageStrings?.[messageId] : undefined;
    const message = messageText(result.message, template);
    let ruleVulnerabilityIds = rule && idsByRule.get(rule);
    if (rule && !ruleVulnerabilityIds) {
      ruleVulnerabilityIds = { cweIds: new Set(), cveIds: new Set() };
      collectIds(ruleVulnerabilityIds, rule.id);
      collectProperties(ruleVulnerabilityIds, rule.properties);
      for (const relationship of rule.relationships ?? []) collectTaxon(ruleVulnerabilityIds, relationship.target, run);
      idsByRule.set(rule, ruleVulnerabilityIds);
    }
    const ids = { cweIds: new Set(ruleVulnerabilityIds?.cweIds), cveIds: new Set(ruleVulnerabilityIds?.cveIds) };
    if (ruleId !== rule?.id) collectIds(ids, ruleId);
    collectIds(ids, message);
    collectProperties(ids, result.properties);
    for (const taxon of result.taxa ?? []) collectTaxon(ids, taxon, run);
    const cweIds = [...ids.cweIds].sort();
    const cveIds = [...ids.cveIds].sort();
    const location = locate(result.locations?.find((entry) => entry.physicalLocation));
    const level = result.level ?? rule?.defaultConfiguration?.level ?? "warning";
    const fingerprint = computeSarifTrimFingerprint(location.normPath, location.startLine, cweIds, cveIds, ruleId);
    const finding: SarifFinding = {
      fingerprint, toolName, tools: [toolName], ruleId, ruleIds: ruleId ? [ruleId] : [],
      severity: severityOf(result.properties?.["security-severity"] ?? rule?.properties?.["security-severity"], level),
      level, message, ...location, cweIds, cveIds,
      helpText: messageText(rule?.help ?? rule?.fullDescription ?? rule?.shortDescription) || rule?.helpUri || "",
      isKev: isKevCve(cveIds, options.extraKevSet),
      suppressed: result.suppressions?.some(({ status }) => status === undefined || status === "accepted") ?? false,
      duplicateCount: 0,
      codeFlow: collectCodeFlow(result, locate),
    };
    const existing = findings.get(fingerprint);
    if (existing) mergeFindings(existing, finding);
    else findings.set(fingerprint, finding);
  }
  return results.length;
}

export function parseSarifDocuments(rawJsonInputs: string[], options: ParseOptions = {}): ParseResultPayload {
  const start = performance.now();
  const findings = new Map<string, SarifFinding>();
  const tools = new Set<string>();
  let totalRawResults = 0;
  for (const [index, rawJson] of rawJsonInputs.entries()) {
    try {
      for (const run of readDocument(rawJson)) totalRawResults += collectRun(run, options, tools, findings);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new SarifParseError(`SARIF document ${index + 1}: ${message}`, { cause: error });
    }
  }
  return {
    findings: [...findings.values()],
    totalRawResults,
    duplicateCount: totalRawResults - findings.size,
    parseTimeMs: performance.now() - start,
    tools: [...tools],
  };
}

export function compareSarifBaselines(
  baseline: readonly SarifFinding[],
  current: readonly SarifFinding[],
): BaselineComparison {
  const baselineIds = new Set(baseline.map((finding) => finding.fingerprint));
  const currentIds = new Set(current.map((finding) => finding.fingerprint));
  return {
    newFindings: current.filter((finding) => !baselineIds.has(finding.fingerprint)),
    fixedFindings: baseline.filter((finding) => !currentIds.has(finding.fingerprint)),
    unchangedFindings: current.filter((finding) => baselineIds.has(finding.fingerprint)),
  };
}

export function filterFindings(findings: readonly SarifFinding[], filter: FindingFilter): SarifFinding[] {
  const severities = new Set(filter.severities);
  const tools = new Set(filter.tools?.map((tool) => tool.toLowerCase()));
  const query = filter.searchQuery?.trim().toLowerCase();
  return findings.filter((finding) => {
    if (severities.size && !severities.has(finding.severity)) return false;
    if (tools.size && !finding.tools.some((tool) => tools.has(tool.toLowerCase()))) return false;
    if (!filter.includeSuppressed && finding.suppressed) return false;
    if (filter.kevOnly && !finding.isKev) return false;
    if (!query) return true;
    return [finding.message, finding.helpText, finding.normPath, ...finding.tools, ...finding.ruleIds,
      ...finding.cveIds, ...finding.cweIds].some((value) => value.toLowerCase().includes(query));
  });
}
