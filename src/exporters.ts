import { verifyOfflineLicense } from "./license.js";
import { SEVERITY_RANK } from "./types.js";
import type { BaselineComparison, SarifFinding, Severity } from "./types.js";

export class ExportError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ExportError";
  }
}

interface LicenseOptions {
  licenseKey?: string;
  publicKeyB64Url?: string;
}

interface ReportOptions extends LicenseOptions {
  title?: string;
  comparison?: BaselineComparison;
}

export async function requireProExportLicense(licenseKey?: string, publicKeyB64Url?: string): Promise<void> {
  if (!licenseKey?.trim()) throw new ExportError("A Pro license is required to export reports.");
  if (!publicKeyB64Url?.trim()) throw new ExportError("The Pro license verification key is not configured.");

  const claims = await verifyOfflineLicense(licenseKey, publicKeyB64Url).catch((cause: unknown) => {
    throw new ExportError("Invalid Pro license for report export.", { cause });
  });
  if (claims.tier.toLowerCase() !== "pro") throw new ExportError("Report export requires a Pro license tier.");
}

const defaultTitle = "SARIF Triage Report";
const severities = Object.keys(SEVERITY_RANK) as Severity[];
const findingColumns = ["Severity", "Tools", "Rule ID", "Location", "CWE / CVE", "Message", "Suppressed", "CISA KEV"];

function severityCounts(findings: readonly SarifFinding[]) {
  const counts = new Map<Severity, number>();
  for (const { severity } of findings) {
    counts.set(severity, (counts.get(severity) ?? 0) + 1);
  }
  return severities.map((severity) => [severity, counts.get(severity) ?? 0] as const);
}

function baselineGroups(comparison: BaselineComparison) {
  return [
    ["New", comparison.newFindings],
    ["Fixed", comparison.fixedFindings],
    ["Unchanged", comparison.unchangedFindings],
  ] as const;
}

function findingCells(finding: SarifFinding): string[] {
  let location = finding.normPath || "Unknown file";
  if (finding.startLine > 0) {
    location += ":" + finding.startLine;
    if (finding.endLine > finding.startLine) location += "-" + finding.endLine;
  }
  return [
    finding.severity,
    finding.tools.join(", ") || finding.toolName,
    finding.ruleIds.join(", ") || finding.ruleId,
    location,
    [...finding.cweIds, ...finding.cveIds].join(", "),
    finding.message,
    finding.suppressed ? "Yes" : "No",
  ];
}

function escapeHtml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function htmlFindingsTable(findings: readonly SarifFinding[]): string {
  if (!findings.length) return "<p>No findings.</p>";
  const headers = findingColumns.map((column) => '<th scope="col">' + column + "</th>").join("");
  const rows = findings.map((finding) => {
    const cells = findingCells(finding).map((cell) => "<td>" + escapeHtml(cell) + "</td>").join("");
    const kev = finding.isKev ? '<span class="kev">CISA KEV</span>' : "";
    return "<tr>" + cells + "<td>" + kev + "</td></tr>";
  });
  return '<div class="table-wrap"><table><thead><tr>' + headers + "</tr></thead><tbody>\n"
    + rows.join("\n") + "\n</tbody></table></div>";
}

export async function exportStaticHtmlReport(
  findings: readonly SarifFinding[],
  options: ReportOptions = {},
): Promise<string> {
  await requireProExportLicense(options.licenseKey, options.publicKeyB64Url);

  const title = escapeHtml(options.title ?? defaultTitle);
  const cards = severityCounts(findings).map(([severity, count]) =>
    '<li><span>' + severity + "</span><strong>" + count + "</strong></li>",
  ).join("\n");
  const baseline = options.comparison
    ? "<section><h2>Baseline Diff</h2>\n" + baselineGroups(options.comparison).map(([label, group]) =>
      "<h3>" + label + " (" + group.length + ")</h3>\n" + htmlFindingsTable(group),
    ).join("\n") + "\n</section>"
    : "";

  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>" + title + "</title>",
    "<style>",
    ":root { color-scheme: light; font-family: system-ui, sans-serif; color: #172033; background: #f5f7fa; }",
    "body { max-width: 80rem; margin: auto; padding: 2rem; }",
    "h1, h2, h3 { overflow-wrap: anywhere; }",
    "section { margin-block: 2rem; }",
    ".summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr)); gap: .75rem; list-style: none; padding: 0; }",
    ".summary li { background: white; border: 1px solid #c6cfdb; border-radius: .5rem; padding: .8rem 1rem; }",
    ".summary span { font-size: .8rem; font-weight: 600; }",
    ".summary strong { display: block; font-size: 1.65rem; }",
    ".table-wrap { overflow-x: auto; }",
    "table { width: 100%; border-collapse: collapse; background: white; font-size: .9rem; }",
    "th, td { padding: .65rem; border: 1px solid #c6cfdb; text-align: left; vertical-align: top; overflow-wrap: anywhere; }",
    "th { background: #e8edf4; }",
    "td { white-space: pre-wrap; }",
    ".kev { display: inline-block; padding: .12rem .45rem; border-radius: .25rem; background: #fee7e4; color: #841f17; font-weight: 700; }",
    "@media print { body { padding: 0; } .table-wrap { overflow: visible; } tr { break-inside: avoid; } }",
    "</style>",
    "</head>",
    "<body><main>",
    "<h1>" + title + "</h1>",
    "<section><h2>Severity summary</h2>",
    '<ul class="summary">',
    cards,
    "</ul></section>",
    "<section><h2>Findings (" + findings.length + ")</h2>",
    htmlFindingsTable(findings),
    "</section>",
    baseline,
    "</main></body>",
    "</html>",
  ].join("\n");
}

function escapeMarkdown(value: string): string {
  return escapeHtml(value).replace(/[\\\x60*_[\]|~]/g, "\\$&").replace(/\r\n|[\r\n]/g, "<br>");
}

function markdownFindingsTable(findings: readonly SarifFinding[]): string {
  if (!findings.length) return "No findings.";
  const headers = "| " + findingColumns.join(" | ") + " |";
  const separator = "| " + findingColumns.map(() => "---").join(" | ") + " |";
  const rows = findings.map((finding) => {
    const cells = findingCells(finding).map(escapeMarkdown);
    cells.push(finding.isKev ? "**CISA KEV**" : "");
    return "| " + cells.join(" | ") + " |";
  });
  return [headers, separator, ...rows].join("\n");
}

export async function exportMarkdownReport(
  findings: readonly SarifFinding[],
  options: ReportOptions = {},
): Promise<string> {
  await requireProExportLicense(options.licenseKey, options.publicKeyB64Url);

  const title = escapeMarkdown((options.title ?? defaultTitle).replace(/\r\n|[\r\n]/g, " ")).replaceAll("#", "\\#");
  const summary = severityCounts(findings).map(([severity, count]) => "- " + severity + ": " + count);
  const sections = [
    "# " + title,
    "## Severity summary\n\n" + summary.join("\n"),
    "## Findings (" + findings.length + ")\n\n" + markdownFindingsTable(findings),
  ];
  if (options.comparison) {
    sections.push("## Baseline Diff");
    for (const [label, group] of baselineGroups(options.comparison)) {
      sections.push("### " + label + " (" + group.length + ")\n\n" + markdownFindingsTable(group));
    }
  }
  return sections.join("\n\n") + "\n";
}

function escapeCsv(value: string): string {
  return /[",\r\n]/.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value;
}

export async function exportCsvReport(
  findings: readonly SarifFinding[],
  options: LicenseOptions = {},
): Promise<string> {
  await requireProExportLicense(options.licenseKey, options.publicKeyB64Url);

  const header = "fingerprint,severity,tools,rule_id,cwe_cve,is_kev,suppressed,path,start_line,message";
  const rows = findings.map((finding) => [
    finding.fingerprint,
    finding.severity,
    finding.tools.join(", ") || finding.toolName,
    finding.ruleId,
    [...finding.cweIds, ...finding.cveIds].join(", "),
    String(finding.isKev),
    String(finding.suppressed),
    finding.normPath,
    String(finding.startLine),
    finding.message,
  ].map(escapeCsv).join(","));
  return [header, ...rows].join("\r\n") + "\r\n";
}
