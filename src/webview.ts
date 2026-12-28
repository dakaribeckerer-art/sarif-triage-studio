import { SEVERITY_RANK } from "./types.js";
import type { BaselineComparison, SarifFinding } from "./types.js";

export interface TriageState {
  findings: SarifFinding[];
  comparison?: BaselineComparison;
  parseTimeMs: number;
}

export function renderWebviewHtml(nonce: string, initialState: TriageState): string {
  const escapedNonce = nonce.replaceAll("&", "&amp;").replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  const state = JSON.stringify(initialState).replaceAll("<", "\\u003c");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${escapedNonce}'; script-src 'nonce-${escapedNonce}';">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SARIF Triage Studio</title>
  <style nonce="${escapedNonce}">
    body { font-family: var(--vscode-font-family, sans-serif); padding: 1.25rem; }
    .controls, .tabs, .actions { display: flex; flex-wrap: wrap; align-items: baseline; gap: .6rem; }
    .controls { justify-content: space-between; margin-block: 1rem; }
    .tabs { margin-block: 1rem; }
    label { display: inline-flex; gap: .35rem; align-items: center; }
    input, select {
      color: var(--vscode-input-foreground); background: var(--vscode-input-background);
      border: 1px solid var(--vscode-input-border, transparent); padding: .3rem;
    }
    button {
      color: var(--vscode-button-secondaryForeground); background: var(--vscode-button-secondaryBackground);
      border: 1px solid var(--vscode-contrastBorder, transparent); padding: .3rem .6rem; cursor: pointer;
    }
    button:hover { background: var(--vscode-button-secondaryHoverBackground); }
    button[aria-pressed="true"], #export-button {
      color: var(--vscode-button-foreground); background: var(--vscode-button-background);
    }
    :focus-visible { outline: 1px solid var(--vscode-focusBorder); outline-offset: 2px; }
    .table-container { overflow-x: auto; }
    table { border-collapse: collapse; width: 100%; }
    th, td {
      text-align: left; vertical-align: top; padding: .55rem;
      border-bottom: 1px solid var(--vscode-panel-border); overflow-wrap: anywhere;
    }
    .badge { display: inline-block; border: 1px solid currentColor; padding: .1rem .3rem; margin-top: .3rem; }
    .kev { color: var(--vscode-editorWarning-foreground, inherit); }
    .message { white-space: pre-wrap; }
    summary { cursor: pointer; margin-top: .45rem; }
    ol { padding-inline-start: 1.5rem; }
  </style>
</head>
<body>
  <main>
    <h1>SARIF Triage Studio</h1>
    <div class="controls">
      <div class="actions" role="group" aria-label="Finding filters">
        <label>Severity <select id="severity"><option value="">All severities</option>
          ${Object.keys(SEVERITY_RANK).map((severity) => `<option value="${severity}">${severity}</option>`).join("")}
        </select></label>
        <label>Tool <select id="tool"><option value="">All tools</option></select></label>
        <label><input id="suppressed" type="checkbox"> Include suppressed</label>
        <label><input id="kev-only" type="checkbox"> CISA KEV only</label>
        <label>Search <input id="search" type="search"></label>
      </div>
      <div class="actions">
        <label>Format <select id="export-format">
          <option value="html">HTML</option><option value="markdown">Markdown</option><option value="csv">CSV</option>
        </select></label>
        <button id="export-button" type="button">Export</button>
      </div>
    </div>
    <div class="tabs" role="group" aria-label="Baseline comparison">
      <button type="button" id="tab-all" aria-pressed="true">All</button>
      <button type="button" id="tab-new" aria-pressed="false" hidden>New</button>
      <button type="button" id="tab-fixed" aria-pressed="false" hidden>Fixed</button>
      <button type="button" id="tab-unchanged" aria-pressed="false" hidden>Unchanged</button>
    </div>
    <p id="results" role="status"></p>
    <div class="table-container">
      <table aria-label="SARIF findings">
        <thead><tr>
          <th scope="col">Severity</th><th scope="col">Tool / Rule</th><th scope="col">Location</th>
          <th scope="col">Finding</th><th scope="col">Actions</th>
        </tr></thead>
        <tbody id="findings"></tbody>
      </table>
    </div>
  </main>
  <script nonce="${escapedNonce}">
    const initialState = ${state};
    const viewNonce = document.currentScript.nonce;
    const vscode = acquireVsCodeApi();
    const byId = (id) => document.getElementById(id);
    const severity = byId("severity");
    const tool = byId("tool");
    const suppressed = byId("suppressed");
    const kevOnly = byId("kev-only");
    const search = byId("search");
    const groups = {
      all: initialState.findings,
      new: initialState.comparison?.newFindings ?? [],
      fixed: initialState.comparison?.fixedFindings ?? [],
      unchanged: initialState.comparison?.unchangedFindings ?? [],
    };
    let tab = "all";

    function element(tag, text, className) {
      const node = document.createElement(tag);
      if (text) node.textContent = text;
      if (className) node.className = className;
      return node;
    }

    function button(label, action) {
      const node = element("button", label);
      node.type = "button";
      node.addEventListener("click", action);
      return node;
    }

    function location(filePath, startLine, endLine) {
      if (!filePath) return "Unknown file";
      if (startLine < 1) return filePath;
      return filePath + ":" + startLine + (endLine > startLine ? "-" + endLine : "");
    }

    function findingRow(finding) {
      const row = element("tr");
      const rating = element("td", finding.severity);
      if (finding.isKev) {
        const badge = element("span", "CISA KEV", "badge kev");
        badge.title = "CISA Known Exploited Vulnerability";
        rating.append(element("br"), badge);
      }
      if (finding.suppressed) rating.append(element("br"), element("span", "Suppressed", "badge"));

      const rule = element("td", finding.tools.join(", ") || finding.toolName);
      rule.append(element("br"), element("code", finding.ruleIds.join(", ") || finding.ruleId));
      const message = element("td");
      message.append(element("div", finding.message, "message"));
      if (finding.codeFlow.length) {
        const details = element("details");
        details.append(element("summary", "Code flow (" + finding.codeFlow.length + " steps)"));
        const steps = element("ol");
        for (const step of finding.codeFlow) {
          const label = location(step.filePath, step.startLine, step.endLine);
          steps.append(element("li", label + (step.message ? " — " + step.message : "")));
        }
        details.append(steps);
        message.append(details);
      }
      const actions = element("div", "", "actions");
      const fingerprint = finding.fingerprint;
      if (finding.normPath) {
        actions.append(button("Open File", () => vscode.postMessage({ type: "openLocation", fingerprint })));
      }
      actions.append(button("Copy AI Fix Prompt", () => vscode.postMessage({ type: "copyAiFixPrompt", fingerprint })));
      const actionCell = element("td");
      actionCell.append(actions);
      row.append(rating, rule, element("td", location(finding.normPath, finding.startLine, finding.endLine)), message, actionCell);
      return row;
    }

    function render() {
      const query = search.value.trim().toLowerCase();
      const toolName = tool.value.toLowerCase();
      const findings = groups[tab].filter((finding) => {
        if (severity.value && finding.severity !== severity.value) return false;
        if (toolName && !finding.tools.some((name) => name.toLowerCase() === toolName)) return false;
        if (!suppressed.checked && finding.suppressed) return false;
        if (kevOnly.checked && !finding.isKev) return false;
        return !query || [finding.message, finding.helpText, finding.normPath, ...finding.tools,
          ...finding.ruleIds, ...finding.cveIds, ...finding.cweIds].some((value) => value.toLowerCase().includes(query));
      });
      const rows = document.createDocumentFragment();
      for (const finding of findings) rows.append(findingRow(finding));
      byId("findings").replaceChildren(rows);
      byId("results").textContent = findings.length + " of " + groups[tab].length + " findings · parsed in "
        + Math.round(initialState.parseTimeMs) + " ms";
    }

    function updateView() {
      render();
      const filters = {
        tab, severity: severity.value, tool: tool.value,
        includeSuppressed: suppressed.checked, kevOnly: kevOnly.checked, searchQuery: search.value,
      };
      vscode.setState({ viewNonce, filters });
      vscode.postMessage({ type: "updateFilter", ...filters });
    }

    function selectTab(name) {
      byId("tab-" + tab).setAttribute("aria-pressed", "false");
      tab = name;
      byId("tab-" + tab).setAttribute("aria-pressed", "true");
    }

    const names = new Set();
    for (const group of [groups.all, groups.fixed]) {
      for (const finding of group) {
        for (const name of finding.tools) names.add(name);
      }
    }
    for (const name of [...names].sort((a, b) => a.localeCompare(b))) {
      const option = element("option", name);
      option.value = name;
      tool.append(option);
    }

    for (const name of Object.keys(groups)) {
      const control = byId("tab-" + name);
      control.hidden = name !== "all" && !initialState.comparison;
      control.addEventListener("click", () => {
        selectTab(name);
        updateView();
      });
    }
    const saved = vscode.getState();
    if (saved?.viewNonce === viewNonce) {
      const filters = saved.filters;
      severity.value = filters.severity;
      tool.value = filters.tool;
      suppressed.checked = filters.includeSuppressed;
      kevOnly.checked = filters.kevOnly;
      search.value = filters.searchQuery;
      selectTab(filters.tab);
    }
    for (const control of [severity, tool, suppressed, kevOnly]) control.addEventListener("change", updateView);
    search.addEventListener("input", updateView);
    byId("export-button").addEventListener("click", () => {
      const format = byId("export-format").value;
      vscode.postMessage({ type: "exportReport", format });
    });
    render();
  </script>
</body>
</html>`;
}
