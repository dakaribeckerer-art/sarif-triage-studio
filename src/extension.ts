import { randomBytes } from "node:crypto";
import path from "node:path";
import type * as vscode from "vscode";
import { buildAiFixPrompt } from "./ai_prompt.js";
import { findingLineRange, resolveFindingPath, toDiagnosticEntries } from "./diagnostics.js";
import {
  exportCsvReport,
  exportMarkdownReport,
  exportStaticHtmlReport,
  requireProExportLicense,
} from "./exporters.js";
import { compareSarifBaselines, filterFindings } from "./parser.js";
import { SEVERITY_RANK } from "./types.js";
import type { FindingFilter, PathMappingConfig, SarifFinding, Severity } from "./types.js";
import { renderWebviewHtml } from "./webview.js";
import type { TriageState } from "./webview.js";
import { parseSarifInWorker } from "./worker_client.js";

type Panel = Pick<vscode.WebviewPanel, "dispose" | "reveal" | "onDidDispose"> & {
  webview: Pick<vscode.Webview, "html" | "onDidReceiveMessage">;
};

export interface VsCodeLike {
  Uri: Pick<typeof vscode.Uri, "file">;
  Range: typeof vscode.Range;
  Diagnostic: typeof vscode.Diagnostic;
  ViewColumn: Pick<typeof vscode.ViewColumn, "One">;
  ConfigurationTarget: Pick<typeof vscode.ConfigurationTarget, "Global">;
  commands: Pick<typeof vscode.commands, "registerCommand">;
  languages: {
    createDiagnosticCollection(name: string): Pick<vscode.DiagnosticCollection, "clear" | "dispose"> & {
      set(entries: ReadonlyArray<[vscode.Uri, readonly vscode.Diagnostic[]]>): void;
    };
  };
  window: Pick<typeof vscode.window, "showOpenDialog" | "showSaveDialog" | "showInputBox"
    | "showErrorMessage" | "showInformationMessage"> & {
    createWebviewPanel(
      viewType: string, title: string, column: vscode.ViewColumn, options: vscode.WebviewOptions,
    ): Panel;
    showQuickPick<T extends vscode.QuickPickItem>(
      items: readonly T[], options: vscode.QuickPickOptions,
    ): Thenable<T | undefined>;
    showTextDocument(uri: vscode.Uri, options: vscode.TextDocumentShowOptions): Thenable<unknown>;
  };
  workspace: {
    workspaceFolders?: readonly vscode.WorkspaceFolder[];
    getConfiguration(section: string): Pick<vscode.WorkspaceConfiguration, "get" | "update">;
    fs: Pick<typeof vscode.workspace.fs, "writeFile">;
  };
  env: { clipboard: Pick<typeof vscode.env.clipboard, "writeText"> };
}

export interface ExtensionContextLike {
  subscriptions: vscode.Disposable[];
}

const section = "sarifTriage";
const sarifDialogFilter = { SARIF: ["sarif"] };
const exportFormats = {
  html: { label: "HTML", extension: "html", render: exportStaticHtmlReport },
  markdown: { label: "Markdown", extension: "md", render: exportMarkdownReport },
  csv: { label: "CSV", extension: "csv", render: exportCsvReport },
} as const;

type ExportFormat = keyof typeof exportFormats;
type Tab = "all" | "new" | "fixed" | "unchanged";

function isExportFormat(value: unknown): value is ExportFormat {
  return typeof value === "string" && Object.hasOwn(exportFormats, value);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && Object.hasOwn(SEVERITY_RANK, value);
}

export function createExtensionController(vscodeApi: VsCodeLike, context: ExtensionContextLike) {
  const { commands, env, window, workspace } = vscodeApi;
  const diagnostics = vscodeApi.languages.createDiagnosticCollection(section);
  const registrations: vscode.Disposable[] = [];
  let report: { state: TriageState; mapping: PathMappingConfig } | undefined;
  let panel: Panel | undefined;
  let tab: Tab = "all";
  let filter: FindingFilter = {};
  let openRequest = 0;
  let compareRequest = 0;
  let disposed = false;

  function guard<T extends unknown[]>(action: (...args: T) => Promise<void>) {
    return async (...args: T) => {
      if (disposed) return;
      try {
        await action(...args);
      } catch (error) {
        if (!disposed) void window.showErrorMessage(
          "SARIF Triage: " + (error instanceof Error ? error.message : String(error)),
        );
      }
    };
  }

  function showReport(state: TriageState) {
    tab = "all";
    filter = {};
    if (panel) {
      panel.reveal();
    } else {
      const currentPanel = window.createWebviewPanel(section, "SARIF Triage Studio", vscodeApi.ViewColumn.One, {
        enableScripts: true,
        localResourceRoots: [],
      });
      const messages = currentPanel.webview.onDidReceiveMessage(guard(onMessage));
      const close = currentPanel.onDidDispose(() => {
        messages.dispose();
        close.dispose();
        if (panel === currentPanel) panel = undefined;
      });
      panel = currentPanel;
    }
    panel.webview.html = renderWebviewHtml(randomBytes(18).toString("base64"), state);
  }

  async function openFile() {
    const files = await window.showOpenDialog({
      canSelectMany: true,
      filters: sarifDialogFilter,
      title: "Open SARIF files",
    });
    const first = files?.[0];
    if (!files || !first || disposed) return;

    const request = ++openRequest;
    const workspaceRoot = workspace.workspaceFolders?.[0]?.uri.fsPath ?? path.dirname(first.fsPath);
    const customRootPaths = [...workspace.getConfiguration(section).get<string[]>("rootPaths", []), workspaceRoot];
    const mapping = { workspaceRoot, customRootPaths };
    const { findings, parseTimeMs } = await parseSarifInWorker(files.map((file) => file.fsPath), { customRootPaths });
    if (disposed || request !== openRequest) return;

    const entries = Array.from(toDiagnosticEntries(findings, mapping), ([filePath, entries]): [vscode.Uri, vscode.Diagnostic[]] => {
      const markers = entries.map(({ startLine, endLine, severity, code, source, message }) => {
        // SARIF gives us the line range. VS Code clips the last column to the line length.
        const range = new vscodeApi.Range(startLine, 0, endLine, 0x7ffffffe);
        const diagnostic = new vscodeApi.Diagnostic(range, message, severity);
        diagnostic.code = code;
        diagnostic.source = source;
        return diagnostic;
      });
      return [vscodeApi.Uri.file(filePath), markers];
    });
    diagnostics.clear();
    diagnostics.set(entries);
    report = { state: { findings, parseTimeMs }, mapping };
    showReport(report.state);
  }

  async function compareBaseline() {
    const current = report;
    if (!current) throw new Error("Open a SARIF report before comparing a baseline.");
    const files = await window.showOpenDialog({
      canSelectMany: false,
      filters: sarifDialogFilter,
      title: "Open baseline SARIF",
    });
    const baseline = files?.[0];
    if (!baseline || disposed || report !== current) return;

    const request = ++compareRequest;
    const { findings } = await parseSarifInWorker([baseline.fsPath], {
      customRootPaths: current.mapping.customRootPaths,
    });
    if (disposed || report !== current || request !== compareRequest) return;

    current.state.comparison = compareSarifBaselines(findings, current.state.findings);
    showReport(current.state);
  }

  function visibleFindings() {
    const state = report?.state;
    const comparison = state?.comparison;
    const findings = {
      all: state?.findings ?? [],
      new: comparison?.newFindings ?? [],
      fixed: comparison?.fixedFindings ?? [],
      unchanged: comparison?.unchangedFindings ?? [],
    };
    return filterFindings(findings[tab], filter);
  }

  function findFinding(fingerprint: string): SarifFinding | undefined {
    return report?.state.findings.find((finding) => finding.fingerprint === fingerprint)
      ?? report?.state.comparison?.fixedFindings.find((finding) => finding.fingerprint === fingerprint);
  }

  async function openLocation(fingerprint: string) {
    const finding = findFinding(fingerprint);
    if (!finding || !report) return;
    const filePath = resolveFindingPath(finding, report.mapping);
    if (!filePath) throw new Error("The finding's source file could not be located.");
    const { startLine } = findingLineRange(finding);
    await window.showTextDocument(vscodeApi.Uri.file(filePath), {
      selection: new vscodeApi.Range(startLine, 0, startLine, 0),
    });
  }

  async function copyAiFixPrompt(fingerprint?: string) {
    const current = report;
    if (!current) throw new Error("Open a SARIF report before copying an AI fix prompt.");
    let finding: SarifFinding | undefined;
    if (typeof fingerprint === "string") {
      finding = findFinding(fingerprint);
    } else {
      const choices = visibleFindings().map((entry) => ({
        label: entry.ruleId || entry.message || "SARIF finding",
        description: entry.normPath + (entry.startLine > 0 ? ":" + entry.startLine : ""),
        detail: entry.message,
        finding: entry,
      }));
      if (!choices.length) throw new Error("There are no findings in the current view.");
      finding = (await window.showQuickPick(choices, { placeHolder: "Choose a finding" }))?.finding;
    }
    if (!finding || disposed || report !== current) return;
    await env.clipboard.writeText(buildAiFixPrompt(finding, { ...current.mapping, contextLines: 10 }));
    void window.showInformationMessage("AI fix prompt copied to the clipboard.");
  }

  async function exportReport(format?: ExportFormat) {
    const current = report;
    if (!current) throw new Error("Open a SARIF report before exporting.");
    const findings = visibleFindings();
    if (!isExportFormat(format)) {
      const choices = (Object.keys(exportFormats) as ExportFormat[]).map((value) => ({
        label: exportFormats[value].label, value,
      }));
      format = (await window.showQuickPick(choices, { placeHolder: "Choose a report format" }))?.value;
    }
    if (!format || disposed || report !== current) return;
    const { label, extension, render } = exportFormats[format];
    const licenseKey = workspace.getConfiguration(section).get<string>("proLicenseKey");
    const publicKeyB64Url = process.env.SARIF_TRIAGE_PRO_PUBLIC_KEY;
    const content = await render(findings, { licenseKey, publicKeyB64Url });
    if (disposed || report !== current) return;

    const target = await window.showSaveDialog({
      defaultUri: vscodeApi.Uri.file(path.join(current.mapping.workspaceRoot, "sarif-triage-report." + extension)),
      filters: { [label]: [extension] },
      title: "Export SARIF report",
    });
    if (!target || disposed || report !== current) return;
    await workspace.fs.writeFile(target, Buffer.from(content, "utf8"));
    void window.showInformationMessage("SARIF report exported.");
  }

  async function activatePro() {
    const input = await window.showInputBox({ prompt: "Enter your offline Pro license key", password: true });
    const key = input?.trim();
    if (!key || disposed) return;

    await requireProExportLicense(key, process.env.SARIF_TRIAGE_PRO_PUBLIC_KEY);
    if (disposed) return;
    await workspace.getConfiguration(section).update("proLicenseKey", key, vscodeApi.ConfigurationTarget.Global);
    void window.showInformationMessage("SARIF Triage Pro license activated.");
  }

  async function onMessage(value: unknown) {
    if (!value || typeof value !== "object" || !report) return;
    const message = value as Record<string, unknown>;
    switch (message.type) {
      case "openLocation":
        if (typeof message.fingerprint === "string") await openLocation(message.fingerprint);
        break;
      case "copyAiFixPrompt":
        if (typeof message.fingerprint === "string") await copyAiFixPrompt(message.fingerprint);
        break;
      case "exportReport":
        if (isExportFormat(message.format)) await exportReport(message.format);
        break;
      case "updateFilter":
        tab = report.state.comparison && (message.tab === "new" || message.tab === "fixed" || message.tab === "unchanged")
          ? message.tab : "all";
        filter = {
          severities: isSeverity(message.severity) ? [message.severity] : undefined,
          tools: typeof message.tool === "string" && message.tool ? [message.tool] : undefined,
          includeSuppressed: message.includeSuppressed === true,
          kevOnly: message.kevOnly === true,
          searchQuery: typeof message.searchQuery === "string" ? message.searchQuery : undefined,
        };
        break;
    }
  }

  registrations.push(
    commands.registerCommand(section + ".openFile", guard(openFile)),
    commands.registerCommand(section + ".compareBaseline", guard(compareBaseline)),
    commands.registerCommand(section + ".copyAiFixPrompt", guard(copyAiFixPrompt)),
    commands.registerCommand(section + ".exportReport", guard(exportReport)),
    commands.registerCommand(section + ".activatePro", guard(activatePro)),
  );

  const controller = {
    dispose() {
      if (disposed) return;
      disposed = true;
      panel?.dispose();
      diagnostics.dispose();
      for (const registration of registrations) registration.dispose();
    },
  };
  context.subscriptions.push(controller);
  return controller;
}

let activeController: ReturnType<typeof createExtensionController> | undefined;

export function activate(context: vscode.ExtensionContext): void {
  // VS Code supplies this module to the bundled CommonJS extension host.
  const vscodeApi: typeof vscode = require("vscode");
  activeController = createExtensionController(vscodeApi, context);
}

export function deactivate(): void {
  activeController?.dispose();
  activeController = undefined;
}
