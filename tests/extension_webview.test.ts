import { generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import type * as vscode from "vscode";
import manifest from "../package.json";
import { toDiagnosticEntries } from "../src/diagnostics.js";
import { createExtensionController } from "../src/extension.js";
import type { VsCodeLike } from "../src/extension.js";
import { parseSarifDocuments } from "../src/parser.js";
import type { Severity } from "../src/types.js";
import { renderWebviewHtml } from "../src/webview.js";
import type { TriageState } from "../src/webview.js";

const runnerPath = "/home/runner/work/demo/demo/src/app.ts";
const tempDirectories: string[] = [];

afterEach(() => {
  vi.unstubAllEnvs();
  for (const directory of tempDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function location(startLine: number, endLine = startLine, uri = runnerPath) {
  return { physicalLocation: { artifactLocation: { uri }, region: { startLine, endLine } } };
}

function fixture() {
  const root = mkdtempSync(path.join(process.cwd(), ".sarif-extension-test-"));
  tempDirectories.push(root);
  const app = path.join(root, "src/app.ts");
  mkdirSync(path.dirname(app));
  writeFileSync(app, Array.from({ length: 40 }, (_, index) => "// source line " + (index + 1)).join("\n"));
  const validationRule = {
    id: "validate-input",
    help: { text: "Validate input against a known schema." },
    properties: { cwe: ["CWE-20"] },
  };
  const existing = {
    ruleId: validationRule.id, level: "error", message: { text: "Input must be validated." },
    locations: [location(20, 22)],
    codeFlows: [{ threadFlows: [{ locations: [
      { location: { ...location(18), message: { text: "Read input." } } },
      { location: { ...location(20), message: { text: "Validate input." } } },
    ] }] }],
  };
  const suppressed = {
    ruleId: "ignored", message: { text: "Suppressed finding" }, locations: [location(6)],
    suppressions: [{ status: "accepted" }],
  };
  const missing = {
    ruleId: "missing", message: { text: "Source file absent" }, locations: [location(3, 3, "missing.ts")],
  };
  const fixed = { ruleId: "resolved-check", level: "note", message: { text: "Fixed finding" }, locations: [location(30)] };
  const kev = {
    ruleId: "CVE-2021-44228", message: { text: "Update the affected dependency." },
    locations: [location(12)], properties: { "security-severity": "9.8" },
  };
  const run = (name: string, results: object[], rules: object[] = []) => ({ tool: { driver: { name, rules } }, results });
  function sarif(filename: string, runs: object[]) {
    const file = path.join(root, filename);
    writeFileSync(file, JSON.stringify({ version: "2.1.0", runs }));
    return file;
  }
  return {
    root, app,
    semgrep: sarif("semgrep.sarif", [run("Semgrep", [existing, suppressed, missing], [validationRule])]),
    trivy: sarif("trivy.sarif", [run("Trivy", [kev])]),
    baseline: sarif("baseline.sarif", [run("Semgrep", [existing, fixed, suppressed, missing], [validationRule])]),
    empty: sarif("empty.sarif", []),
  };
}

function uri(fsPath: string): vscode.Uri {
  return { fsPath, scheme: "file" } as vscode.Uri;
}

class MockRange {
  start: { line: number; character: number };
  end: { line: number; character: number };

  constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number) {
    this.start = { line: startLine, character: startCharacter };
    this.end = { line: endLine, character: endCharacter };
  }
}

class MockDiagnostic {
  constructor(public range: vscode.Range, public message: string, public severity: vscode.DiagnosticSeverity = 0) {}
}

function mockEvent<T>() {
  const listeners = new Set<(value: T) => unknown>();
  return {
    listen(listener: (value: T) => unknown) {
      listeners.add(listener);
      return { dispose: () => { listeners.delete(listener); } };
    },
    async fire(value: T) {
      for (const listener of listeners) await listener(value);
    },
  };
}

function mockHost(root: string) {
  const handlers = new Map<string, () => unknown>();
  const panels: (ReturnType<VsCodeLike["window"]["createWebviewPanel"]> & {
    receive: (message: unknown) => Promise<void>;
  })[] = [];
  const markers = new Map<string, readonly vscode.Diagnostic[]>();
  const settings = new Map<string, unknown>();
  const dialogs = { open: [] as string[][], save: undefined as string | undefined, input: undefined as string | undefined };
  const collection = {
    set: vi.fn((entries: ReadonlyArray<[vscode.Uri, readonly vscode.Diagnostic[]]>) => {
      for (const [file, diagnostics] of entries) markers.set(file.fsPath, diagnostics);
    }),
    clear: vi.fn(() => markers.clear()),
    dispose: vi.fn(() => markers.clear()),
  };

  function get<T>(key: string): T | undefined;
  function get<T>(key: string, fallback: T): T;
  function get<T>(key: string, fallback?: T): T | undefined {
    return settings.has(key) ? settings.get(key) as T : fallback;
  }

  const update = vi.fn(async (key: string, value: unknown, _target?: unknown) => { settings.set(key, value); });
  const clipboard = vi.fn(async (_text: string) => {});
  const showErrorMessage = vi.fn(async (_message: string) => undefined);
  const showTextDocument = vi.fn(async (_file: vscode.Uri, _options: vscode.TextDocumentShowOptions) => undefined);
  const api: VsCodeLike = {
    Uri: { file: uri },
    Range: MockRange as unknown as typeof vscode.Range,
    Diagnostic: MockDiagnostic,
    ViewColumn: { One: 1 },
    ConfigurationTarget: { Global: 1 },
    commands: {
      registerCommand(name, handler) {
        handlers.set(name, handler);
        return { dispose: () => { handlers.delete(name); } };
      },
    },
    languages: { createDiagnosticCollection: () => collection },
    window: {
      showOpenDialog: vi.fn(async () => dialogs.open.shift()?.map(uri)),
      showInputBox: vi.fn(async () => dialogs.input),
      showSaveDialog: vi.fn(async () => dialogs.save ? uri(dialogs.save) : undefined),
      showInformationMessage: async () => undefined,
      showErrorMessage,
      showTextDocument,
      showQuickPick: async (items) => items[0],
      createWebviewPanel: vi.fn((_viewType, _title, _column, _options) => {
        const messages = mockEvent<unknown>();
        const closed = mockEvent<void>();
        const panel = {
          webview: { html: "", onDidReceiveMessage: messages.listen },
          reveal: vi.fn(),
          onDidDispose: closed.listen,
          dispose: vi.fn(() => { void closed.fire(); }),
          receive: messages.fire,
        };
        panels.push(panel);
        return panel;
      }),
    },
    workspace: {
      workspaceFolders: [{ uri: uri(root), name: "demo", index: 0 }],
      getConfiguration: () => ({ get, update }),
      fs: {
        writeFile: async (file, bytes) => { writeFileSync(file.fsPath, bytes); },
      },
    },
    env: { clipboard: { writeText: clipboard } },
  };
  const context = { subscriptions: [] as vscode.Disposable[] };
  const controller = createExtensionController(api, context);
  return {
    api, handlers, panels, markers, collection, dialogs, clipboard, showErrorMessage, showTextDocument, settings, update,
    controller, context,
    async command(name: string) {
      const handler = handlers.get("sarifTriage." + name);
      if (!handler) throw new Error("Missing command " + name);
      await handler();
    },
  };
}

function webviewScript(html: string): string {
  const script = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(html)?.[1];
  if (!script) throw new Error("Missing Webview script");
  return script;
}

function readState(html: string): TriageState {
  const json = /const initialState = (.*);/.exec(webviewScript(html))?.[1];
  if (!json) throw new Error("Missing Webview state");
  return JSON.parse(json) as TriageState;
}

class Element {
  textContent = "";
  value = "";
  checked = false;
  children: Element[] = [];
  events = new Map<string, () => void>();

  constructor(public tag: string) {}

  append(...children: Element[]) { this.children.push(...children); }
  replaceChildren(...children: Element[]) { this.children = children; }
  addEventListener(event: string, listener: () => void) { this.events.set(event, listener); }
  setAttribute() {}

  dispatch(event: string) {
    const listener = this.events.get(event);
    if (!listener) throw new Error("Missing listener " + event);
    listener();
  }

  get text(): string {
    return [this.textContent, ...this.children.map((child) => child.text)].join(" ");
  }

  find(tag: string, label: string): Element | undefined {
    if (this.tag === tag && this.textContent === label) return this;
    for (const child of this.children) {
      const match = child.find(tag, label);
      if (match) return match;
    }
  }
}

function runWebview(html: string, initialViewState?: unknown) {
  const controls = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [id, new Element("control")]));
  const messages: unknown[] = [];
  let viewState = initialViewState;
  runInNewContext(webviewScript(html), {
    document: {
      currentScript: { nonce: /<script nonce="([^"]+)">/.exec(html)?.[1] },
      getElementById: (id: string) => controls.get(id),
      createElement: (tag: string) => new Element(tag),
      createDocumentFragment: () => new Element("fragment"),
    },
    acquireVsCodeApi: () => ({
      postMessage: (message: unknown) => messages.push(message),
      getState: () => viewState,
      setState: (state: unknown) => { viewState = state; },
    }),
  });
  return {
    messages,
    get viewState() { return viewState; },
    control(id: string) {
      const control = controls.get(id);
      if (!control) throw new Error("Missing Webview element " + id);
      return control;
    },
  };
}

describe("SARIF Webview", () => {
  it("uses a strict nonce CSP and serializes SARIF text safely", async () => {
    const files = fixture();
    const host = mockHost(files.root);
    host.dialogs.open.push([files.semgrep, files.trivy]);
    await host.command("openFile");
    const state = readState(host.panels[0]!.webview.html);
    const message = "</script><img src=x onerror=alert(1)>";
    state.findings[0]!.message = message;
    const html = renderWebviewHtml("test-nonce", state);

    expect(html).toContain("default-src 'none'; style-src 'nonce-test-nonce'; script-src 'nonce-test-nonce';");
    expect(html).toContain('<style nonce="test-nonce">');
    expect(html).toContain('<script nonce="test-nonce">');
    expect(html).not.toMatch(/https?:\/\/|<link\b|<script[^>]+\bsrc=|unsafe-inline|unsafe-eval/);
    expect(html).not.toContain(message);
    expect(html).toContain("\\u003c/script>\\u003cimg");
    expect(readState(html).findings[0]?.message).toBe(message);

    const studio = runWebview(html);
    const table = studio.control("findings");
    expect(table.find("span", "CISA KEV")).toBeDefined();
    expect(table.find("summary", "Code flow (2 steps)")).toBeDefined();
    expect(table.find("li", "src/app.ts:18 — Read input.")).toBeDefined();
    expect(table.find("div", message)).toBeDefined();
    table.find("button", "Copy AI Fix Prompt")!.dispatch("click");
    table.find("button", "Open File")!.dispatch("click");
    expect(studio.messages).toEqual([
      { type: "copyAiFixPrompt", fingerprint: state.findings[0]?.fingerprint },
      { type: "openLocation", fingerprint: state.findings[0]?.fingerprint },
    ]);

    studio.control("severity").value = "CRITICAL";
    studio.control("severity").dispatch("change");
    expect(table.text).toContain("CVE-2021-44228");
    expect(table.text).not.toContain("validate-input");
    studio.control("severity").value = "";
    studio.control("tool").value = "Semgrep";
    studio.control("tool").dispatch("change");
    expect(table.text).not.toContain("CVE-2021-44228");
    studio.control("tool").value = "";
    studio.control("kev-only").checked = true;
    studio.control("kev-only").dispatch("change");
    expect(table.text).not.toContain("validate-input");
    studio.control("kev-only").checked = false;
    studio.control("suppressed").checked = true;
    studio.control("suppressed").dispatch("change");
    expect(table.text).toContain("Suppressed finding");
    studio.control("search").value = "CWE-20";
    studio.control("search").dispatch("input");
    expect(table.text).toContain("validate-input");
    expect(table.text).not.toContain("Suppressed finding");
    const restored = runWebview(html, studio.viewState);
    expect(restored.control("search").value).toBe("CWE-20");
    expect(restored.control("findings").text).toBe(table.text);
    const refreshed = runWebview(renderWebviewHtml("fresh-nonce", state), studio.viewState);
    expect(refreshed.control("search").value).toBe("");
    host.controller.dispose();
  });
});

describe("SARIF extension controller", () => {
  it("maps all severity levels and groups diagnostics using a configured root", () => {
    const files = fixture();
    const { findings: [template] } = parseSarifDocuments([readFileSync(files.trivy, "utf8")]);
    const severities: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    const entries = toDiagnosticEntries(severities.map((severity) => ({
      ...template!,
      severity,
      rawUri: "/custom-agent/job/src/app.ts",
      normPath: "unmapped.ts",
    })), { workspaceRoot: files.root, customRootPaths: ["/custom-agent/job"] });

    expect([...entries.keys()]).toEqual([files.app]);
    expect(entries.get(files.app)?.map(({ severity }) => severity)).toEqual([0, 0, 1, 2, 2]);
  });

  it("registers exactly the contributed commands and disposes its resources", () => {
    const host = mockHost(process.cwd());
    expect([...host.handlers.keys()].sort()).toEqual(manifest.contributes.commands.map(({ command }) => command).sort());
    expect(host.handlers.size).toBe(5);
    expect(host.context.subscriptions).toEqual([host.controller]);
    host.controller.dispose();
    expect(host.handlers.size).toBe(0);
    expect(host.collection.dispose).toHaveBeenCalledOnce();
  });

  it("parses multiple SARIF files in a worker and replaces mapped diagnostics", async () => {
    const files = fixture();
    const host = mockHost(files.root);
    host.dialogs.open.push([files.semgrep, files.trivy]);
    await host.command("openFile");

    expect(host.api.window.showOpenDialog).toHaveBeenCalledWith(expect.objectContaining({ canSelectMany: true }));
    expect(host.showErrorMessage).not.toHaveBeenCalled();
    expect([...host.markers.keys()]).toEqual([files.app]);
    expect(host.markers.get(files.app)).toMatchObject([
      {
        code: "validate-input", source: "SARIF Triage (Semgrep)", severity: 0,
        range: { start: { line: 19, character: 0 }, end: { line: 21 } },
      },
      { code: "CVE-2021-44228", source: "SARIF Triage (Trivy)", severity: 0, range: { start: { line: 11 } } },
    ]);
    const panel = host.panels[0]!;
    expect(host.api.window.createWebviewPanel).toHaveBeenCalledWith(
      "sarifTriage", "SARIF Triage Studio", 1, { enableScripts: true, localResourceRoots: [] },
    );
    expect(readState(panel.webview.html).findings).toHaveLength(4);

    host.dialogs.open.push([files.empty]);
    await host.command("openFile");
    expect(host.markers.size).toBe(0);
    expect(host.panels).toHaveLength(1);
    expect(panel.reveal).toHaveBeenCalledOnce();
    expect(readState(panel.webview.html).findings).toEqual([]);
    host.controller.dispose();
    expect(panel.dispose).toHaveBeenCalledOnce();
  });

  it("opens mapped source and copies a rule- and CWE-specific prompt with 21 lines of source", async () => {
    const files = fixture();
    const host = mockHost(files.root);
    host.dialogs.open.push([files.semgrep, files.trivy]);
    await host.command("openFile");

    const panel = host.panels[0]!;
    const fingerprint = readState(panel.webview.html).findings[0]?.fingerprint;
    await panel.receive({ type: "openLocation", fingerprint });
    expect(host.showTextDocument).toHaveBeenCalledWith(uri(files.app), {
      selection: { start: { line: 19, character: 0 }, end: { line: 19, character: 0 } },
    });

    await host.command("copyAiFixPrompt");
    await panel.receive({ type: "copyAiFixPrompt", fingerprint });
    expect(host.clipboard).toHaveBeenCalledTimes(2);
    const prompt = host.clipboard.mock.calls[0]?.[0];
    const webviewPrompt = host.clipboard.mock.calls[1]?.[0];
    expect(webviewPrompt).toBe(prompt);
    expect(prompt).toContain("Rule ID: validate-input");
    expect(prompt).toContain("CWE-20");
    expect(prompt).toContain("Validate input against a known schema.");
    expect(prompt).toContain("Source context (lines 10-30)");
    const snippet = prompt!.split("\n").filter((line) => /^(?: {4}|>>> )\d+ \| /.test(line));
    expect(snippet).toHaveLength(21);
    expect(snippet[0]).toBe("    10 | // source line 10");
    expect(snippet[10]).toBe(">>> 20 | // source line 20");
    expect(snippet[20]).toBe("    30 | // source line 30");
    host.controller.dispose();
  });

  it("compares baseline groups and inspects a fixed finding", async () => {
    const files = fixture();
    const host = mockHost(files.root);
    host.dialogs.open.push([files.semgrep, files.trivy], [files.baseline]);
    await host.command("openFile");
    await host.command("compareBaseline");

    const panel = host.panels[0]!;
    const { comparison } = readState(panel.webview.html);
    expect(comparison?.newFindings.map(({ ruleId }) => ruleId)).toEqual(["CVE-2021-44228"]);
    expect(comparison?.fixedFindings.map(({ ruleId }) => ruleId)).toEqual(["resolved-check"]);
    expect(comparison?.unchangedFindings.map(({ ruleId }) => ruleId)).toEqual(["validate-input", "ignored", "missing"]);
    expect(host.collection.set).toHaveBeenCalledOnce();

    const studio = runWebview(panel.webview.html);
    const table = studio.control("findings");
    studio.control("tab-new").dispatch("click");
    expect(table.text).toContain("CVE-2021-44228");
    expect(table.text).not.toContain("validate-input");
    studio.control("tab-unchanged").dispatch("click");
    expect(table.text).toContain("validate-input");
    expect(table.text).not.toContain("CVE-2021-44228");
    studio.control("tab-fixed").dispatch("click");
    expect(table.text).toContain("resolved-check");
    table.find("button", "Copy AI Fix Prompt")!.dispatch("click");
    for (const message of studio.messages) await panel.receive(message);
    expect(host.clipboard).toHaveBeenCalledWith(expect.stringContaining("Rule ID: resolved-check"));
    host.controller.dispose();
  });

  it("validates and stores a Pro key, then exports the filtered view in all formats", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const { x } = publicKey.export({ format: "jwk" });
    vi.stubEnv("SARIF_TRIAGE_PRO_PUBLIC_KEY", x!);
    const payload = Buffer.from(JSON.stringify({ email: "tester@example.test", tier: "pro", issued_at: "2026-01-01" }));
    const signature = sign(null, payload, privateKey).toString("base64url");
    const license = payload.toString("base64url") + "." + signature;
    const files = fixture();
    const host = mockHost(files.root);
    host.dialogs.open.push([files.semgrep, files.trivy]);
    await host.command("openFile");

    await host.command("exportReport");
    expect(host.showErrorMessage).toHaveBeenLastCalledWith(expect.stringContaining("A Pro license is required"));
    expect(host.api.window.showSaveDialog).not.toHaveBeenCalled();
    const tampered = Buffer.from(payload.toString().replace("tester@", "other@"));
    host.dialogs.input = tampered.toString("base64url") + "." + signature;
    await host.command("activatePro");
    expect(host.showErrorMessage).toHaveBeenLastCalledWith(expect.stringContaining("Invalid Pro license"));
    expect(host.update).not.toHaveBeenCalled();

    host.dialogs.input = " " + license + " ";
    await host.command("activatePro");
    expect(host.api.window.showInputBox).toHaveBeenCalledWith(expect.objectContaining({ password: true }));
    expect(host.update).toHaveBeenCalledWith("proLicenseKey", license, 1);
    expect(host.settings.get("proLicenseKey")).toBe(license);

    const panel = host.panels[0]!;
    const studio = runWebview(panel.webview.html);
    studio.control("kev-only").checked = true;
    studio.control("kev-only").dispatch("change");
    await panel.receive(studio.messages.shift());

    for (const [format, extension, marker] of [
      ["html", "html", "<!doctype html>"],
      ["markdown", "md", "# SARIF Triage Report"],
      ["csv", "csv", "fingerprint,severity,tools"],
    ] as const) {
      host.dialogs.save = path.join(files.root, "report." + extension);
      if (format === "html") {
        await host.command("exportReport");
      } else {
        studio.control("export-format").value = format;
        studio.control("export-button").dispatch("click");
        expect(studio.messages[0]).toEqual({ type: "exportReport", format });
        await panel.receive(studio.messages.shift());
      }
      const output = readFileSync(host.dialogs.save, "utf8");
      expect(output).toContain(marker);
      expect(output).toContain("CVE-2021-44228");
      expect(output).not.toContain("validate-input");
      expect(output).not.toContain("Suppressed finding");
    }
    host.controller.dispose();
  });
});
