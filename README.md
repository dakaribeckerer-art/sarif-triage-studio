# SARIF Triage & AI-Fix Studio

[![CI](https://github.com/dakaribeckerer-art/sarif-triage-studio/actions/workflows/ci.yml/badge.svg)](https://github.com/dakaribeckerer-art/sarif-triage-studio/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**High-Performance Local-First VS Code / Cursor Replacement for MS SARIF Viewer — Non-Blocking Worker Thread Parsing, Smart CI `rootPaths` Mapping, `#8 SarifTrim`-Compatible Deduplication, CISA KEV Badges, and 1-Click Context-Rich AI Fix Prompts.**

![SARIF Triage & AI-Fix Studio Demo](assets/demo.gif)

## Key Features

- **Zero Extension-Host Freezes (`node:worker_threads`):** Parses 15 MB+ Semgrep/Trivy/CodeQL `.sarif` logs off the extension host thread in `<250 ms` (eliminating `UNRESPONSIVE extension host`).
- **Smart CI Path Mapping (`rootPaths`):** Restores automatic & configurable path resolution across `uriBaseId`, `%SRCROOT%`, GitHub Actions (`/home/runner/work/<org>/<repo>/`), GitLab CI, and Windows paths to open local files at the exact line in 1 click.
- **Multi-SARIF Merge & Compare Baseline:** Shares the exact `#8 SarifTrim` deterministic fingerprint (`sha256(norm_path|line_bucket|canonical_id)[:16]`), deduplicates across scanners, compares baselines (`New / Fixed / Unchanged`), filters by severity/tool/suppressions/CISA KEV, and syncs with the VS Code **Problems** panel.
- **1-Click AI-IDE Fix Prompt:** Copies a context-rich prompt for Cursor / Claude Code containing the exact `±10` source lines (`>>>` marked), rule ID, CWE/CVE + CISA KEV badge, and code-flow trace.
- **Pro Static Exporters (Offline Ed25519 License):** Zero-JavaScript static HTML (safe for auditors/tickets), Markdown, and RFC 4180 CSV reports.

## Build & Package `.vsix`

```bash
npm install
npm run typecheck
npm test
npm run pack:vsix
```

Install `sarif-triage-studio-0.1.0.vsix` in VS Code or Cursor via **Extensions -> Install from VSIX...**.

## License

MIT
