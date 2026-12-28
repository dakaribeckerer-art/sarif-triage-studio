# Changelog

## 0.1.0 — 2026-12-28

- Non-blocking SARIF 2.1.0 parser executed in a real Node.js `worker_threads` worker (`~247 ms` for 15 MiB SARIF with zero main-thread freeze).
- Smart CI path mapper (`uriBaseId`, `%SRCROOT%`, GitHub Actions/GitLab CI/custom `rootPaths`) with path-traversal clamping.
- `#8 SarifTrim`-compatible multi-SARIF deduplication, `Compare Baseline` (`New / Fixed / Unchanged`), code-flow extraction, suppression filters, and offline CISA KEV badges.
- Context-Rich AI Fix Prompt builder (`±10` lines + rule + CWE/KEV + code-flow) for Cursor / Claude Code.
- Strict nonce-CSP Webview Triage UI, VS Code `DiagnosticCollection` sync, 5 Command Palette commands, Pro static zero-JS HTML/Markdown/CSV exporters (offline Ed25519 license), and `.vsix` packaging.
