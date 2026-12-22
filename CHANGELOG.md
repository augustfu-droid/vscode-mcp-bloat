# Changelog

## 1.1.0 (2026-12-22)
- Added OWASP MCP03:2025 live `tools/list` tool-poisoning & cross-tool shadowing scanner (`MCP03_HIDDEN_UNICODE`, `MCP03_PROMPT_OVERRIDE`, `MCP03_SECRET_EXFIL_DIRECTIVE`, `MCP03_CROSS_TOOL_SHADOWING`) surfaced directly in the IDE Context & Security Dashboard.
- Added canonical key-order-invariant SHA-256 tool schema & description hash calculation (`computeToolPinHash`) compatible with `npx mcp-bloat --pin-write` / `--pin-check` Rug-Pull drift baselines.

## 1.0.0 (2026-12-10)
- Initial release of **MCP Bloat — Context Token & Security Auditor** for Cursor, Windsurf, Antigravity, VSCodium, and VS Code.
- Real-time diagnostics on `*mcp*.json` / `mcp_config.json` / `claude_desktop_config.json` for plaintext secrets (zero raw values echoed), unpinned `npx` packages, shell metacharacters, and unencrypted remote `http://` endpoints.
- Live status bar server count & risk indicator.
- Interactive strict-CSP Dashboard Webview with on-demand static audit and live JSON-RPC 2.0 `tools/list` stdio token probing + 20-turn cost estimates.
