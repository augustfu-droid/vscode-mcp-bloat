# MCP Bloat — Context Token & Security Auditor

> **Find out how many tokens your MCP servers secretly burn before you even say "Hi".**  
> Zero runtime dependencies · 100% local · Zero telemetry · Works in Cursor, Windsurf, Antigravity, VSCodium & VS Code

Connecting 5–8 MCP servers to your AI coding editor injects every tool's JSON Schema from `tools/list` into your context window on **every single turn** — quietly eating **20,000–50,000 tokens** and accelerating context rot.

## Features

1. **Real-Time MCP Config Diagnostics**: Open `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp_config.json`, or `claude_desktop_config.json` to get instant inline warnings for:
   - Hardcoded plaintext secrets in `env` or CLI `args` (redacted — never echoes raw values or flags filesystem paths)
   - Unpinned `npx -y <package>` commands without `@version`
   - Unencrypted remote `http://` MCP endpoints
   - Shell metacharacters in CLI arguments
2. **Status Bar Server & Risk Meter**: Always shows how many MCP servers are configured across workspace & global AI clients (`Cursor`, `Claude`, `Codex`, `Windsurf`, `Antigravity`, `VS Code`), highlighting warnings automatically.
3. **Interactive Context Bloat & OWASP MCP03 Security Dashboard**: Run a fast **Static Audit** or an on-demand **Live stdio `tools/list` Token & Security Probe** right inside your IDE to see:
   - Exact UTF-8 schema bytes & offline estimated tokens (`bytes / 4`, zero API keys) per MCP server (`GREEN` / `YELLOW` / `RED` bloat grade)
   - **OWASP MCP03 Tool Poisoning & Rug-Pull Pin Hashes**: Detects invisible Unicode/Tag backdoors, stealth `<IMPORTANT>` / `[SYSTEM]` override directives, `.env`/`~/.ssh` exfiltration instructions, cross-tool shadowing in live `tools/list` schemas, plus deterministic key-order-invariant SHA-256 tool hashes (compatible with `npx mcp-bloat --pin-check`)
   - Estimated **20-turn session cost** (uncached vs. 90% prompt-cached across Claude Sonnet, GPT-5 & Gemini Flash)
   - Actionable diet plan showing context recovered by disabling top offenders

## Privacy & Security

- **100% Local**: Zero telemetry, zero analytics, zero cloud uploads.
- **Zero-PII**: Never echoes raw secret values in diagnostics or dashboard views.
- **No Auto-Spawning**: Live `tools/list` handshakes only run when you explicitly click **Run Live Probe**.

## Companion Tools by Kestrel DevTools

- **CLI & Stdio MCP Server**: `npx mcp-bloat` ([GitHub](https://github.com/augustfu-droid/mcp-bloat) · [npm](https://www.npmjs.com/package/mcp-bloat))
- **Agent Usage Radar (Official MCP Registry)**: Audit local token & AIGC credit spend across 38+ AI tools (`npx agent-usage-radar ui` · [kestreldevtools.site/radar.html](https://kestreldevtools.site/radar.html))
- **RulesLint (Official MCP Registry)**: Catch invisible Unicode backdoors & conflicts in `CLAUDE.md`, `AGENTS.md` & `.cursorrules` ([Open VSX](https://open-vsx.org/extension/kestrel-devtools/rules-lint-vscode) · [kestreldevtools.site/rules.html](https://kestreldevtools.site/rules.html))
- **TokenGuard**: Live token budgeter & repo context packer ([Open VSX](https://open-vsx.org/extension/kestrel-devtools/tokenguard-vscode) · [2026 Token Calc](https://kestreldevtools.site/calc.html))
- **CiteTruth**: Free zero-install AI citation & BibTeX verifier ([kestreldevtools.site/cite.html](https://kestreldevtools.site/cite.html))
