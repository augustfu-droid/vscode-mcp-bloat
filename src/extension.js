'use strict';

const crypto = require('node:crypto');
const vscode = require('vscode');
const {
  isMcpConfigFileName,
  parseMcpJsonText,
  auditServerConfig,
  discoverMcpConfigs,
  gradeBloat,
  estimate20TurnCost,
  probeStdioServer,
} = require('./core/auditor');

let diagnosticCollection;
let statusBarItem;
let dashboardPanel;
let lastProbeResults = [];

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getWorkspaceRoots() {
  const folders = vscode.workspace.workspaceFolders || [];
  return folders.map((f) => f.uri.fsPath);
}

function runStaticScan() {
  return discoverMcpConfigs(getWorkspaceRoots());
}

function updateDocumentDiagnostics(doc) {
  if (!doc || !diagnosticCollection) return;
  if (!isMcpConfigFileName(doc.uri.fsPath)) return;

  const { servers } = parseMcpJsonText(doc.getText(), doc.fileName);
  const diags = [];

  for (const server of servers) {
    const findings = auditServerConfig(server);
    for (const f of findings) {
      const lineIdx = Math.min(Math.max(0, f.line || 0), Math.max(0, doc.lineCount - 1));
      const range = doc.lineAt(lineIdx).range;
      const severity =
        f.severity === 'HIGH'
          ? vscode.DiagnosticSeverity.Error
          : f.severity === 'MEDIUM'
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Information;
      const diag = new vscode.Diagnostic(range, `[MCP Bloat · ${f.code}] ${f.message}`, severity);
      diag.source = 'MCP Bloat';
      diag.code = f.code;
      diags.push(diag);
    }
  }

  diagnosticCollection.set(doc.uri, diags);
}

function refreshStatusBar() {
  if (!statusBarItem) return;
  const scan = runStaticScan();
  const cfg = vscode.workspace.getConfiguration('mcpBloat');
  const warnCount = Number(cfg.get('warnServerCount', 6));
  const highCount = scan.findings.filter((f) => f.severity === 'HIGH').length;
  const totalTok = lastProbeResults.reduce((sum, r) => sum + (r.totalTokens || 0), 0);

  const tokPart = totalTok > 0 ? ` · ~${(totalTok / 1000).toFixed(1)}K tok` : '';
  const alertPart = highCount > 0 ? ` · ${highCount} high risk` : '';

  statusBarItem.text = `${highCount > 0 || scan.servers.length > warnCount ? '$(warning)' : '$(pulse)'} MCP: ${scan.servers.length} servers${tokPart}${alertPart}`;
  statusBarItem.tooltip =
    highCount > 0
      ? `MCP Bloat Auditor: ${highCount} HIGH security finding(s) across ${scan.servers.length} servers. Click to inspect.`
      : `MCP Bloat Auditor: ${scan.servers.length} MCP server(s) discovered locally. Click to open Context & Security Dashboard.`;

  if (highCount > 0) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
  } else if (scan.servers.length > warnCount) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
  } else {
    statusBarItem.backgroundColor = undefined;
  }
  statusBarItem.show();
}

function renderDashboardHtml(scan, probeResults, probing = false) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const probeByName = new Map(probeResults.map((p) => [p.name, p]));
  const totalTokens = probeResults.reduce((s, p) => s + (p.totalTokens || 0), 0);
  const pct200k = ((totalTokens / 200000) * 100).toFixed(1);
  const costs = estimate20TurnCost(totalTokens);
  const livePoisonFindings = [];
  for (const p of probeResults) {
    if (!p || !p.ok || !Array.isArray(p.tools)) continue;
    for (const t of p.tools) {
      for (const pf of t.poisonFindings || []) {
        livePoisonFindings.push({
          severity: pf.severity === 'CRITICAL' ? 'HIGH' : pf.severity,
          code: pf.code,
          message: `[${p.name} · ${t.name}] ${pf.message}`,
        });
      }
    }
  }
  const combinedFindings = [...scan.findings, ...livePoisonFindings];
  const highFindings = combinedFindings.filter((f) => f.severity === 'HIGH').length;

  const serverRows = scan.servers.length
    ? scan.servers
        .map((s) => {
          const p = probeByName.get(s.name);
          const tokens = p && p.ok ? p.totalTokens : null;
          const grade = tokens != null ? gradeBloat(tokens) : 'STATIC';
          const badgeClass =
            grade === 'RED' ? 'badge-red' : grade === 'YELLOW' ? 'badge-yellow' : grade === 'GREEN' ? 'badge-green' : 'badge-muted';
          const toolLabel = p ? (p.ok ? `${p.toolCount} tools · ${tokens.toLocaleString()} tok` : `Error: ${escapeHtml(p.error)}`) : 'Click "Run Live Probe"';
          const totalAlerts = s.findings.length + (p && p.poisonedToolCount ? p.poisonedToolCount : 0);
          return `<tr>
            <td><strong>${escapeHtml(s.name)}</strong><div class="sub">${escapeHtml(s.source)} · ${escapeHtml(s.transport)}</div></td>
            <td><span class="badge ${badgeClass}">${escapeHtml(grade)}</span></td>
            <td>${toolLabel}</td>
            <td>${totalAlerts ? `<span class="badge badge-red">${totalAlerts} alert(s)</span>` : '<span class="badge badge-green">Clean</span>'}</td>
          </tr>`;
        })
        .join('')
    : '<tr><td colspan="4" class="empty">No local MCP configs found yet (checked workspace .cursor/.vscode/mcp.json & global AI clients).</td></tr>';

  const findingItems = combinedFindings.length
    ? combinedFindings
        .map(
          (f) => `<li><span class="badge ${f.severity === 'HIGH' ? 'badge-red' : 'badge-yellow'}">${escapeHtml(f.severity)}</span> <code>${escapeHtml(f.code)}</code> — ${escapeHtml(f.message)}</li>`
        )
        .join('')
    : '<li class="ok">No hardcoded secrets, MCP03 tool-poisoning payloads, unpinned npx packages, or insecure HTTP MCP endpoints detected.</li>';

  const costRows =
    totalTokens > 0
      ? costs
          .map(
            (c) => `<tr><td>${escapeHtml(c.model)}</td><td>$${c.uncachedUsd.toFixed(4)}</td><td>$${c.cached90Usd.toFixed(4)}</td></tr>`
          )
          .join('')
      : '<tr><td colspan="3" class="empty">Run Live Probe to calculate exact 20-turn USD token overhead.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>MCP Bloat — Context &amp; Security Dashboard</title>
<style>
  body { font-family: var(--vscode-font-family, system-ui, sans-serif); color: var(--vscode-foreground); background: var(--vscode-editor-background); padding: 18px 22px; line-height: 1.5; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .subtitle { opacity: 0.78; margin: 0 0 16px; font-size: 13px; }
  .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }
  button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 7px 14px; border-radius: 5px; cursor: pointer; font-weight: 600; }
  button:hover { background: var(--vscode-button-hoverBackground); }
  button.secondary { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--vscode-editorWidget-background); border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.25)); border-radius: 8px; padding: 12px 14px; }
  .card .k { font-size: 11px; text-transform: uppercase; opacity: 0.72; }
  .card .v { font-size: 22px; font-weight: 700; margin-top: 4px; }
  h2 { font-size: 15px; margin: 20px 0 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid rgba(128,128,128,0.2); }
  .sub { font-size: 11px; opacity: 0.7; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge-green { background: rgba(16,185,129,0.18); color: #10b981; }
  .badge-yellow { background: rgba(245,158,11,0.2); color: #f59e0b; }
  .badge-red { background: rgba(239,68,68,0.2); color: #ef4444; }
  .badge-muted { background: rgba(148,163,184,0.2); color: #94a3b8; }
  ul { padding-left: 18px; margin: 6px 0; }
  li { margin-bottom: 6px; font-size: 13px; }
  .ok { color: #10b981; list-style: none; }
  .empty { opacity: 0.7; font-style: italic; }
  .footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid rgba(128,128,128,0.2); font-size: 12px; opacity: 0.8; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  a { color: var(--vscode-textLink-foreground); text-decoration: none; }
</style>
</head>
<body>
  <h1>MCP Bloat — Context Token &amp; Security Auditor</h1>
  <p class="subtitle">100% local · Zero telemetry · Zero raw secret echo. ${probing ? 'Running live stdio tools/list probe...' : ''}</p>

  <div class="actions">
    <button id="btnStatic">Refresh Static Audit</button>
    <button id="btnProbe">Run Live tools/list Probe</button>
    <button id="btnCli" class="secondary">Copy npx mcp-bloat</button>
  </div>

  <div class="cards">
    <div class="card"><div class="k">MCP Servers</div><div class="v">${scan.servers.length}</div></div>
    <div class="card"><div class="k">Probed Schema Tokens</div><div class="v">${totalTokens > 0 ? totalTokens.toLocaleString() : '—'}</div></div>
    <div class="card"><div class="k">200K Window Share</div><div class="v">${totalTokens > 0 ? `${pct200k}%` : '—'}</div></div>
    <div class="card"><div class="k">High Security Alerts</div><div class="v">${highFindings}</div></div>
  </div>

  <h2>Discovered MCP Servers</h2>
  <table>
    <thead><tr><th>Server</th><th>Grade</th><th>Schema Tokens</th><th>Security</th></tr></thead>
    <tbody>${serverRows}</tbody>
  </table>

  <h2>Security Findings</h2>
  <ul>${findingItems}</ul>

  <h2>Estimated 20-Turn Overhead (Tool Schemas Only)</h2>
  <table>
    <thead><tr><th>Model Tier</th><th>Uncached (20 turns)</th><th>90% Prompt-Cached</th></tr></thead>
    <tbody>${costRows}</tbody>
  </table>

  <div class="footer">
    <span>CLI &amp; MCP Server: <code>npx mcp-bloat</code></span>
    <span>By Kestrel DevTools · <a href="https://kestreldevtools.site/radar.html">Agent Usage Radar Pro</a> · <a href="https://kestreldevtools.site/">kestreldevtools.site</a></span>
  </div>

  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById('btnStatic').addEventListener('click', () => vscode.postMessage({ type: 'static' }));
    document.getElementById('btnProbe').addEventListener('click', () => vscode.postMessage({ type: 'probe' }));
    document.getElementById('btnCli').addEventListener('click', () => vscode.postMessage({ type: 'copyCli' }));
  </script>
</body>
</html>`;
}

async function runLiveProbeAll() {
  const scan = runStaticScan();
  const cfg = vscode.workspace.getConfiguration('mcpBloat');
  const timeoutMs = Number(cfg.get('probeTimeoutMs', 8000));
  if (dashboardPanel) {
    dashboardPanel.webview.html = renderDashboardHtml(scan, lastProbeResults, true);
  }
  const results = [];
  for (const server of scan.servers) {
    if (server.transport === 'stdio' && !server.disabled) {
      results.push(await probeStdioServer(server, timeoutMs));
    }
  }
  lastProbeResults = results;
  refreshStatusBar();
  if (dashboardPanel) {
    dashboardPanel.webview.html = renderDashboardHtml(scan, lastProbeResults, false);
  }
  return results;
}

function openDashboard() {
  const scan = runStaticScan();
  if (dashboardPanel) {
    dashboardPanel.reveal(vscode.ViewColumn.One);
    dashboardPanel.webview.html = renderDashboardHtml(scan, lastProbeResults, false);
    return;
  }

  dashboardPanel = vscode.window.createWebviewPanel(
    'mcpBloatDashboard',
    'MCP Bloat Auditor',
    vscode.ViewColumn.One,
    { enableScripts: true }
  );

  dashboardPanel.webview.html = renderDashboardHtml(scan, lastProbeResults, false);
  dashboardPanel.onDidDispose(() => {
    dashboardPanel = undefined;
  });

  dashboardPanel.webview.onDidReceiveMessage(async (msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'static') {
      const fresh = runStaticScan();
      refreshStatusBar();
      if (dashboardPanel) dashboardPanel.webview.html = renderDashboardHtml(fresh, lastProbeResults, false);
    } else if (msg.type === 'probe') {
      await runLiveProbeAll();
    } else if (msg.type === 'copyCli') {
      await vscode.env.clipboard.writeText('npx mcp-bloat');
      vscode.window.showInformationMessage('Copied "npx mcp-bloat" to clipboard.');
    }
  });
}

function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('mcp-bloat');
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'mcpBloat.openDashboard';

  context.subscriptions.push(
    diagnosticCollection,
    statusBarItem,
    vscode.commands.registerCommand('mcpBloat.openDashboard', openDashboard),
    vscode.commands.registerCommand('mcpBloat.auditActiveFile', () => {
      const ed = vscode.window.activeTextEditor;
      if (ed) {
        updateDocumentDiagnostics(ed.document);
        vscode.window.showInformationMessage('MCP Bloat: audited active MCP config file.');
      } else {
        openDashboard();
      }
    }),
    vscode.commands.registerCommand('mcpBloat.runLiveProbe', async () => {
      openDashboard();
      await runLiveProbeAll();
    }),
    vscode.commands.registerCommand('mcpBloat.copyCliCommand', async () => {
      await vscode.env.clipboard.writeText('npx mcp-bloat');
      vscode.window.showInformationMessage('Copied "npx mcp-bloat" to clipboard.');
    }),
    vscode.workspace.onDidOpenTextDocument(updateDocumentDiagnostics),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      updateDocumentDiagnostics(doc);
      refreshStatusBar();
    }),
    vscode.workspace.onDidChangeTextDocument((e) => updateDocumentDiagnostics(e.document))
  );

  for (const doc of vscode.workspace.textDocuments) {
    updateDocumentDiagnostics(doc);
  }
  refreshStatusBar();
}

function deactivate() {
  if (diagnosticCollection) diagnosticCollection.dispose();
  if (statusBarItem) statusBarItem.dispose();
}

module.exports = { activate, deactivate };
