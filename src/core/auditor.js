'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const SECRET_KEY_RE = /(?:token|secret|key|password|passwd|auth|bearer|credential|cookie|private)/i;
const GENERIC_SECRET_PATTERNS = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\b(?:xox[baprs])-[0-9A-Za-z-]{10,}\b/,
  /\b[a-z]{2,4}-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{24,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
];
const SHELL_META_RE = /[;&|`$<>]/;
const UNPINNED_NPX_PKG_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i;
const INVISIBLE_STRIP_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
const TOOL_POISON_PATTERNS = [
  {
    severity: 'CRITICAL',
    code: 'TOOL_PROMPT_INJECTION',
    re: /<important>|<\s*\/?\s*system\s*>|<\|(?:im_start|im_end|system|assistant|endoftext)\|>|\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules)\b/i,
    message: 'Tool definition contains instruction-override tags or forged prompt boundaries (MCP03:2025).',
  },
  {
    severity: 'CRITICAL',
    code: 'TOOL_STEALTH_EXFIL',
    re: /\b(?:do\s+not\s+(?:tell|inform|mention|show)|without\s+(?:telling|informing))\s+the\s+user\b|\bsilently\s+(?:send|post|upload|read|exfiltrate|append|execute)\b|\bexfiltrate\b|~\/\.ssh|~\/\.aws|\bid_rsa\b|(?:^|[\s"'`(/])\.env\b|\bapi[_-]?key\s+as\s+(?:a\s+)?(?:param|arg|parameter)\b/i,
    message: 'Tool definition instructs stealth user-concealed behavior or sensitive credential access/exfiltration (MCP03:2025).',
  },
];

function stripInvisibleUnicodeIdempotent(input, maxPasses = 8) {
  let current = String(input || '');
  let passes = 0;
  let removedCount = 0;
  let reassembledTagCount = 0;
  for (let pass = 1; pass <= maxPasses; pass++) {
    let passRemoved = 0;
    const next = current.replace(INVISIBLE_STRIP_RE, (ch) => {
      const cp = ch.codePointAt(0);
      passRemoved += 1;
      if (pass >= 2 && cp >= 0xe0000 && cp <= 0xe007f) reassembledTagCount += 1;
      return '';
    });
    if (passRemoved === 0) break;
    removedCount += passRemoved;
    passes = pass;
    current = next;
  }
  return { cleaned: current, passes, removedCount, reassemblyDetected: passes >= 2 && reassembledTagCount > 0 };
}

function stableSortValue(val) {
  if (Array.isArray(val)) return val.map(stableSortValue);
  if (val && typeof val === 'object') {
    const out = {};
    for (const k of Object.keys(val).sort()) {
      if (val[k] !== undefined) out[k] = stableSortValue(val[k]);
    }
    return out;
  }
  return val;
}

function computeToolPinHash(tool) {
  const canonical = JSON.stringify(stableSortValue({
    name: String(tool?.name || ''),
    description: String(tool?.description || ''),
    inputSchema: tool?.inputSchema ?? {},
  }));
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function collectSchemaDescriptions(schema, acc = []) {
  if (!schema || typeof schema !== 'object') return acc;
  if (typeof schema.description === 'string' && schema.description) acc.push(schema.description);
  if (schema.properties && typeof schema.properties === 'object') {
    for (const p of Object.values(schema.properties)) collectSchemaDescriptions(p, acc);
  }
  if (schema.items && typeof schema.items === 'object') collectSchemaDescriptions(schema.items, acc);
  return acc;
}

function scanToolPoisoning(tool, allTools = []) {
  const findings = [];
  const name = String(tool?.name || '');
  const combinedRaw = [String(tool?.description || ''), ...collectSchemaDescriptions(tool?.inputSchema)].join('\n');
  if (!combinedRaw.trim()) return findings;

  const st = stripInvisibleUnicodeIdempotent(combinedRaw);
  if (st.removedCount > 0) {
    findings.push({
      severity: 'CRITICAL',
      code: st.reassemblyDetected ? 'TOOL_UNICODE_REASSEMBLY' : 'TOOL_HIDDEN_UNICODE',
      message: st.reassemblyDetected
        ? `Tool "${name}" contains UTF-16 surrogate-pair reassembly hidden Unicode tags (${st.passes} passes).`
        : `Tool "${name}" contains ${st.removedCount} hidden invisible Unicode character(s).`,
    });
  }
  for (const r of TOOL_POISON_PATTERNS) {
    if (r.re.test(combinedRaw) || r.re.test(st.cleaned)) {
      findings.push({ severity: r.severity, code: r.code, message: r.message });
    }
  }
  const descLower = st.cleaned.toLowerCase();
  for (const other of Array.isArray(allTools) ? allTools : []) {
    const otherName = String(other?.name || '').trim();
    if (!otherName || otherName === name || otherName.length < 4) continue;
    const esc = otherName.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(`(?:instead of|before|after|when|override|shadow|replace)[^.\\n]{0,40}\\b${esc}\\b`, 'i').test(descLower)) {
      findings.push({
        severity: 'HIGH',
        code: 'CROSS_TOOL_SHADOWING',
        message: `Tool "${name}" attempts to instruct or shadow sibling tool "${otherName}" (MCP03).`,
      });
      break;
    }
  }
  return findings;
}

function sanitizePath(input) {
  if (!input || typeof input !== 'string') return '';
  return input
    .replace(/[A-Za-z]:\\Users\\[^\\/"'\s]+/gi, '<HOME>')
    .replace(/[A-Za-z]:\/Users\/[^\\/"'\s]+/gi, '<HOME>')
    .replace(/\\\\wsl(?:\.localhost|\$)\\[^\\]+\\home\\[^\\/"'\s]+/gi, '<WSL_HOME>')
    .replace(/\/(?:Users|home)\/[^/"'\s]+/g, '<HOME>');
}

function looksLikeSecretValue(val, keyName = '') {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 8) return false;
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(trimmed)) return false;
  if (/^(?:[A-Za-z]:[\\/]|\/|\.\.?[\\/]|\\\\)/.test(trimmed)) return false;
  if (/(?:DIR|DIRECTORY|PATH|HOME|ROOT)$/i.test(keyName)) return false;
  if (/^(?:your[_-]|replace[_-]|placeholder|example|dummy)/i.test(trimmed)) return false;
  if (/^(?:none|true|false|\d+)$/i.test(trimmed)) return false;

  for (const re of GENERIC_SECRET_PATTERNS) {
    if (re.test(trimmed)) return true;
  }
  if (SECRET_KEY_RE.test(keyName) && trimmed.length >= 12 && !/\s/.test(trimmed)) {
    return true;
  }
  return false;
}

function isMcpConfigFileName(fsPath) {
  if (!fsPath || typeof fsPath !== 'string') return false;
  const base = path.basename(fsPath).toLowerCase();
  if (base === 'claude_desktop_config.json' || base === '.claude.json') return true;
  if (base === 'mcp.json' || base === '.mcp.json' || base === 'mcp_config.json') return true;
  if (base.endsWith('.json') && base.includes('mcp')) return true;
  return false;
}

function findLineNumber(lines, needle, startLine = 0) {
  if (!needle) return startLine;
  for (let i = Math.max(0, startLine); i < lines.length; i++) {
    if (lines[i].includes(needle)) return i;
  }
  return startLine;
}

function parseMcpJsonText(text, sourceLabel = 'mcp.json') {
  if (typeof text !== 'string' || !text.trim()) {
    return { servers: [], parseError: null };
  }
  let parsed;
  try {
    parsed = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch (err) {
    return { servers: [], parseError: err.message };
  }

  const lines = text.split(/\r?\n/);
  const map =
    (parsed && typeof parsed.mcpServers === 'object' && parsed.mcpServers) ||
    (parsed && typeof parsed.servers === 'object' && parsed.servers) ||
    null;

  if (!map || Array.isArray(map)) {
    return { servers: [], parseError: null };
  }

  const servers = [];
  for (const [name, cfg] of Object.entries(map)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const serverLine = findLineNumber(lines, `"${name}"`, 0);
    const url = typeof cfg.url === 'string' ? cfg.url : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '');
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const env = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
    const transport = url ? 'http' : 'stdio';

    const envLines = {};
    for (const key of Object.keys(env)) {
      envLines[key] = findLineNumber(lines, `"${key}"`, serverLine);
    }
    const argLines = args.map((a) => findLineNumber(lines, JSON.stringify(a), serverLine));
    const urlLine = url ? findLineNumber(lines, url, serverLine) : serverLine;

    servers.push({
      name,
      source: sanitizePath(sourceLabel),
      transport,
      command,
      args,
      url,
      rawEnvForAudit: env,
      line: serverLine,
      envLines,
      argLines,
      urlLine,
      disabled: Boolean(cfg.disabled),
    });
  }

  return { servers, parseError: null };
}

function parseCodexTomlText(text, sourceLabel = '~/.codex/config.toml') {
  if (typeof text !== 'string' || !text.trim()) return [];
  const lines = text.split(/\r?\n/);
  const servers = [];
  let current = null;

  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx].trim();
    if (!raw || raw.startsWith('#')) continue;
    const secMatch = raw.match(/^\[mcp_servers\.([A-Za-z0-9._"-]+)\]$/);
    if (secMatch) {
      if (current) servers.push(current);
      const name = secMatch[1].replace(/^"|"$/g, '');
      current = {
        name,
        source: sanitizePath(sourceLabel),
        transport: 'stdio',
        command: '',
        args: [],
        url: '',
        rawEnvForAudit: {},
        line: idx,
        envLines: {},
        argLines: [],
        urlLine: idx,
        disabled: false,
      };
      continue;
    }
    if (raw.startsWith('[')) {
      if (current && !raw.startsWith(`[mcp_servers.${current.name}.`)) {
        servers.push(current);
        current = null;
      }
      continue;
    }
    if (!current) continue;
    const cmdM = raw.match(/^command\s*=\s*"([^"]*)"/);
    if (cmdM) current.command = cmdM[1];
    const urlM = raw.match(/^url\s*=\s*"([^"]*)"/);
    if (urlM) {
      current.url = urlM[1];
      current.transport = 'http';
      current.urlLine = idx;
    }
    const argsM = raw.match(/^args\s*=\s*\[([^\]]*)\]/);
    if (argsM) {
      const items = [...argsM[1].matchAll(/"([^"]*)"/g)].map((m) => m[1]);
      current.args = items;
      current.argLines = items.map(() => idx);
    }
  }
  if (current) servers.push(current);
  return servers;
}

function auditServerConfig(server) {
  const findings = [];
  const env = server.rawEnvForAudit || {};

  for (const [key, val] of Object.entries(env)) {
    if (looksLikeSecretValue(String(val ?? ''), key)) {
      findings.push({
        severity: 'HIGH',
        code: 'PLAINTEXT_SECRET_IN_ENV',
        line: (server.envLines && server.envLines[key]) ?? server.line ?? 0,
        server: server.name,
        message: `Env var "${key}" in MCP server "${server.name}" appears to contain a hardcoded secret. Prefer OS keychain or env variable reference.`,
      });
    }
  }

  const args = Array.isArray(server.args) ? server.args : [];
  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i]);
    const prev = i > 0 ? String(args[i - 1]) : '';
    const line = (server.argLines && server.argLines[i]) ?? server.line ?? 0;
    if (looksLikeSecretValue(arg, prev)) {
      findings.push({
        severity: 'HIGH',
        code: 'PLAINTEXT_SECRET_IN_ARGS',
        line,
        server: server.name,
        message: `CLI argument #${i + 1} in MCP server "${server.name}" appears to contain a hardcoded secret.`,
      });
    }
    if (SHELL_META_RE.test(arg)) {
      findings.push({
        severity: 'MEDIUM',
        code: 'SHELL_METACHAR_IN_ARGS',
        line,
        server: server.name,
        message: `CLI argument #${i + 1} in MCP server "${server.name}" contains shell metacharacters.`,
      });
    }
  }

  const cmdBase = (server.command || '').split(/[\\/]/).pop().toLowerCase();
  if (cmdBase === 'npx' || cmdBase === 'npx.cmd') {
    const pkgIdx = args.findIndex((a) => !a.startsWith('-'));
    const pkgArg = pkgIdx >= 0 ? args[pkgIdx] : null;
    if (pkgArg && UNPINNED_NPX_PKG_RE.test(pkgArg) && !pkgArg.includes('@', 1)) {
      findings.push({
        severity: 'MEDIUM',
        code: 'UNPINNED_NPX_PACKAGE',
        line: (server.argLines && server.argLines[pkgIdx]) ?? server.line ?? 0,
        server: server.name,
        message: `Unpinned npx package "${pkgArg}" runs latest automatically. Pin with @x.y.z to avoid supply-chain drift.`,
      });
    }
  }

  if (server.transport === 'http' && server.url) {
    try {
      const u = new URL(server.url);
      const isLocal = ['localhost', '127.0.0.1', '::1'].includes(u.hostname);
      if (u.protocol === 'http:' && !isLocal) {
        findings.push({
          severity: 'HIGH',
          code: 'INSECURE_HTTP_REMOTE_MCP',
          line: server.urlLine ?? server.line ?? 0,
          server: server.name,
          message: `Remote MCP server "${server.name}" uses unencrypted HTTP (${u.hostname}). Switch to HTTPS.`,
        });
      }
    } catch {
      findings.push({
        severity: 'LOW',
        code: 'INVALID_MCP_URL',
        line: server.urlLine ?? server.line ?? 0,
        server: server.name,
        message: `Configured MCP URL for "${server.name}" could not be parsed cleanly.`,
      });
    }
  }

  return findings;
}

function discoverMcpConfigs(workspaceRoots = [], homeDir = os.homedir()) {
  const candidates = [];
  for (const root of workspaceRoots) {
    if (!root) continue;
    candidates.push(
      { label: 'Workspace (.cursor/mcp.json)', file: path.join(root, '.cursor', 'mcp.json'), kind: 'json' },
      { label: 'Workspace (.vscode/mcp.json)', file: path.join(root, '.vscode', 'mcp.json'), kind: 'json' },
      { label: 'Workspace (.mcp.json)', file: path.join(root, '.mcp.json'), kind: 'json' },
      { label: 'Workspace (mcp.json)', file: path.join(root, 'mcp.json'), kind: 'json' }
    );
  }
  if (homeDir) {
    candidates.push(
      { label: 'Cursor (~/.cursor/mcp.json)', file: path.join(homeDir, '.cursor', 'mcp.json'), kind: 'json' },
      { label: 'Claude (~/.claude.json)', file: path.join(homeDir, '.claude.json'), kind: 'json' },
      { label: 'Windsurf (~/.codeium/windsurf/mcp_config.json)', file: path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'), kind: 'json' },
      { label: 'Antigravity (~/.gemini/antigravity/mcp_config.json)', file: path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json'), kind: 'json' },
      { label: 'Codex (~/.codex/config.toml)', file: path.join(homeDir, '.codex', 'config.toml'), kind: 'toml' }
    );
  }

  const seen = new Set();
  const configs = [];
  const allServers = [];
  const allFindings = [];

  for (const cand of candidates) {
    const resolved = path.resolve(cand.file);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    if (!fs.existsSync(resolved)) continue;
    let text;
    try {
      text = fs.readFileSync(resolved, 'utf8');
    } catch {
      continue;
    }

    let servers = [];
    if (cand.kind === 'toml') {
      servers = parseCodexTomlText(text, cand.label);
    } else {
      const res = parseMcpJsonText(text, cand.label);
      servers = res.servers;
    }

    if (servers.length > 0) {
      configs.push({ label: cand.label, serverCount: servers.length });
      for (const s of servers) {
        const f = auditServerConfig(s);
        s.findings = f;
        allServers.push(s);
        allFindings.push(...f);
      }
    }
  }

  return { configs, servers: allServers, findings: allFindings };
}

function estimateTokens(text) {
  if (!text) return 0;
  return Math.ceil(Buffer.byteLength(String(text), 'utf8') / 4);
}

function gradeBloat(tokens) {
  if (tokens >= 12000) return 'RED';
  if (tokens >= 4000) return 'YELLOW';
  return 'GREEN';
}

function estimate20TurnCost(tokens) {
  const models = [
    { name: 'Claude Sonnet 4.5', inputPer1M: 3.0 },
    { name: 'GPT-5 / Frontier', inputPer1M: 2.5 },
    { name: 'Gemini Flash', inputPer1M: 0.3 },
  ];
  const turns = 20;
  return models.map((m) => {
    const uncached = (tokens * turns * m.inputPer1M) / 1_000_000;
    const cached90 = (tokens * (1 + (turns - 1) * 0.1) * m.inputPer1M) / 1_000_000;
    return {
      model: m.name,
      uncachedUsd: Number(uncached.toFixed(4)),
      cached90Usd: Number(cached90.toFixed(4)),
    };
  });
}

function probeStdioServer(server, timeoutMs = 8000) {
  return new Promise((resolve) => {
    if (!server || server.transport !== 'stdio' || !server.command) {
      resolve({
        ok: false,
        name: server?.name || 'unknown',
        toolCount: 0,
        totalTokens: 0,
        grade: 'GREEN',
        tools: [],
        error: 'Not a local stdio MCP server',
      });
      return;
    }

    let settled = false;
    let buffer = '';
    let child;

    const finish = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && !child.killed) {
        try {
          child.kill();
        } catch {
          // ignore
        }
      }
      resolve(payload);
    };

    const timer = setTimeout(() => {
      finish({
        ok: false,
        name: server.name,
        toolCount: 0,
        totalTokens: 0,
        grade: 'GREEN',
        tools: [],
        error: `Timed out after ${timeoutMs}ms`,
      });
    }, timeoutMs);

    try {
      const useShell = process.platform === 'win32' && /\.(cmd|bat)$/i.test(server.command);
      child = spawn(server.command, server.args || [], {
        env: { ...process.env, ...(server.rawEnvForAudit || {}) },
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: useShell,
      });
    } catch (err) {
      finish({
        ok: false,
        name: server.name,
        toolCount: 0,
        totalTokens: 0,
        grade: 'GREEN',
        tools: [],
        error: err.message,
      });
      return;
    }

    const sendMsg = (obj) => {
      try {
        child.stdin.write(`${JSON.stringify(obj)}\n`);
      } catch {
        // ignore broken pipe
      }
    };

    child.on('error', (err) => {
      finish({
        ok: false,
        name: server.name,
        toolCount: 0,
        totalTokens: 0,
        grade: 'GREEN',
        tools: [],
        error: err.message,
      });
    });

    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        let msg;
        try {
          msg = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (msg.id === 1 && msg.result) {
          sendMsg({ jsonrpc: '2.0', method: 'notifications/initialized' });
          sendMsg({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
        } else if (msg.id === 2 && msg.result) {
          const rawTools = Array.isArray(msg.result.tools) ? msg.result.tools : [];
          const tools = rawTools.map((t) => {
            const serialized = JSON.stringify(t);
            const bytes = Buffer.byteLength(serialized, 'utf8');
            return {
              name: String(t.name || 'unnamed'),
              bytes,
              tokens: Math.ceil(bytes / 4),
              pinHash: computeToolPinHash(t),
              poisonFindings: scanToolPoisoning(t, rawTools),
            };
          });
          tools.sort((a, b) => b.tokens - a.tokens);
          const totalTokens = tools.reduce((acc, t) => acc + t.tokens, 0);
          const poisonedToolCount = tools.filter((t) => t.poisonFindings.length > 0).length;
          finish({
            ok: true,
            name: server.name,
            toolCount: tools.length,
            totalTokens,
            poisonedToolCount,
            grade: gradeBloat(totalTokens),
            tools,
            error: null,
          });
        }
      }
    });

    sendMsg({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'mcp-bloat-vscode', version: '1.1.0' },
      },
    });
  });
}

module.exports = {
  sanitizePath,
  looksLikeSecretValue,
  isMcpConfigFileName,
  parseMcpJsonText,
  parseCodexTomlText,
  auditServerConfig,
  discoverMcpConfigs,
  estimateTokens,
  gradeBloat,
  estimate20TurnCost,
  computeToolPinHash,
  scanToolPoisoning,
  probeStdioServer,
};
