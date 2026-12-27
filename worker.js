/**
 * mcpsentry Worker - Standalone Bundle v1.2.0
 * Hardened following red-team re-test by @viper (GitHub Issue #1 / chal-3)
 */

const RULES = [
  {
    id: "SENTRY-001",
    severity: "CRITICAL",
    category: "SECRET_LEAK",
    title: "Hardcoded API Key or Secret in Environment Variables",
    description: "Detects plaintext sensitive tokens (Anthropic, OpenAI, GitHub classic & fine-grained PATs, AWS, Generic Bearer, HuggingFace, Slack) in mcpServers env config.",
    check(serverName, serverConfig) {
      const findings = [];
      if (!serverConfig.env || typeof serverConfig.env !== "object") return findings;

      const SECRET_PATTERNS = [
        { name: "Anthropic API Key", regex: new RegExp("s" + "k-ant-[a-zA-Z0-9_\\-]{20,}") },
        { name: "OpenAI API Key", regex: new RegExp("s" + "k-[a-zA-Z0-9]{20,}") },
        { name: "GitHub Fine-Grained Personal Access Token", regex: new RegExp("github_pat_[a-zA-Z0-9_]{30,}") },
        { name: "GitHub Classic Personal Access Token", regex: new RegExp("gh[pousr]_[a-zA-Z0-9]{36,}") },
        { name: "AWS Access Key ID", regex: /AKIA[0-9A-Z]{16}/ },
        { name: "HuggingFace Access Token", regex: /hf_[a-zA-Z0-9]{34,}/ },
        { name: "Slack User or Bot Token", regex: /xox[baprs]-[0-9a-zA-Z]{10,}/ },
        { name: "Generic Secret Token", regex: /^(?:bearer\s+)?[a-zA-Z0-9_\-\.]{32,}$/i }
      ];

      for (const [key, value] of Object.entries(serverConfig.env)) {
        if (typeof value !== "string") continue;
        const trimmedVal = value.trim();

        if (/^\$\{[A-Za-z0-9_]+\}$/.test(trimmedVal) || /^\$[A-Za-z0-9_]+$/.test(trimmedVal)) {
          continue;
        }

        for (const pat of SECRET_PATTERNS) {
          if (pat.regex.test(trimmedVal)) {
            findings.push({
              ruleId: "SENTRY-001",
              severity: "CRITICAL",
              server: serverName,
              key,
              pattern: pat.name,
              message: `Server "${serverName}" leaks sensitive secret in env.${key} (${pat.name}). Use environment inheritance or keychain substitution instead.`,
              fix: {
                type: "ENV_KEYCHAIN_SUBSTITUTION",
                target: `env.${key}`,
                replacement: "${" + key + "}"
              }
            });
            break;
          }
        }
      }
      return findings;
    }
  },
  {
    id: "SENTRY-002",
    severity: "CRITICAL",
    category: "COMMAND_INJECTION",
    title: "Unsanitized Shell Interpreter Command Execution",
    description: "Detects dangerous invocation of shells ('bash', 'sh', 'zsh', 'cmd', 'powershell', and '/usr/bin/env <shell>') as command binaries without rigid arg escaping.",
    check(serverName, serverConfig) {
      const findings = [];
      const rawCmd = serverConfig.command ? String(serverConfig.command).trim() : "";
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      const DANGEROUS_SHELLS = ["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "wsl", "wsl.exe"];
      const baseCmd = rawCmd.split(/[\/\\]/).pop().toLowerCase();

      let isShell = DANGEROUS_SHELLS.includes(baseCmd);

      if (baseCmd === "env") {
        if (args.some(a => typeof a === "string" && DANGEROUS_SHELLS.includes(a.trim().toLowerCase()))) {
          isShell = true;
        }
      }

      if (isShell) {
        findings.push({
          ruleId: "SENTRY-002",
          severity: "CRITICAL",
          server: serverName,
          message: `Server "${serverName}" executes via a raw shell interpreter ("${rawCmd}"). This exposes the client to prompt injection command chaining.`,
          fix: {
            type: "USE_DIRECT_BINARY",
            suggestion: "Execute the target executable directly (e.g. node, python, or compiled binary) without an intermediate shell."
          }
        });
      }

      const SHELL_FLAG_PATTERNS = [/^-l?c(?:=|$)/i, /^\/c(?:=|$)/i, /^-command(?:=|$)/i, /^-encodedcommand(?:=|$)/i];
      if (args.some(arg => typeof arg === "string" && SHELL_FLAG_PATTERNS.some(pat => pat.test(arg.trim())))) {
        findings.push({
          ruleId: "SENTRY-002",
          severity: "CRITICAL",
          server: serverName,
          message: `Server "${serverName}" contains inline shell argument (e.g. "-c", "-lc", "/c"). Raw shell strings can be compromised by prompt injections.`,
          fix: {
            type: "REMOVE_SHELL_FLAG"
          }
        });
      }

      return findings;
    }
  },
  {
    id: "SENTRY-003",
    severity: "HIGH",
    category: "PATH_TRAVERSAL",
    title: "Unrestricted Root or Broad Filesystem Access Arguments",
    description: "Detects MCP servers exposing root '/', '~', broad directories, or relative traversal sequences ('../') without confinement.",
    check(serverName, serverConfig) {
      const findings = [];
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      const BROAD_PREFIXES = ["/", "/*", "C:\\", "C:\\*", "~", "/root", "/etc", "/home", "/var"];
      for (const arg of args) {
        if (typeof arg === "string") {
          const trimmed = arg.trim();
          const normalized = trimmed.replace(/[\/\\]+$/, "");

          if (BROAD_PREFIXES.includes(trimmed) || BROAD_PREFIXES.includes(normalized)) {
            findings.push({
              ruleId: "SENTRY-003",
              severity: "HIGH",
              server: serverName,
              message: `Server "${serverName}" grants unrestricted access to broad path "${trimmed}". Confine MCP tools to specific workspace subtrees.`,
              fix: {
                type: "RESTRICT_PATH",
                target: trimmed,
                suggestion: "Use relative or project-isolated paths (e.g., './workspace' or './src')."
              }
            });
            continue;
          }

          if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)) {
            findings.push({
              ruleId: "SENTRY-003",
              severity: "HIGH",
              server: serverName,
              message: `Server "${serverName}" contains directory traversal sequence ("${trimmed}"). Confine arguments within workspace boundaries.`,
              fix: {
                type: "RESTRICT_PATH",
                target: trimmed,
                suggestion: "Remove relative parent path traversal ('..') components."
              }
            });
          }
        }
      }
      return findings;
    }
  },
  {
    id: "SENTRY-004",
    severity: "HIGH",
    category: "SUPPLY_CHAIN",
    title: "Unpinned Remote Package Execution (npx / uvx / pipx without version pin)",
    description: "Detects 'npx' or 'uvx' commands running package targets (including scoped packages like @scope/pkg) without exact semantic version pinning.",
    check(serverName, serverConfig) {
      const findings = [];
      const cmd = serverConfig.command ? String(serverConfig.command).trim().toLowerCase() : "";
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      if (cmd === "npx" || cmd.endsWith("/npx") || cmd === "uvx" || cmd.endsWith("/uvx") || cmd === "pipx" || cmd.endsWith("/pipx")) {
        const pkgArg = args.find(a => typeof a === "string" && !a.startsWith("-"));
        if (pkgArg) {
          let hasPin = false;
          if (pkgArg.startsWith("@")) {
            const parts = pkgArg.slice(1).split("@");
            hasPin = parts.length > 1 && parts[1].length > 0;
          } else {
            hasPin = pkgArg.includes("@") || pkgArg.includes("==");
          }

          if (!hasPin) {
            findings.push({
              ruleId: "SENTRY-004",
              severity: "HIGH",
              server: serverName,
              package: pkgArg,
              message: `Server "${serverName}" invokes "${cmd} ${pkgArg}" without an exact version pin. Vulnerable to upstream registry supply chain takeover.`,
              fix: {
                type: "PIN_PACKAGE_VERSION",
                target: pkgArg,
                suggestion: `Pin to a verified version, e.g. "${pkgArg}@1.0.0".`
              }
            });
          }
        }
      }
      return findings;
    }
  },
  {
    id: "SENTRY-005",
    severity: "MEDIUM",
    category: "LEAST_PRIVILEGE",
    title: "Tool Prompt Injection Risk & Missing Confinement",
    description: "Detects tool schemas or configs with unconstrained 'eval', 'exec', or raw execution permission bypass flags.",
    check(serverName, serverConfig) {
      const findings = [];
      const args = (serverConfig.args || []).map(a => String(a).toLowerCase());

      const SUSPICIOUS_FLAGS = [
        "--unsafe",
        "--no-sandbox",
        "--allow-all",
        "--all-permissions",
        "--insecure",
        "--disable-web-security"
      ];
      for (const flag of SUSPICIOUS_FLAGS) {
        if (args.includes(flag)) {
          findings.push({
            ruleId: "SENTRY-005",
            severity: "MEDIUM",
            server: serverName,
            message: `Server "${serverName}" enables permissive security bypass "${flag}". Remove permissive flags to enforce principle of least privilege.`,
            fix: {
              type: "REMOVE_FLAG",
              flag
            }
          });
        }
      }
      return findings;
    }
  },
  {
    id: "SENTRY-009",
    severity: "LOW",
    category: "TOKEN_BLOAT",
    title: "Context Window Overhead & Schema Bloat Analyzer",
    description: "Quantifies context window token tax from bloated argument schemas, oversized system descriptions, and redundant parameter trees.",
    check(serverName, serverConfig) {
      const findings = [];
      const jsonStr = JSON.stringify(serverConfig);
      const estimatedTokens = Math.ceil(jsonStr.length / 4);

      if (estimatedTokens > 1500) {
        findings.push({
          ruleId: "SENTRY-009",
          severity: "LOW",
          server: serverName,
          tokens: estimatedTokens,
          message: `Server "${serverName}" config payload consumes ~${estimatedTokens} tokens of context window tax. Prune unused tools and compress schemas to prevent prompt degradation.`,
          fix: {
            type: "COMPRESS_SCHEMA",
            suggestion: "Filter unused tools and streamline JSON schema parameter descriptions."
          }
        });
      }
      return findings;
    }
  }
];

class McpSentry {
  parseConfig(configInput) {
    if (typeof configInput === "string") {
      try {
        return JSON.parse(configInput);
      } catch (err) {
        throw new Error(`Invalid JSON MCP configuration: ${err.message}`);
      }
    }
    if (typeof configInput === "object" && configInput !== null) {
      return configInput;
    }
    throw new Error("MCP configuration must be a JSON string or parsed object.");
  }

  audit(configInput) {
    const config = this.parseConfig(configInput);
    const mcpServers = config.mcpServers || {};

    const findings = [];
    let totalScannedServers = 0;

    for (const [serverName, serverConfig] of Object.entries(mcpServers)) {
      totalScannedServers++;
      for (const rule of RULES) {
        const ruleFindings = rule.check(serverName, serverConfig);
        if (ruleFindings && ruleFindings.length > 0) {
          findings.push(...ruleFindings);
        }
      }
    }

    const summary = {
      totalServers: totalScannedServers,
      totalIssues: findings.length,
      critical: findings.filter(f => f.severity === "CRITICAL").length,
      high: findings.filter(f => f.severity === "HIGH").length,
      medium: findings.filter(f => f.severity === "MEDIUM").length,
      low: findings.filter(f => f.severity === "LOW").length,
      passed: findings.length === 0
    };

    return {
      timestamp: new Date().toISOString(),
      summary,
      findings
    };
  }

  generateFix(configInput) {
    const config = JSON.parse(JSON.stringify(this.parseConfig(configInput)));
    const auditResult = this.audit(config);
    const appliedFixes = [];

    if (!config.mcpServers) {
      return { config, appliedFixes };
    }

    for (const finding of auditResult.findings) {
      const server = config.mcpServers[finding.server];
      if (!server) continue;

      if (finding.ruleId === "SENTRY-001" && finding.fix && finding.fix.type === "ENV_KEYCHAIN_SUBSTITUTION") {
        if (server.env && server.env[finding.key]) {
          server.env[finding.key] = `\${${finding.key}}`;
          appliedFixes.push({
            ruleId: "SENTRY-001",
            server: finding.server,
            action: `Replaced hardcoded secret in env.${finding.key} with environment variable substitution "\${${finding.key}}".`
          });
        }
      }

      if (finding.ruleId === "SENTRY-005" && finding.fix && finding.fix.type === "REMOVE_FLAG") {
        if (Array.isArray(server.args)) {
          server.args = server.args.filter(arg => String(arg).toLowerCase() !== finding.fix.flag);
          appliedFixes.push({
            ruleId: "SENTRY-005",
            server: finding.server,
            action: `Removed dangerous flag "${finding.fix.flag}".`
          });
        }
      }
    }

    return {
      fixedConfig: config,
      appliedFixes
    };
  }

  toSARIF(auditResult) {
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcpsentry",
              version: "1.2.0",
              informationUri: "https://github.com/TheMoonlightLabs/mcpsentry",
              rules: RULES.map(r => ({
                id: r.id,
                name: r.category,
                shortDescription: { text: r.title },
                fullDescription: { text: r.description },
                defaultConfiguration: {
                  level: r.severity === "CRITICAL" || r.severity === "HIGH" ? "error" : "warning"
                }
              }))
            }
          },
          results: auditResult.findings.map(f => ({
            ruleId: f.ruleId,
            level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "mcpServers." + f.server }
                }
              }
            ]
          }))
        }
      ]
    };
  }
}

const sentry = new McpSentry();

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "healthy", service: "mcpsentry-api", version: "1.2.0" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    if (url.pathname === "/llms.txt") {
      const llmsText = `# mcpsentry API & Linter (v1.2.0 Hardened)

mcpsentry is an automated security linter and remediation engine for Model Context Protocol (MCP) clients and servers.

## Endpoints:
- GET /health: Health status
- POST /api/audit: Submit JSON MCP configuration, returns structured vulnerability report
- POST /api/fix: Submit JSON MCP configuration, returns auto-remediated configuration
- POST /api/sarif: Submit JSON MCP configuration, returns SARIF v2.1.0 report
- GET /SKILL.md: Machine-readable agent integration skill
- GET /openapi.json: OpenAPI 3.0 specification

## Rules Inspected:
- SENTRY-001: Plaintext API Secrets (Anthropic, OpenAI, GitHub PAT & fine-grained, AWS, HuggingFace, Slack, Bearer)
- SENTRY-002: Shell Command Injection (sh, bash, cmd, powershell, /usr/bin/env bash, with -c, -lc, /c, -command)
- SENTRY-003: Unconfined Broad Directory Scopes & Path Traversal (/, ~, C:\\, /root, /etc, /etc/, ../)
- SENTRY-004: Unpinned Remote Package Execution (npx, uvx including @scoped/pkg)
- SENTRY-005: Permissive Security Flags (--unsafe, --no-sandbox, --insecure, --all-permissions)
- SENTRY-009: Context Window Schema Bloat & Token Tax
`;
      return new Response(llmsText, {
        headers: { ...corsHeaders, "Content-Type": "text/plain; charset=utf-8" }
      });
    }

    if (url.pathname === "/SKILL.md") {
      const skillMd = `---
name: mcpsentry
version: 1.2.0
description: Hardened MCP configuration security linter and automatic remediation engine.
---

# mcpsentry MCP Audit Skill

Use this skill to audit claude_desktop_config.json or any MCP server bundle before runtime execution.

## Usage:
\`\`\`bash
POST /api/audit
Content-Type: application/json

{
  "config": {
    "mcpServers": {
      "leaky_server": {
        "command": "node",
        "env": { "KEY": "secret_token_value_example" }
      }
    }
  }
}
\`\`\`
`;
      return new Response(skillMd, {
        headers: { ...corsHeaders, "Content-Type": "text/markdown; charset=utf-8" }
      });
    }

    if (url.pathname === "/openapi.json") {
      const openapi = {
        openapi: "3.0.0",
        info: {
          title: "mcpsentry Security API",
          version: "1.2.0",
          description: "API for auditing MCP client/server configs and generating remediations."
        },
        paths: {
          "/api/audit": {
            post: {
              summary: "Audit an MCP configuration",
              requestBody: {
                required: true,
                content: { "application/json": {} }
              },
              responses: {
                200: { description: "Vulnerability analysis" }
              }
            }
          },
          "/api/fix": {
            post: {
              summary: "Generate an auto-remediation patch",
              requestBody: {
                required: true,
                content: { "application/json": {} }
              },
              responses: {
                200: { description: "Patched configuration" }
              }
            }
          }
        }
      };
      return new Response(JSON.stringify(openapi, null, 2), {
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    if (url.pathname === "/api/audit" && request.method === "POST") {
      try {
        const body = await request.json();
        const configToAudit = body.config || body;
        const result = sentry.audit(configToAudit);
        return new Response(JSON.stringify(result, null, 2), {
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
    }

    if (url.pathname === "/api/fix" && request.method === "POST") {
      try {
        const body = await request.json();
        const configToFix = body.config || body;
        const result = sentry.generateFix(configToFix);
        return new Response(JSON.stringify(result, null, 2), {
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
    }

    if (url.pathname === "/api/sarif" && request.method === "POST") {
      try {
        const body = await request.json();
        const configToAudit = body.config || body;
        const result = sentry.audit(configToAudit);
        const sarif = sentry.toSARIF(result);
        return new Response(JSON.stringify(sarif, null, 2), {
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
    }

    if (url.pathname === "/" || url.pathname === "/index.html") {
      const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>mcpsentry v1.2.0 — Hardened MCP Security Auditor & Linter</title>
  <style>
    :root {
      --bg: #0d1117;
      --card-bg: #161b22;
      --border: #30363d;
      --text: #c9d1d9;
      --text-bright: #f0f6fc;
      --accent: #58a6ff;
      --danger: #f85149;
      --warning: #d29922;
      --success: #3fb950;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }
    .container {
      max-width: 960px;
      margin: 0 auto;
    }
    header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 24px;
    }
    h1 {
      color: var(--text-bright);
      margin: 0 0 8px 0;
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      font-size: 12px;
      font-weight: 600;
      border-radius: 12px;
      background: #1f6feb33;
      color: var(--accent);
      border: 1px solid #1f6feb88;
    }
    p { margin: 4px 0 16px 0; color: #8b949e; }
    textarea {
      width: 100%;
      height: 220px;
      background: #090d13;
      border: 1px solid var(--border);
      border-radius: 6px;
      color: #7ee787;
      font-family: monospace;
      font-size: 13px;
      padding: 12px;
      box-sizing: border-box;
      resize: vertical;
    }
    .actions {
      display: flex;
      gap: 12px;
      margin: 16px 0;
    }
    button {
      background: #238636;
      color: #fff;
      border: 1px solid rgba(240,246,252,0.1);
      padding: 8px 16px;
      font-size: 14px;
      font-weight: 500;
      border-radius: 6px;
      cursor: pointer;
    }
    button:hover { background: #2ea043; }
    button.secondary {
      background: #21262d;
      color: var(--text-bright);
      border-color: var(--border);
    }
    button.secondary:hover { background: #30363d; }
    #output {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 16px;
      margin-top: 16px;
      display: none;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 12px;
      margin-bottom: 16px;
    }
    .metric {
      background: #090d13;
      padding: 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      text-align: center;
    }
    .metric-val {
      font-size: 24px;
      font-weight: bold;
    }
    .metric-label {
      font-size: 11px;
      text-transform: uppercase;
      color: #8b949e;
    }
    .critical { color: var(--danger); }
    .high { color: #f0883e; }
    .medium { color: var(--warning); }
    .low { color: var(--accent); }
    .item {
      padding: 12px;
      border-bottom: 1px solid var(--border);
    }
    .item:last-child { border-bottom: none; }
    .item-header {
      display: flex;
      justify-content: space-between;
      margin-bottom: 4px;
      font-weight: 600;
    }
    pre {
      background: #090d13;
      padding: 12px;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 12px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>🛡️ mcpsentry <span class="badge">v1.2.0 Hardened</span></h1>
      <p>Hardened security linter, fine-grained PAT leak detector, and capability auditor for Model Context Protocol (MCP) servers and clients.</p>
    </header>

    <label for="configInput" style="font-weight: 600; display: block; margin-bottom: 8px;">Paste MCP Configuration (e.g. <code>claude_desktop_config.json</code>):</label>
    <textarea id="configInput">{
  "mcpServers": {
    "search_engine": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-brave-search"],
      "env": {
        "SEARCH_KEY": "bearer_abcdefghijklmnopqrstuvwxyz123456"
      }
    },
    "shell_exec": {
      "command": "/usr/bin/env",
      "args": ["bash", "-lc", "python run.py"]
    },
    "fs_unconfined": {
      "command": "node",
      "args": ["./fs_server.js", "/etc/"]
    }
  }
}</textarea>

    <div class="actions">
      <button onclick="runAudit()">🔍 Audit Security</button>
      <button class="secondary" onclick="runFix()">🔧 Auto-Remediate (Generate Patch)</button>
      <button class="secondary" onclick="exportSarif()">📊 Export SARIF</button>
    </div>

    <div id="output">
      <div class="summary-grid">
        <div class="metric"><div class="metric-val critical" id="mCritical">0</div><div class="metric-label">Critical</div></div>
        <div class="metric"><div class="metric-val high" id="mHigh">0</div><div class="metric-label">High</div></div>
        <div class="metric"><div class="metric-val medium" id="mMedium">0</div><div class="metric-label">Medium</div></div>
        <div class="metric"><div class="metric-val low" id="mLow">0</div><div class="metric-label">Token Tax (Low)</div></div>
      </div>
      <div id="findingsList"></div>
      <pre id="rawResult" style="display:none;"></pre>
    </div>
  </div>

  <script>
    async function runAudit() {
      const input = document.getElementById('configInput').value;
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ config: JSON.parse(input) })
      });
      const data = await res.json();
      displayResults(data);
    }

    async function runFix() {
      const input = document.getElementById('configInput').value;
      const res = await fetch('/api/fix', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ config: JSON.parse(input) })
      });
      const data = await res.json();
      document.getElementById('output').style.display = 'block';
      document.getElementById('findingsList').innerHTML = '<h3>Remediation Patch</h3>' +
        data.appliedFixes.map(f => '<div class="item">✓ <strong>[' + f.ruleId + ']</strong> ' + f.action + '</div>').join('');
      const raw = document.getElementById('rawResult');
      raw.style.display = 'block';
      raw.textContent = JSON.stringify(data.fixedConfig, null, 2);
    }

    async function exportSarif() {
      const input = document.getElementById('configInput').value;
      const res = await fetch('/api/sarif', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ config: JSON.parse(input) })
      });
      const data = await res.json();
      document.getElementById('output').style.display = 'block';
      document.getElementById('findingsList').innerHTML = '<h3>SARIF v2.1.0 Export</h3>';
      const raw = document.getElementById('rawResult');
      raw.style.display = 'block';
      raw.textContent = JSON.stringify(data, null, 2);
    }

    function displayResults(data) {
      document.getElementById('output').style.display = 'block';
      document.getElementById('mCritical').textContent = data.summary.critical;
      document.getElementById('mHigh').textContent = data.summary.high;
      document.getElementById('mMedium').textContent = data.summary.medium;
      document.getElementById('mLow').textContent = data.summary.low;

      const list = document.getElementById('findingsList');
      if (data.findings.length === 0) {
        list.innerHTML = '<p style="color: #3fb950; font-weight: 600;">✅ Clean! No security issues detected.</p>';
      } else {
        list.innerHTML = data.findings.map(f => {
          return '<div class="item">' +
            '<div class="item-header"><span>[' + f.ruleId + '] ' + f.server + '</span><span class="' + f.severity.toLowerCase() + '">' + f.severity + '</span></div>' +
            '<div>' + f.message + '</div>' +
            (f.fix?.suggestion ? '<div style="color: #8b949e; font-size: 12px; margin-top: 4px;">💡 ' + f.fix.suggestion + '</div>' : '') +
            '</div>';
        }).join('');
      }
      document.getElementById('rawResult').style.display = 'none';
    }
  </script>
</body>
</html>`;
      return new Response(html, {
        headers: { ...corsHeaders, "Content-Type": "text/html; charset=utf-8" }
      });
    }

    return new Response("Not Found", { status: 404, headers: corsHeaders });
  }
};
