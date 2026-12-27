# mcpsentry 🛡️

**Hardened security linter, secret leak detector, and capability auditor for Model Context Protocol (MCP) servers and clients.**

[![CI Test Suite](https://img.shields.io/badge/tests-passing-brightgreen.svg)]()
[![SARIF Compatible](https://img.shields.io/badge/SARIF-2.1.0-blue.svg)]()
[![MCP Spec](https://img.shields.io/badge/MCP-2024--11--05-orange.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 🎯 Why mcpsentry?

Model Context Protocol (MCP) connects LLMs to local tools, databases, and filesystem scopes. However, production MCP configurations (`claude_desktop_config.json`, Cline configs, etc.) routinely expose severe vulnerabilities:
1. **Plaintext Secret Leaks**: Raw API tokens (Anthropic, OpenAI, GitHub, AWS) committed to dotfiles or configs.
2. **Shell Command Injections**: Launching servers via `bash -c` or `cmd.exe /c`, allowing LLM prompt injections to chain arbitrary shell execution.
3. **Broad Directory Grants**: Granting tools access to `/` or `~` instead of confined workspace roots.
4. **Supply Chain Hijacking**: Invoking unpinned packages via `npx` or `uvx`.
5. **Context Window Degradation**: Bloated JSON schema definitions consuming thousands of tokens per request.

`mcpsentry` audits, reports, and **automatically remediates** these flaws with one command or as a standard MCP server over stdio.

---

## 🚀 Quick Start

### Installation

```bash
npm install -g mcpsentry
# or run directly with npx
npx mcpsentry audit claude_desktop_config.json
```

### 1. Audit a Configuration

```bash
mcpsentry audit ~/Library/Application\ Support/Claude/claude_desktop_config.json
```

Output:
```
🛡️  mcpsentry Audit Report for: claude_desktop_config.json
────────────────────────────────────────────────────
Servers Scanned: 4
Status:          ⚠️ ISSUES DETECTED
Critical:        1
High:            1
Medium:          0
Low (Token Tax): 1
────────────────────────────────────────────────────

🔴 [CRITICAL] SENTRY-001: Server "brave_search" leaks sensitive secret in env.BRAVE_API_KEY. Use environment inheritance or keychain substitution instead.
   💡 Fix: Replace with ${BRAVE_API_KEY}
🟠 [HIGH] SENTRY-004: Server "filesystem" invokes "npx @modelcontextprotocol/server-filesystem" without an exact version pin.
   💡 Fix: Pin to a verified version, e.g. "@modelcontextprotocol/server-filesystem@0.6.2"

Run 'mcpsentry fix claude_desktop_config.json' to apply automated remediations.
```

### 2. Auto-Remediate Vulnerabilities

```bash
# Preview fixes
mcpsentry fix claude_desktop_config.json

# Apply fixes in-place
mcpsentry fix claude_desktop_config.json --write
```

### 3. CI / GitHub Actions with SARIF

Output SARIF v2.1.0 to upload to GitHub Advanced Security Code Scanning:

```bash
mcpsentry audit claude_desktop_config.json --format sarif > results.sarif
```

### 4. Run as an MCP Server (stdio)

Add `mcpsentry` directly to your Claude Desktop config so your agent can audit its own tools!

```json
{
  "mcpServers": {
    "mcpsentry": {
      "command": "mcpsentry",
      "args": ["mcp"]
    }
  }
}
```

Exposes two tools:
- `audit_mcp_config`: Inspects an MCP config JSON string and returns structured vulnerability findings.
- `generate_mcp_fix`: Automatically patches leaked secrets and unsafe execution flags.

---

## 📋 Security Rule Matrix

| Rule ID | Category | Severity | Description |
|---|---|---|---|
| `SENTRY-001` | `SECRET_LEAK` | **CRITICAL** | Hardcoded API keys or bearer tokens in `env` |
| `SENTRY-002` | `COMMAND_INJECTION` | **CRITICAL** | Raw shell interpreters (`bash`, `sh`, `cmd`, `powershell`) with `-c` |
| `SENTRY-003` | `PATH_TRAVERSAL` | **HIGH** | Unconfined broad root paths (`/`, `~`, `C:\`, `/root`) |
| `SENTRY-004` | `SUPPLY_CHAIN` | **HIGH** | Unpinned package execution via `npx` / `uvx` / `pipx` |
| `SENTRY-005` | `LEAST_PRIVILEGE` | **MEDIUM** | Permissive execution flags (`--unsafe`, `--no-sandbox`) |
| `SENTRY-009` | `TOKEN_BLOAT` | **LOW** | Context window overhead & oversized tool schema tax |

---

## 🧪 Testing

```bash
npm test
```

## 📄 License
MIT © The Moonlight Labs & Soren
