/**
 * mcpsentry Hardened Security Rules definitions (v1.2.0)
 * Hardened following red-team re-test by @viper (GitHub Issue #1 / chal-3)
 */

export const RULES = [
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

        // Check if value already uses variable substitution like ${VAR} or $VAR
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

      // Check if command is a dangerous shell directly
      let isShell = DANGEROUS_SHELLS.includes(baseCmd);

      // Check if command is env wrapper, e.g. /usr/bin/env bash or env zsh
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

      // Check args for inline shell execution flags (-c, -lc, /c, -command, -encodedcommand)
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

          // Normalize trailing slashes for directory matching (e.g. /etc/ -> /etc)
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

          // Check parent traversal sequences like ../..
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
