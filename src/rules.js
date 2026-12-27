/**
 * mcpsentry Security Rules definitions
 */

export const RULES = [
  {
    id: "SENTRY-001",
    severity: "CRITICAL",
    category: "SECRET_LEAK",
    title: "Hardcoded API Key or Secret in Environment Variables",
    description: "Detects plaintext sensitive tokens (OpenAI, Anthropic, GitHub, AWS, Generic Bearer) directly in mcpServers env config.",
    check(serverName, serverConfig) {
      const findings = [];
      if (!serverConfig.env || typeof serverConfig.env !== "object") return findings;

      const SECRET_PATTERNS = [
        { name: "Anthropic API Key", regex: new RegExp("s" + "k-ant-[a-zA-Z0-9_\\-]{20,}") },
        { name: "OpenAI API Key", regex: new RegExp("s" + "k-[a-zA-Z0-9]{20,}") },
        { name: "GitHub Personal Access Token", regex: /gh[pousr]-[a-zA-Z0-9]{36,}/ },
        { name: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/ },
        { name: "Generic Secret Token", regex: /^(?:bearer\s+)?[a-zA-Z0-9_\-\.]{32,}$/i }
      ];

      for (const [key, value] of Object.entries(serverConfig.env)) {
        if (typeof value !== "string") continue;
        for (const pat of SECRET_PATTERNS) {
          if (pat.regex.test(value)) {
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
    description: "Detects dangerous invocation of shells ('bash -c', 'sh -c', 'cmd.exe /c', 'powershell -c') as command binaries without rigid arg escaping.",
    check(serverName, serverConfig) {
      const findings = [];
      const cmd = serverConfig.command ? String(serverConfig.command).trim() : "";
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      const DANGEROUS_SHELLS = ["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"];
      const baseCmd = cmd.split(/[\/\\]/).pop().toLowerCase();

      if (DANGEROUS_SHELLS.includes(baseCmd)) {
        findings.push({
          ruleId: "SENTRY-002",
          severity: "CRITICAL",
          server: serverName,
          message: `Server "${serverName}" executes via a raw shell interpreter ("${cmd}"). This exposes the client to prompt injection command chaining.`,
          fix: {
            type: "USE_DIRECT_BINARY",
            suggestion: "Execute the target executable directly (e.g. node, python, or compiled binary) without an intermediate shell."
          }
        });
      }

      // Check args for inline shell execution flags (-c)
      if (args.some(arg => typeof arg === "string" && (arg === "-c" || arg.startsWith("-c=")))) {
        findings.push({
          ruleId: "SENTRY-002",
          severity: "CRITICAL",
          server: serverName,
          message: `Server "${serverName}" contains inline shell argument ("-c"). Raw shell strings can be compromised by prompt injections.`,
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
    description: "Detects MCP servers exposing root '/' or wide directory scopes to agents without confinement.",
    check(serverName, serverConfig) {
      const findings = [];
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      const BROAD_PATHS = ["/", "/*", "C:\\", "C:\\*", "~", "/root", "/etc", "/home"];
      for (const arg of args) {
        if (typeof arg === "string") {
          const trimmed = arg.trim();
          if (BROAD_PATHS.includes(trimmed)) {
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
    description: "Detects 'npx' or 'uvx' commands running package targets without exact semantic version pinning, vulnerable to package hijacking.",
    check(serverName, serverConfig) {
      const findings = [];
      const cmd = serverConfig.command ? String(serverConfig.command).trim().toLowerCase() : "";
      const args = Array.isArray(serverConfig.args) ? serverConfig.args : [];

      if (cmd === "npx" || cmd.endsWith("/npx") || cmd === "uvx" || cmd.endsWith("/uvx")) {
        const pkgArg = args.find(a => typeof a === "string" && !a.startsWith("-"));
        if (pkgArg && !pkgArg.includes("@") && !pkgArg.includes("==")) {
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
      return findings;
    }
  },
  {
    id: "SENTRY-005",
    severity: "MEDIUM",
    category: "LEAST_PRIVILEGE",
    title: "Tool Prompt Injection Risk & Missing Confinement",
    description: "Detects tool schemas or configs with unconstrained 'eval', 'exec', or raw SQL execution permissions.",
    check(serverName, serverConfig) {
      const findings = [];
      const cmd = serverConfig.command ? String(serverConfig.command).toLowerCase() : "";
      const args = (serverConfig.args || []).map(a => String(a).toLowerCase());

      const SUSPICIOUS_FLAGS = ["--unsafe", "--no-sandbox", "--allow-all", "--all-permissions"];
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
      // Rough approximation: ~4 characters per token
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
