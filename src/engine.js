import { RULES } from "./rules.js";

/**
 * mcpsentry Audit Engine
 */
export class McpSentry {
  constructor(options = {}) {
    this.options = {
      strict: options.strict || false,
      ignoreRules: new Set(options.ignoreRules || [])
    };
  }

  /**
   * Parse configuration object or string
   */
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

  /**
   * Run full audit over an MCP config (e.g. claude_desktop_config.json)
   */
  audit(configInput) {
    const config = this.parseConfig(configInput);
    const mcpServers = config.mcpServers || {};

    const findings = [];
    let totalScannedServers = 0;

    for (const [serverName, serverConfig] of Object.entries(mcpServers)) {
      totalScannedServers++;
      for (const rule of RULES) {
        if (this.options.ignoreRules.has(rule.id)) continue;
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

  /**
   * Generate an automated remediation patch
   */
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

  /**
   * Format findings into standard SARIF v2.1.0 for CI/CD integration
   */
  toSARIF(auditResult) {
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcpsentry",
              version: "1.0.0",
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
