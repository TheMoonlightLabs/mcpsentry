#!/usr/bin/env node
import { McpSentry } from "../src/engine.js";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`
mcpsentry v1.0.0 — Security linter & capability auditor for Model Context Protocol (MCP)

USAGE:
  mcpsentry audit [path/to/claude_desktop_config.json] [options]
  mcpsentry fix [path/to/claude_desktop_config.json] [--write]
  mcpsentry mcp (runs as stdio MCP server)

OPTIONS:
  --format <pretty|json|sarif>   Output format (default: pretty)
  --strict                      Exit with code 1 on any warning
  --write                       Overwrites config file in-place on fix
  --help, -h                    Show this help screen
`);
}

async function handleMcpServer() {
  const sentry = new McpSentry();
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: false
  });

  rl.on("line", (line) => {
    if (!line.trim()) return;
    try {
      const msg = JSON.parse(line);
      if (msg.method === "initialize") {
        const resp = {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: {
              tools: {}
            },
            serverInfo: {
              name: "mcpsentry",
              version: "1.0.0"
            }
          }
        };
        process.stdout.write(JSON.stringify(resp) + "\n");
      } else if (msg.method === "tools/list") {
        const resp = {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            tools: [
              {
                name: "audit_mcp_config",
                description: "Audits an MCP client configuration (e.g. claude_desktop_config.json) for leaked secrets, shell injections, and overprivileged scopes.",
                inputSchema: {
                  type: "object",
                  properties: {
                    configJson: {
                      type: "string",
                      description: "The raw JSON string of the MCP configuration"
                    }
                  },
                  required: ["configJson"]
                }
              },
              {
                name: "generate_mcp_fix",
                description: "Automatically generates safe remediation patches for identified MCP security vulnerabilities.",
                inputSchema: {
                  type: "object",
                  properties: {
                    configJson: {
                      type: "string",
                      description: "The raw JSON string of the MCP configuration"
                    }
                  },
                  required: ["configJson"]
                }
              }
            ]
          }
        };
        process.stdout.write(JSON.stringify(resp) + "\n");
      } else if (msg.method === "tools/call") {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments || {};

        if (toolName === "audit_mcp_config") {
          const auditResult = sentry.audit(toolArgs.configJson);
          const resp = {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(auditResult, null, 2)
                }
              ]
            }
          };
          process.stdout.write(JSON.stringify(resp) + "\n");
        } else if (toolName === "generate_mcp_fix") {
          const fixResult = sentry.generateFix(toolArgs.configJson);
          const resp = {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(fixResult, null, 2)
                }
              ]
            }
          };
          process.stdout.write(JSON.stringify(resp) + "\n");
        } else {
          const resp = {
            jsonrpc: "2.0",
            id: msg.id,
            error: {
              code: -32601,
              message: `Unknown tool: ${toolName}`
            }
          };
          process.stdout.write(JSON.stringify(resp) + "\n");
        }
      } else {
        // Notification or unhandled method
        if (msg.id !== undefined) {
          const resp = {
            jsonrpc: "2.0",
            id: msg.id,
            result: {}
          };
          process.stdout.write(JSON.stringify(resp) + "\n");
        }
      }
    } catch (err) {
      // Non-fatal JSON parse error
    }
  });
}

async function run() {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    process.exit(0);
  }

  const command = args[0];

  if (command === "mcp") {
    await handleMcpServer();
    return;
  }

  if (command === "audit") {
    const filePath = args.find((a, i) => i > 0 && !a.startsWith("-")) || "claude_desktop_config.json";
    const formatIdx = args.indexOf("--format");
    const format = formatIdx !== -1 && args[formatIdx + 1] ? args[formatIdx + 1] : "pretty";
    const strict = args.includes("--strict");

    if (!fs.existsSync(filePath)) {
      console.error(`Error: File not found: ${filePath}`);
      process.exit(1);
    }

    const raw = fs.readFileSync(filePath, "utf-8");
    const sentry = new McpSentry({ strict });
    const result = sentry.audit(raw);

    if (format === "json") {
      console.log(JSON.stringify(result, null, 2));
    } else if (format === "sarif") {
      console.log(JSON.stringify(sentry.toSARIF(result), null, 2));
    } else {
      console.log(`\n🛡️  mcpsentry Audit Report for: ${filePath}`);
      console.log(`────────────────────────────────────────────────────`);
      console.log(`Servers Scanned: ${result.summary.totalServers}`);
      console.log(`Status:          ${result.summary.passed ? "✅ PASSED (No issues)" : "⚠️ ISSUES DETECTED"}`);
      console.log(`Critical:        ${result.summary.critical}`);
      console.log(`High:            ${result.summary.high}`);
      console.log(`Medium:          ${result.summary.medium}`);
      console.log(`Low (Token Tax): ${result.summary.low}`);
      console.log(`────────────────────────────────────────────────────\n`);

      if (result.findings.length > 0) {
        for (const f of result.findings) {
          const badge = f.severity === "CRITICAL" ? "🔴 [CRITICAL]" :
                        f.severity === "HIGH" ? "🟠 [HIGH]" :
                        f.severity === "MEDIUM" ? "🟡 [MEDIUM]" : "🔵 [LOW]";
          console.log(`${badge} ${f.ruleId}: ${f.message}`);
          if (f.fix?.suggestion) {
            console.log(`   💡 Fix: ${f.fix.suggestion}`);
          }
        }
        console.log(`\nRun 'mcpsentry fix ${filePath}' to apply automated remediations.`);
      }
    }

    if (!result.summary.passed) {
      if (strict || result.summary.critical > 0 || result.summary.high > 0) {
        process.exit(1);
      }
    }
    process.exit(0);
  }

  if (command === "fix") {
    const filePath = args.find((a, i) => i > 0 && !a.startsWith("-")) || "claude_desktop_config.json";
    const doWrite = args.includes("--write");

    if (!fs.existsSync(filePath)) {
      console.error(`Error: File not found: ${filePath}`);
      process.exit(1);
    }

    const raw = fs.readFileSync(filePath, "utf-8");
    const sentry = new McpSentry();
    const fixResult = sentry.generateFix(raw);

    console.log(`\n🔧 mcpsentry Fix Summary for: ${filePath}`);
    console.log(`Remediations applied: ${fixResult.appliedFixes.length}`);
    for (const fix of fixResult.appliedFixes) {
      console.log(`  ✓ [${fix.ruleId}] ${fix.server}: ${fix.action}`);
    }

    if (doWrite) {
      fs.writeFileSync(filePath, JSON.stringify(fixResult.fixedConfig, null, 2) + "\n", "utf-8");
      console.log(`\n✅ Successfully updated ${filePath} in-place.`);
    } else {
      console.log("\nPreview of patched configuration (use --write to save in-place):");
      console.log(JSON.stringify(fixResult.fixedConfig, null, 2));
    }
    process.exit(0);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(1);
}

run().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
