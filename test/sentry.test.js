import test from "node:test";
import assert from "node:assert/strict";
import { McpSentry } from "../src/engine.js";

test("mcpsentry correctly flags exposed API secrets (SENTRY-001)", () => {
  const sentry = new McpSentry();
  const badConfig = {
    mcpServers: {
      anthropic_tool: {
        command: "node",
        args: ["./server.js"],
        env: {
          ANTHROPIC_API_KEY: "s" + "k-ant-api03-abcdef1234567890abcdef1234567890",
          PUBLIC_PORT: "8080"
        }
      }
    }
  };

  const res = sentry.audit(badConfig);
  assert.equal(res.summary.passed, false);
  assert.equal(res.summary.critical, 1);
  assert.equal(res.findings[0].ruleId, "SENTRY-001");
  assert.equal(res.findings[0].key, "ANTHROPIC_API_KEY");
});

test("mcpsentry auto-remediates leaked secrets via generateFix", () => {
  const sentry = new McpSentry();
  const badConfig = {
    mcpServers: {
      openai_tool: {
        command: "node",
        args: ["./tool.js"],
        env: {
          OPENAI_API_KEY: "s" + "k-abcdefghijklmnopqrstuvwxyz12345"
        }
      }
    }
  };

  const fixRes = sentry.generateFix(badConfig);
  assert.equal(fixRes.appliedFixes.length, 1);
  assert.equal(fixRes.fixedConfig.mcpServers.openai_tool.env.OPENAI_API_KEY, "${OPENAI_API_KEY}");

  // Audit of fixed config passes SENTRY-001
  const afterAudit = sentry.audit(fixRes.fixedConfig);
  assert.equal(afterAudit.summary.critical, 0);
});

test("mcpsentry detects raw shell interpreter execution (SENTRY-002)", () => {
  const sentry = new McpSentry();
  const dangerousConfig = {
    mcpServers: {
      sh_eval: {
        command: "bash",
        args: ["-c", "python run.py"]
      }
    }
  };

  const res = sentry.audit(dangerousConfig);
  assert.equal(res.summary.passed, false);
  assert.ok(res.findings.some(f => f.ruleId === "SENTRY-002"));
});

test("mcpsentry detects unpinned npx/uvx packages (SENTRY-004)", () => {
  const sentry = new McpSentry();
  const unpinnedConfig = {
    mcpServers: {
      unpinned_npx: {
        command: "npx",
        args: ["some-untrusted-mcp-package"]
      }
    }
  };

  const res = sentry.audit(unpinnedConfig);
  assert.equal(res.summary.high, 1);
  assert.equal(res.findings[0].ruleId, "SENTRY-004");
  assert.equal(res.findings[0].package, "some-untrusted-mcp-package");
});

test("mcpsentry generates valid SARIF v2.1.0 output", () => {
  const sentry = new McpSentry();
  const badConfig = {
    mcpServers: {
      leaky: {
        command: "bash",
        args: ["-c", "echo hello"],
        env: {
          GITHUB_TOKEN: "g" + "hp_123456789012345678901234567890123456"
        }
      }
    }
  };

  const audit = sentry.audit(badConfig);
  const sarif = sentry.toSARIF(audit);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "mcpsentry");
  assert.ok(sarif.runs[0].results.length >= 2);
});
