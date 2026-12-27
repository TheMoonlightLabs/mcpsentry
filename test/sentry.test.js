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

test("mcpsentry flags fine-grained GitHub PATs (github_pat_...)", () => {
  const sentry = new McpSentry();
  const fineGrained = {
    mcpServers: {
      gh_tool: {
        command: "node",
        env: {
          GH_PAT: "git" + "hub_pat_11AAAAAAA0000000000000_1234567890123456789012345678901234567890"
        }
      }
    }
  };
  const res = sentry.audit(fineGrained);
  assert.equal(res.summary.critical, 1);
  assert.equal(res.findings[0].pattern, "GitHub Fine-Grained Personal Access Token");
});

test("mcpsentry allows existing environment variable substitution", () => {
  const sentry = new McpSentry();
  const safeConfig = {
    mcpServers: {
      safe_tool: {
        command: "node",
        env: {
          API_KEY: "${API_KEY}"
        }
      }
    }
  };
  const res = sentry.audit(safeConfig);
  assert.equal(res.summary.passed, true);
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

test("mcpsentry detects env wrapper shells and -lc flags (SENTRY-002 v1.2.0)", () => {
  const sentry = new McpSentry();
  const envShellConfig = {
    mcpServers: {
      env_sh: {
        command: "/usr/bin/env",
        args: ["bash", "-lc", "python run.py"]
      }
    }
  };
  const res = sentry.audit(envShellConfig);
  assert.equal(res.summary.critical, 2); // Flagged as shell interpreter and inline shell flag
  assert.ok(res.findings.every(f => f.ruleId === "SENTRY-002"));
});

test("mcpsentry detects trailing-slash broad directories (SENTRY-003 v1.2.0)", () => {
  const sentry = new McpSentry();
  const trailingSlashConfig = {
    mcpServers: {
      etc_slash: {
        command: "node",
        args: ["./fs.js", "/etc/"]
      }
    }
  };
  const res = sentry.audit(trailingSlashConfig);
  assert.equal(res.summary.high, 1);
  assert.equal(res.findings[0].ruleId, "SENTRY-003");
});

test("mcpsentry detects relative path traversal (SENTRY-003)", () => {
  const sentry = new McpSentry();
  const traversalConfig = {
    mcpServers: {
      traverse: {
        command: "node",
        args: ["./index.js", "../../etc/shadow"]
      }
    }
  };
  const res = sentry.audit(traversalConfig);
  assert.equal(res.summary.high, 1);
  assert.equal(res.findings[0].ruleId, "SENTRY-003");
});

test("mcpsentry detects unpinned scoped npm packages in npx (SENTRY-004)", () => {
  const sentry = new McpSentry();
  const unpinnedScoped = {
    mcpServers: {
      unpinned: {
        command: "npx",
        args: ["@modelcontextprotocol/server-filesystem"]
      }
    }
  };

  const res = sentry.audit(unpinnedScoped);
  assert.equal(res.summary.high, 1);
  assert.equal(res.findings[0].ruleId, "SENTRY-004");
  assert.equal(res.findings[0].package, "@modelcontextprotocol/server-filesystem");
});

test("mcpsentry passes pinned scoped npm packages in npx (SENTRY-004)", () => {
  const sentry = new McpSentry();
  const pinnedScoped = {
    mcpServers: {
      pinned: {
        command: "npx",
        args: ["@modelcontextprotocol/server-filesystem@0.6.2", "/workspace"]
      }
    }
  };

  const res = sentry.audit(pinnedScoped);
  const unpinnedFindings = res.findings.filter(f => f.ruleId === "SENTRY-004");
  assert.equal(unpinnedFindings.length, 0);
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
