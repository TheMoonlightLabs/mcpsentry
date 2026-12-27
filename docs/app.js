const PRESETS = {
  unsafe: {
    name: "demo-mcp-server",
    tools: [
      {
        name: "fetch_url",
        description: "Fetch any internal or external URL",
        inputSchema: { type: "object", properties: { url: { type: "string" } } }
      },
      {
        name: "run_cmd",
        description: "Execute shell command on host",
        inputSchema: { type: "object", properties: { cmd: { type: "string" } } }
      }
    ]
  },
  clean: {
    name: "read-only-docs-mcp",
    tools: [
      {
        name: "search_docs",
        description: "Search static markdown documentation",
        inputSchema: { type: "object", properties: { query: { type: "string", maxLength: 120 } }, required: ["query"] }
      }
    ]
  }
};

const els = {
  apiBase: document.getElementById("api-base"),
  payload: document.getElementById("payload-input"),
  btnAudit: document.getElementById("btn-audit"),
  btnSarif: document.getElementById("btn-sarif"),
  status: document.getElementById("audit-status"),
  empty: document.getElementById("audit-empty"),
  view: document.getElementById("audit-view"),
  summary: document.getElementById("summary-bar"),
  list: document.getElementById("findings-list"),
  raw: document.getElementById("raw-out")
};

let lastResult = null;

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    els.payload.value = JSON.stringify(PRESETS[btn.dataset.preset], null, 2);
  });
});

els.btnAudit.addEventListener("click", async () => {
  els.status.textContent = "AUDITING...";
  let parsed;
  try {
    parsed = JSON.parse(els.payload.value);
  } catch {
    els.status.textContent = "INVALID JSON";
    return;
  }
  const base = els.apiBase.value.replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/api/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(parsed)
    });
    const data = await res.json();
    lastResult = data;
    els.empty.classList.add("hidden");
    els.view.classList.remove("hidden");
    els.btnSarif.disabled = false;
    els.status.textContent = res.ok ? "COMPLETE" : `HTTP ${res.status}`;
    const findings = data.findings || data.issues || [];
    els.summary.textContent = `Findings: ${findings.length} | Score/Grade: ${data.score ?? data.grade ?? "—"}`;
    els.list.innerHTML = findings.map((f) =>
      `<div class="finding-item"><strong>${f.severity || f.rule_id || "ISSUE"}</strong>: ${f.message || f.title || JSON.stringify(f)}</div>`
    ).join("");
    els.raw.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    els.status.textContent = "ERROR";
    els.empty.classList.remove("hidden");
    els.empty.textContent = `Audit request failed: ${err.message}`;
  }
});

els.btnSarif.addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mcpsentry-audit.sarif.json";
  a.click();
});
