"use strict";

const state = {
  report: null,
  baseline: null,
  busy: false,
  category: "All",
  severity: "ALL",
  outcome: "ALL",
  execution: "ALL",
  query: "",
  redacted: true
};

const session = new AbortController();
const exportUrls = new Set();
let deadline = Infinity;
let expiryTimer;
let heartbeatTimer;
let baselineRequest = 0;

function endSession() {
  if (session.signal.aborted) return;
  session.abort();
  window.clearTimeout(expiryTimer);
  window.clearInterval(heartbeatTimer);
  window.clearTimeout(toastTimer);
  for (const address of exportUrls) URL.revokeObjectURL(address);
  exportUrls.clear();
  state.report = null;
  state.baseline = null;
  state.query = "";
  state.redacted = true;
  for (const input of document.querySelectorAll("input")) input.value = "";
  document.body.replaceChildren(
    element("main", "page-content", "SCOPE session ended. Start SCOPE again to open a new dashboard.")
  );
}

function sessionActive() {
  if (Date.now() >= deadline) endSession();
  return !session.signal.aborted;
}

async function sessionFetch(path, options = {}) {
  if (!sessionActive()) throw new Error("Session ended.");
  const started = Date.now();
  try {
    const response = await fetch(new URL(path, window.location.href), {
      ...options, cache: "no-store", credentials: "omit",
      signal: AbortSignal.any([session.signal, AbortSignal.timeout(5000)])
    });
    const remaining = response.headers.get("X-SCOPE-Remaining-Ms");
    if (remaining === null || !/^[0-9]+$/.test(remaining)) throw new Error("Session unavailable.");
    deadline = Math.min(deadline, started + Number(remaining));
    if (!sessionActive()) throw new Error("Session ended.");
    window.clearTimeout(expiryTimer);
    expiryTimer = window.setTimeout(endSession, deadline - Date.now());
    return response;
  } catch (error) {
    endSession();
    throw error;
  }
}

function checkSession() {
  if (sessionActive()) sessionFetch("api/session", {method: "HEAD"}).catch(() => {});
}

const severityOrder = ["HIGH", "MEDIUM", "LOW", "INFO"];
const categoryIcons = {
  Network: "⌁", DNS: "◎", External: "↗", Browser: "◈", Host: "▣", Endpoint: "⊕", Engine: "!"
};

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function countSeverities(items) {
  const counts = {HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0};
  for (const item of items) {
    if (Object.hasOwn(counts, item.severity)) counts[item.severity] += 1;
  }
  return counts;
}

function setText(id, value) {
  document.getElementById(id).textContent = String(value);
}

function renderOverview() {
  const report = state.report;
  const findings = report.findings || [];
  const applicable = findings.filter((item) => item.execution !== "NOT_APPLICABLE" && item.category !== "Engine");
  const counts = countSeverities(applicable);
  const actionCounts = report.risk_counts;
  const assessment = report.assessment || {
    total_controls: findings.length,
    assessed_controls: findings.length,
    unknown_controls: 0
  };

  const selection = assessment.selection;
  setText("coverageValue", selection.observed_controls + " / " + selection.selected_controls);
  setText("coverageDescription", selection.evaluated_controls + " evaluated; " + selection.informational_controls + " informational; " + selection.unknown_controls + " unknown; " + selection.not_selected_controls + " not selected; " + (assessment.execution?.NOT_APPLICABLE || 0) + " not applicable.");

  const coverageList = document.getElementById("categoryCoverage");
  coverageList.replaceChildren();
  for (const [category, entry] of Object.entries(assessment.categories || {})) {
    const row = element("div", "coverage-row");
    row.append(element("span", "", category));
    row.append(element("strong", "", (entry.total - entry.unknown) + " / " + entry.total));
    coverageList.append(row);
  }

  setText("versionLabel", "SCOPE / v" + report.version);
  setText("highCount", counts.HIGH);
  setText("mediumCount", counts.MEDIUM);
  setText("lowCount", counts.LOW);
  setText("infoCount", counts.INFO);
  setText("scopeLabel", report.external_enabled ? "EXTERNAL LOOKUPS ENABLED" : "LOCAL-FIRST CHECK");
  setText("externalBadge", report.external_enabled
    ? "External lookups explicitly enabled"
    : "External checks disabled");
  setText("privacyState", report.redacted ? "Sensitive values hidden" : "Sensitive values revealed");

  if (!findings.length) {
    setText("heroTitle", "No findings returned");
    setText("heroDescription", "No checks produced results. Review the terminal for errors.");
  } else if (actionCounts.HIGH) {
    setText("heroTitle", "High-priority signals need review");
    setText("heroDescription", "Some assessed controls need attention. Inspect the evidence and network context.");
  } else if (actionCounts.MEDIUM || actionCounts.LOW || actionCounts.INFO) {
    setText("heroTitle", "Some findings need review");
    setText("heroDescription", "Review the flagged settings against your intended privacy model.");
  } else if (selection.observed_controls === 0) {
    setText("heroTitle", "No controls assessed");
    setText("heroDescription", "The available results are inconclusive. Check the execution status of each control.");
  } else if (selection.evaluated_controls === 0) {
    setText("heroTitle", "No controls evaluated");
    setText("heroDescription", "Only informational observations were reported. No security conclusion can be drawn.");
  } else if (selection.unknown_controls > 0) {
    setText("heroTitle", "Audit complete, coverage partial");
    setText("heroDescription", "No prioritized issues were found in the observed controls. Selected checks remain inconclusive.");
  } else {
    setText("heroTitle", "No prioritized findings reported");
    setText("heroDescription", "Completed checks did not report review-required items. This does not prove anonymity or safe routing.");
  }

  const bars = document.getElementById("severityBars");
  bars.replaceChildren();
  const highest = Math.max(1, ...Object.values(counts));
  for (const severity of severityOrder) {
    const row = element("div", "bar-row");
    const top = element("div", "bar-top");
    top.append(element("span", "", severity[0] + severity.slice(1).toLowerCase()));
    top.append(element("strong", "", counts[severity]));
    const track = element("div", "bar-track");
    const fill = element("div", "bar-fill bar-" + severity.toLowerCase());
    fill.style.width = ((counts[severity] / highest) * 100).toFixed(1) + "%";
    track.append(fill);
    row.append(top, track);
    bars.append(row);
  }

  const categories = [...new Set(findings.map((f) => f.category))];
  const ordered = ["Network", "DNS", "External", "Host", "Browser", "Endpoint", "Engine"];
  categories.sort((a, b) => {
    const ai = ordered.indexOf(a);
    const bi = ordered.indexOf(b);
    return (ai < 0 ? 99 : ai) - (bi < 0 ? 99 : bi) || a.localeCompare(b);
  });
  const nav = document.getElementById("categoryNav");
  nav.replaceChildren();
  for (const category of ["All", ...categories]) {
    const button = element("button", "nav-link" + (state.category === category ? " active" : ""));
    button.type = "button";
    button.dataset.category = category;
    button.append(element("span", "nav-symbol", category === "All" ? "▦" : (categoryIcons[category] || "·")));
    button.append(document.createTextNode(category === "All" ? "Overview" : category));
    const count = category === "All"
      ? findings.length
      : findings.filter((finding) => finding.category === category).length;
    button.append(element("span", "nav-count", count));
    button.setAttribute("aria-current", state.category === category ? "page" : "false");
    button.addEventListener("click", () => {
      state.category = category;
      renderOverview();
      renderFindings();
      nav.querySelector(`[data-category="${CSS.escape(category)}"]`)?.focus();
    });
    nav.append(button);
  }

  const alerts = (report.correlation_alerts || []).filter((item) => item.category !== "Summary");
  setText("alertCount", "(" + alerts.length + ")");
  const alertList = document.getElementById("alertList");
  alertList.replaceChildren();
  if (!alerts.length) {
    alertList.append(element("p", "helper-text", "No correlation alerts were generated."));
  } else {
    for (const alert of alerts) {
      const card = element("div", "alert");
      card.append(element("strong", "", alert.title));
      card.append(element("p", "", alert.details));
      alertList.append(card);
    }
  }

  const reveal = document.getElementById("revealButton");
  reveal.disabled = Boolean(report.redaction_locked || state.busy || report.audit.state === "running");
  reveal.setAttribute("aria-pressed", String(!report.redacted));
  reveal.title = report.redaction_locked ? "Redaction locked by --redact" : "Toggle sensitive value visibility";
  setText("revealLabel", report.redaction_locked
    ? "Redaction locked" : report.redacted ? "Reveal values" : "Hide values");
}

function renderFindings() {
  const all = state.report.findings || [];
  const query = state.query.trim().toLowerCase();
  const visible = all.filter((item) => (
    (state.category === "All" || item.category === state.category) &&
    (state.severity === "ALL" || item.severity === state.severity) &&
    (state.outcome === "ALL" || item.outcome === state.outcome) &&
    (state.execution === "ALL" || item.execution === state.execution) &&
    (!query || [item.control_id, item.title, item.category, item.status, item.details]
      .join(" ").toLowerCase().includes(query))
  )).sort((a, b) =>
    severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) ||
    a.category.localeCompare(b.category) ||
    a.title.localeCompare(b.title)
  );

  setText("findingCount", "(" + visible.length + ")");
  const list = document.getElementById("findingsList");
  list.replaceChildren();

  if (!visible.length) {
    list.append(element("p", "empty-state", "No findings match your filters."));
    return;
  }

  for (const item of visible) {
    const row = element("article", "finding");
    const top = element("div", "finding-top");
    top.append(element("div", "finding-glyph", categoryIcons[item.category] || "•"));

    const main = element("div", "finding-main");
    main.append(element("div", "finding-category", [item.control_id, item.category.toUpperCase()].filter(Boolean).join(" / ")));
    main.append(element("div", "finding-title", item.title));
    main.append(element("div", "finding-status", item.status));
    if (item.execution && item.execution !== "COMPLETED") main.append(element("div", "finding-category", item.execution.replaceAll("_", " ")));
    top.append(main);
    const tags = element("div", "tag-stack");
    const outcome = item.outcome || "INFO";
    tags.append(element("span", "outcome-tag outcome-" + outcome.toLowerCase(), outcome));
    tags.append(element("span", "severity-tag severity-" + item.severity.toLowerCase(), item.severity));
    top.append(tags);
    row.append(top);

    if (item.details || item.evidence) {
      const detail = element("details");
      detail.append(element("summary", "", "Details & interpretation"));
      const body = element("div", "detail-body", item.details || "No explanation provided.");
      if (item.evidence) {
        body.append(element("div", "detail-evidence", "Evidence: " + item.evidence));
      }
      detail.append(body);
      row.append(detail);
    }
    list.append(row);
  }
}

async function loadReport(redacted) {
  const response = await sessionFetch("api/report?redact=" + (redacted ? "1" : "0"));
  if (!response.ok) throw new Error("The local report could not be loaded (" + response.status + ").");
  const report = await response.json();
  if (!sessionActive()) return;
  if (!Array.isArray(report.findings) || !Array.isArray(report.correlation_alerts)) {
    throw new Error("Unexpected SCOPE report structure.");
  }
  state.report = report;
  state.redacted = report.redacted;
  renderOverview();
  renderFindings();
  renderSession();
}

function renderSession() {
  const {audit, comparison, history} = state.report;
  const running = audit.state === "running";
  const progress = document.getElementById("auditProgress");
  const button = document.getElementById("auditButton");
  button.disabled = state.busy || running || !audit.can_run;
  document.getElementById("revealButton").disabled = state.busy || running || state.report.redaction_locked;
  document.getElementById("exportButton").disabled = state.busy || running;
  document.getElementById("printButton").disabled = state.busy || running;
  progress.hidden = !running;
  if (audit.total > 0) {
    progress.max = audit.total;
    progress.value = audit.completed;
  } else {
    progress.removeAttribute("value");
  }
  setText("auditStatus", running
    ? "Running audit: " + audit.completed + " / " + audit.total + " groups. Showing the previous report."
    : audit.state === "error" ? "Audit failed. Previous report retained."
    : "Completed audit #" + audit.revision);
  const changes = document.getElementById("changeList");
  changes.replaceChildren();
  if (!comparison.length) {
    changes.append(element("p", "helper-text", audit.revision === 1
      ? "Run another audit to compare control states." : "No control-state changes detected."));
  }
  const format = (value) => value ? [value.outcome, value.severity, value.execution].join(" / ") : "Not reported";
  for (const change of comparison) {
    const row = element("div", "session-row");
    row.append(element("strong", "", change.control_id));
    row.append(element("span", "", format(change.before) + " → " + format(change.after)));
    changes.append(row);
  }
  renderBaseline();
  const list = document.getElementById("historyList");
  list.replaceChildren();
  for (const entry of [...history].reverse()) {
    const row = element("div", "session-row");
    row.append(element("strong", "", "Audit #" + entry.revision));
    row.append(element("span", "", entry.assessed + "/" + entry.total + " assessed · "
      + Object.values(entry.risk_counts).reduce((a, b) => a + b, 0) + " review items · "
      + entry.changed + " changes"));
    list.append(row);
  }
}

function controlStates(items) {
  const values = new Map();
  for (const item of items) {
    if (!item || typeof item.control_id !== "string") {
      throw new Error("Invalid control record.");
    }
    if (!item.control_id) continue;
    if (!/^(NET|DNS|EXT|HST|BRW|LNX|WIN)-[0-9]{3}$/.test(item.control_id)) {
      throw new Error("Invalid control ID.");
    }
    if (!["PASS", "REVIEW", "FAIL", "UNKNOWN", "INFO"].includes(item.outcome) ||
        !["HIGH", "MEDIUM", "LOW", "INFO"].includes(item.severity) ||
        !["COMPLETED", "SKIPPED", "ERROR", "NOT_APPLICABLE"].includes(item.execution) ||
        typeof item.selected !== "boolean") throw new Error("Invalid control state.");
    if (values.has(item.control_id)) throw new Error("Duplicate control ID.");
    if ((!item.selected || item.execution !== "COMPLETED") && item.outcome !== "UNKNOWN" ||
        (!item.selected && !["SKIPPED", "NOT_APPLICABLE"].includes(item.execution)) ||
        (item.selected && item.execution === "NOT_APPLICABLE")) {
      throw new Error("Inconsistent control state.");
    }
    values.set(item.control_id, [item.outcome, item.severity, item.execution, item.selected].join(" / "));
  }
  return values;
}

function renderBaseline() {
  const list = document.getElementById("baselineChanges");
  list.replaceChildren();
  if (!state.baseline || !state.report) return;
  const current = controlStates(state.report.findings);
  let count = 0;
  for (const id of [...new Set([...state.baseline.keys(), ...current.keys()])].sort()) {
    const before = state.baseline.get(id) || "Not reported";
    const after = current.get(id) || "Not reported";
    if (before === after) continue;
    count += 1;
    const row = element("div", "session-row");
    row.append(element("strong", "", id));
    row.append(element("span", "", before + " → " + after));
    list.append(row);
  }
  setText("baselineStatus", count + " control-state changes compared with the selected report.");
}

document.getElementById("baselineInput").addEventListener("change", async (event) => {
  const input = event.target;
  const file = input.files[0];
  if (!file) return;
  const request = ++baselineRequest;
  try {
    if (file.size > 2_000_000) throw new Error("Report exceeds the 2 MB import limit.");
    const report = JSON.parse(await file.text());
    if (!sessionActive() || request !== baselineRequest) return;
    if (report.tool !== "SCOPE" || report.schema_version !== "1.0" ||
        report.redacted !== true || !Array.isArray(report.findings) ||
        report.findings.length > 500) throw new Error("Select a redacted SCOPE JSON report.");
    if (!report.scope || report.scope.platform !== state.report.scope.platform ||
        report.scope.external_enabled !== state.report.scope.external_enabled) {
      throw new Error("Report platform or audit scope differs.");
    }
    const values = controlStates(report.findings);
    const current = controlStates(state.report.findings);
    if (!values.size || values.size !== current.size ||
        [...values.keys()].some(id => !current.has(id))) {
      throw new Error("Report control catalog differs.");
    }
    state.baseline = values;
    renderBaseline();
  } catch (error) {
    if (!sessionActive() || request !== baselineRequest) return;
    state.baseline = null;
    renderBaseline();
    setText("baselineStatus", error.message === "Report platform or audit scope differs."
      ? error.message : "Could not import a valid redacted SCOPE report.");
  } finally {
    if (request === baselineRequest) input.value = "";
  }
});

document.getElementById("clearBaseline").addEventListener("click", () => {
  ++baselineRequest;
  document.getElementById("baselineInput").value = "";
  state.baseline = null;
  renderBaseline();
  setText("baselineStatus", "No baseline selected.");
});

async function followAudit() {
  while (sessionActive() && state.report?.audit.state === "running") {
    await new Promise((resolve) => window.setTimeout(resolve, 500));
    if (!sessionActive()) return;
    await loadReport(true);
  }
}

let toastTimer;
function showToast(message) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.add("visible");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove("visible"), 3600);
}

document.querySelectorAll(".filter").forEach((button) => {
  button.addEventListener("click", () => {
    state.severity = button.dataset.filter;
    document.querySelectorAll(".filter").forEach((b) => b.classList.toggle("active", b === button));
    if (state.report) renderFindings();
  });
});

document.getElementById("outcomeFilter").addEventListener("change", (event) => {
  state.outcome = event.target.value;
  if (state.report) renderFindings();
});

document.getElementById("executionFilter").addEventListener("change", (event) => {
  state.execution = event.target.value;
  if (state.report) renderFindings();
});

document.getElementById("searchInput").addEventListener("input", (event) => {
  state.query = event.target.value;
  if (state.report) renderFindings();
});

document.getElementById("revealButton").addEventListener("click", async () => {
  if (!sessionActive() || !state.report || state.busy || state.report.audit.state === "running" || state.report.redaction_locked) return;
  const reveal = state.report.redacted;
  state.busy = true;
  renderSession();
  try {
    await loadReport(!reveal);
    if (!sessionActive()) return;
    showToast(reveal ? "Sensitive values are visible on this device." : "Sensitive values hidden.");
  } catch {
    endSession();
  } finally {
    state.busy = false;
    if (sessionActive()) renderSession();
  }
});

document.getElementById("auditButton").addEventListener("click", async () => {
  if (!sessionActive() || !state.report || state.busy || !state.report.audit.can_run || state.report.audit.state === "running") return;
  if (state.report.external_enabled && !window.confirm(
    "Run another audit including external IP and provider lookups?"
  )) return;
  state.busy = true;
  renderSession();
  try {
    const response = await sessionFetch("api/audit", {
      method: "POST", headers: {"X-SCOPE-Action": "audit"}, body: "",
      referrerPolicy: "same-origin"
    });
    if (response.status !== 202 && response.status !== 409) throw new Error("Could not start audit.");
    await loadReport(true);
    await followAudit();
    if (!sessionActive()) return;
    showToast(state.report.audit.state === "error" ? "Audit failed." : "Audit complete.");
  } catch (error) {
    if (sessionActive()) showToast(error.message + " Reload the page to check audit status.");
  } finally {
    state.busy = false;
    if (sessionActive()) renderSession();
  }
});

document.getElementById("exportButton").addEventListener("click", () => {
  if (!sessionActive() || !state.report || state.busy || state.report.audit.state === "running") return;
  if (!state.report.redacted && !window.confirm(
    "This JSON contains sensitive identifiers. Export an unredacted copy?"
  )) return;
  if (!sessionActive()) return;
  const filename = "scope-report-" + (state.report.redacted ? "redacted" : "sensitive") + ".json";
  const blob = new Blob([JSON.stringify(state.report, null, 2)], {type: "application/json"});
  const address = URL.createObjectURL(blob);
  exportUrls.add(address);
  const link = document.createElement("a");
  link.href = address;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(address);
    exportUrls.delete(address);
  }, 1000);
  showToast("Report exported locally as " + filename);
});

document.getElementById("printButton").addEventListener("click", () => {
  if (!sessionActive() || !state.report) return;
  if (!state.report.redacted && !window.confirm(
    "This report contains sensitive identifiers. Print an unredacted copy?"
  )) return;
  if (sessionActive()) window.print();
});

window.addEventListener("pagehide", endSession);
window.addEventListener("pageshow", (event) => {
  if (event.persisted) window.location.reload();
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) checkSession();
});
heartbeatTimer = window.setInterval(checkSession, 5000);
loadReport(true).then(followAudit).catch(endSession);
