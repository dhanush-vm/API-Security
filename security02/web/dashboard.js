"use strict";

const byId = (id) => document.getElementById(id);
const ticketResultKey = "security02.latestTicketResult";
let runs = [];
let comparisonRequest = 0;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function request(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(typeof data?.detail === "string" ? data.detail : "The dashboard request failed. Try again.");
  }
  return data;
}

function table(labels, rows) {
  const wrapper = element("div", undefined, "table-wrap");
  const grid = element("table");
  const header = grid.createTHead().insertRow();
  labels.forEach((label) => {
    const cell = element("th", label);
    cell.scope = "col";
    header.append(cell);
  });
  const body = grid.createTBody();
  rows.forEach((cells) => {
    const row = body.insertRow();
    cells.forEach((value) => row.insertCell().append(value));
  });
  wrapper.append(grid);
  return wrapper;
}

function badge(status) {
  const style = {
    pass: ["Pass", "pass"],
    fail: ["Fail", "fail"],
    error: ["Inconclusive", "error-badge"],
    resolved: ["Resolved", "pass"],
  }[status];
  return element("span", style ? style[0] : status, `badge ${style?.[1] ?? ""}`);
}

function runLabel(run) {
  return `#${run.id} · ${run.revision}`;
}

function localDate(timestamp) {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? timestamp : date.toLocaleString();
}

function updateOptions(select, selected) {
  select.replaceChildren(...runs.map((run) => {
    const option = element("option", runLabel(run));
    option.value = String(run.id);
    return option;
  }));
  select.disabled = runs.length === 0;
  if (!runs.length) select.append(element("option", "No saved runs"));
  if (runs.some((run) => run.id === selected)) select.value = String(selected);
}

function showRun(run) {
  const panel = byId("run-detail");
  if (!run) {
    panel.replaceChildren(element("p", "Select Run checks to create your first report.", "muted"));
    return;
  }
  const info = element("div", undefined, "metadata");
  const report = element("a", "Open text report");
  report.href = `/api/report?id=${run.id}`;
  report.target = "_blank";
  report.rel = "noopener";
  info.append(element("span", localDate(run.timestamp)), element("span", run.source),
    element("span", `${run.suite} · ${run.fixture}`), report);
  const rows = run.results.map((result) => {
    const name = element("div", result.check_id);
    name.append(element("span", result.name, "check-name"));
    return [name, badge(result.status), result.expected, result.observed];
  });
  panel.replaceChildren(info, table(["Check", "Result", "Expected", "Observed"], rows));
  for (const result of run.results.filter((check) => check.status === "fail")) {
    const finding = element("div", undefined, "review-note finding");
    finding.append(element("strong", `${result.check_id} · ${result.severity} severity`),
      element("p", result.remediation));
    panel.append(finding);
  }
}

async function loadRuns(id) {
  runs = await request("/api/runs");
  const latest = runs[0];
  byId("latest").textContent = latest ? `#${latest.id}` : "—";
  byId("latest-note").textContent = latest ? latest.revision : "No saved runs";
  const passed = latest?.results.filter(({ status }) => status === "pass").length;
  byId("passed").textContent = latest ? `${passed}/${latest.results.length}` : "—";
  byId("review-count").textContent = latest ? String(latest.results.length - passed) : "—";
  updateOptions(byId("run-picker"), id ?? latest?.id);
  updateOptions(byId("before"), runs[1]?.id);
  updateOptions(byId("after"), latest?.id);
  byId("before").disabled = byId("after").disabled = byId("compare").disabled = runs.length < 2;
  showRun(runs.find((run) => run.id === Number(byId("run-picker").value)));
}

async function compare(before, after, source) {
  const panel = byId("compare-detail");
  const id = ++comparisonRequest;
  panel.replaceChildren(element("p", "Loading comparison…", "muted"));
  try {
    const params = new URLSearchParams({ before, after, source });
    const data = await request(`/api/compare?${params}`);
    if (id !== comparisonRequest) return;
    const note = element("div", undefined, "review-note");
    note.append(element("strong", source === "demo" ? "Phase 3 · Owner-access remediation" : "Saved run comparison"),
      element("p", `${runLabel(data.before)} compared with ${runLabel(data.after)}`));
    if (source === "demo") {
      note.append(element("p", "The baseline denied legitimate owners. The fix restored owner access while retaining the ownership restriction."));
    }
    const rows = data.checks.map((row) => [row.check_id, badge(row.before), badge(row.after), badge(row.change)]);
    panel.replaceChildren(note, table(["Check", "Before", "After", "Change"], rows));
  } catch (error) {
    if (id !== comparisonRequest) return;
    panel.replaceChildren(element("p", error.message, "error"));
  }
}

async function loadPassive() {
  const panel = byId("passive-detail");
  try {
    const data = await request("/api/passive");
    if (!data.available) {
      panel.replaceChildren(element("p", "No saved passive review is available.", "muted"));
      return;
    }
    const rows = data.review.split(/\r?\n/).filter((line) => /^\| \d/.test(line))
      .map((line) => line.split("|").slice(1, -1).map((cell) => cell.trim().replaceAll("`", "")));
    if (!rows.length) {
      panel.replaceChildren(element("p", "Review the saved text for alert dispositions.", "muted"));
    } else {
      panel.replaceChildren(table(["Rule", "Response", "Risk", "Disposition", "Rationale"], rows));
    }
    const notes = element("details");
    notes.append(element("summary", "Read the review notes"));
    for (const paragraph of data.review.split(/\r?\n\r?\n/).filter((text) => !/^[#|\-]/.test(text))) {
      notes.append(element("p", paragraph.replaceAll("`", "").replaceAll("**", "")));
    }
    panel.append(notes);
    byId("raw-zap").hidden = false;
  } catch (error) {
    panel.replaceChildren(element("p", error.message, "error"));
  }
}

byId("run").addEventListener("click", async () => {
  const button = byId("run");
  const activity = byId("activity");
  button.disabled = true;
  button.textContent = "Running checks…";
  activity.classList.remove("error");
  activity.textContent = "Running the fixed suite against the local ticket lab.";
  try {
    const run = await request("/api/runs", { method: "POST", headers: { "X-Security02-Dashboard": "run" } });
    await loadRuns(run.id);
    activity.textContent = `Run #${run.id} saved.`;
  } catch (error) {
    activity.classList.add("error");
    activity.textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Run checks";
  }
});

function showTicketResult(trial) {
  const accepted = trial.status === 200;
  const detail = accepted
    ? "The API accepted the edit."
    : (trial.response.detail?.[0]?.msg ?? "The API rejected the edit.");
  const summary = element("div", undefined, "review-note");
  summary.append(element("strong", accepted ? "Edit accepted" : "Edit rejected"));
  if (accepted && trial.response.title === trial.saved.title) {
    summary.append(element("p", "Reading the ticket again confirmed the new title was saved."));
  } else if (!accepted && trial.before.title === trial.saved.title) {
    summary.append(element("p", "Reading the ticket again confirmed the original title was kept."));
  }
  byId("ticket-result").replaceChildren(summary, table(["Step", "Result"], [
    ["Before", trial.before.title],
    ["API response", element("span", `HTTP ${trial.status}`, `badge ${accepted ? "pass" : "fail"}`)],
    ["API message", detail],
    ["Saved ticket (read back)", trial.saved.title],
  ]));
}

byId("run-picker").addEventListener("change", (event) => showRun(runs.find((run) => run.id === Number(event.target.value))));
byId("ticket-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("ticket-submit");
  const activity = byId("ticket-activity");
  button.disabled = true;
  activity.hidden = false;
  activity.classList.remove("error");
  activity.textContent = "Checking the ticket edit…";
  try {
    const trial = await request("/api/ticket-trial", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Security02-Dashboard": "run" },
      body: JSON.stringify({ title: byId("ticket-title").value }),
    });
    showTicketResult(trial);
    try {
      sessionStorage.setItem(ticketResultKey, JSON.stringify(trial));
    } catch {
      // The live result remains available when browser storage is blocked.
    }
    activity.hidden = true;
    location.hash = "#ticket-results";
    byId("ticket-results-heading").focus({ preventScroll: true });
  } catch (error) {
    activity.classList.add("error");
    activity.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

byId("compare-form").addEventListener("submit", (event) => {
  event.preventDefault();
  compare(byId("before").value, byId("after").value, "saved");
});
byId("demo").addEventListener("click", () => compare(1, 2, "demo"));

function markSection() {
  const section = location.hash || "#overview";
  document.querySelectorAll("nav a").forEach((link) => {
    link.classList.toggle("active", link.hash === section);
    if (link.hash === section) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  });
}
window.addEventListener("hashchange", markSection);
try {
  const latestTicketResult = sessionStorage.getItem(ticketResultKey);
  if (latestTicketResult) showTicketResult(JSON.parse(latestTicketResult));
} catch {
  // Keep the empty state when no usable result is available in this tab.
}
markSection();
loadRuns().catch((error) => byId("run-detail").replaceChildren(element("p", error.message, "error")));
compare(1, 2, "demo");
loadPassive();
