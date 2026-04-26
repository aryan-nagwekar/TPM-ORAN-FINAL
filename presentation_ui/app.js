const scenarioList = document.querySelector("#scenarioList");
const pipeline = document.querySelector("#pipeline");
const feedList = document.querySelector("#feedList");
const historyGrid = document.querySelector("#historyGrid");
const systemStatus = document.querySelector("#systemStatus");
const statusCaption = document.querySelector("#statusCaption");
const sourceSwitcher = document.querySelector("#sourceSwitcher");
const sourceCaption = document.querySelector("#sourceCaption");
const runTitle = document.querySelector("#runTitle");
const runDescription = document.querySelector("#runDescription");
const runSource = document.querySelector("#runSource");
const verdictChip = document.querySelector("#verdictChip");
const payloadSummary = document.querySelector("#payloadSummary");
const evidenceSummary = document.querySelector("#evidenceSummary");
const evidenceDiff = document.querySelector("#evidenceDiff");
const resultsPath = document.querySelector("#resultsPath");
const resetButton = document.querySelector("#resetButton");
const autoDemoButton = document.querySelector("#autoDemoButton");
const autoDemoStatus = document.querySelector("#autoDemoStatus");
const vmHealthBadge = document.querySelector("#vmHealthBadge");
const vmHealthTime = document.querySelector("#vmHealthTime");
const vmHealthDetail = document.querySelector("#vmHealthDetail");

const metricSign = document.querySelector("#metricSign");
const metricQuote = document.querySelector("#metricQuote");
const metricVerify = document.querySelector("#metricVerify");
const metricTotal = document.querySelector("#metricTotal");

const stageOrder = [
  "challenge",
  "bundle",
  "integrity",
  "freshness",
  "attestation",
  "verdict",
];

let currentState = null;
let healthPollHandle = null;
let healthPollInFlight = false;

function formatMs(value) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) return "-";
  return `${Number(value).toFixed(3)} ms`;
}

function formatTimestamp(timestampMs) {
  if (!timestampMs) return "";
  return new Date(timestampMs).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function humanizeKey(key) {
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function formatValue(value) {
  if (Array.isArray(value)) {
    return value.map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item))).join(" | ");
  }
  if (typeof value === "object" && value !== null) {
    return JSON.stringify(value);
  }
  if (value === undefined || value === null || value === "") {
    return "—";
  }
  return String(value);
}

function controlsLocked(state) {
  return Boolean(state?.busy || state?.auto_demo?.active);
}

function createDataRows(container, object, emptyMessage = "Live evidence will appear here once a scenario starts.") {
  container.innerHTML = "";
  const entries = Object.entries(object || {});
  if (!entries.length) {
    container.innerHTML = `<div class="empty-state">${emptyMessage}</div>`;
    return;
  }

  entries.forEach(([key, value]) => {
    const row = document.createElement("dl");
    row.className = "data-row";

    const dt = document.createElement("dt");
    dt.textContent = humanizeKey(key);

    const dd = document.createElement("dd");
    dd.textContent = formatValue(value);

    row.append(dt, dd);
    container.appendChild(row);
  });
}

function renderEvidenceDiff(run) {
  evidenceDiff.innerHTML = "";
  const diffs = run?.evidence_diff || [];

  if (!diffs.length) {
    evidenceDiff.innerHTML = `<div class="empty-state">Scenario-specific before/after comparisons will appear here during each attack.</div>`;
    return;
  }

  diffs.forEach((item) => {
    const card = document.createElement("article");
    card.className = "diff-entry";

    const head = document.createElement("div");
    head.className = "diff-head";

    const title = document.createElement("h4");
    title.textContent = item.label || "Evidence change";

    head.appendChild(title);
    if (item.status) {
      const chip = document.createElement("span");
      chip.className = `diff-chip ${item.status}`;
      chip.textContent = item.status;
      head.appendChild(chip);
    }

    const values = document.createElement("div");
    values.className = "diff-values";

    const before = document.createElement("div");
    before.className = "diff-value";
    const beforeLabel = document.createElement("span");
    beforeLabel.textContent = "Before";
    const beforeValue = document.createElement("strong");
    beforeValue.textContent = formatValue(item.before);
    before.append(beforeLabel, beforeValue);

    const after = document.createElement("div");
    after.className = "diff-value";
    const afterLabel = document.createElement("span");
    afterLabel.textContent = "After";
    const afterValue = document.createElement("strong");
    afterValue.textContent = formatValue(item.after);
    after.append(afterLabel, afterValue);

    values.append(before, after);
    card.append(head, values);

    if (item.note) {
      const note = document.createElement("p");
      note.className = "diff-note";
      note.textContent = item.note;
      card.appendChild(note);
    }

    evidenceDiff.appendChild(card);
  });
}

function renderScenarios(state) {
  const template = document.querySelector("#scenarioTemplate");
  scenarioList.innerHTML = "";
  const source = state.sources.find((item) => item.id === state.selected_source);
  const locked = controlsLocked(state);

  state.scenarios.forEach((scenario) => {
    const fragment = template.content.cloneNode(true);
    const card = fragment.querySelector(".scenario-card");
    const theme = fragment.querySelector(".scenario-theme");
    const title = fragment.querySelector("h3");
    const description = fragment.querySelector(".scenario-description");
    const expected = fragment.querySelector(".expected-outcome");
    const button = fragment.querySelector(".run-button");

    card.dataset.theme = scenario.theme;
    theme.textContent = `${scenario.theme} scenario`;
    title.textContent = scenario.label;
    description.textContent = scenario.description;
    expected.textContent = `Expected: ${scenario.expected}`;
    button.disabled = locked;
    button.textContent = locked ? "Busy" : `Launch via ${source?.label ?? "source"}`;
    button.addEventListener("click", () => launchScenario(scenario.id));

    scenarioList.appendChild(fragment);
  });
}

function renderSources(state) {
  sourceSwitcher.innerHTML = "";
  const locked = controlsLocked(state);
  (state.sources || []).forEach((source) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `source-button ${state.selected_source === source.id ? "active" : ""}`;
    button.disabled = locked;
    button.innerHTML = `${source.label}<small>${source.requirements}</small>`;
    button.addEventListener("click", () => setSource(source.id));
    sourceSwitcher.appendChild(button);
  });

  const activeSource = state.sources.find((source) => source.id === state.selected_source);
  sourceCaption.textContent = activeSource
    ? `${activeSource.description} ${activeSource.detail}`
    : "Select a source to choose where the live run should execute.";
}

function renderPipeline(run) {
  pipeline.innerHTML = "";
  const stages = run?.stages || [];

  if (!stages.length) {
    pipeline.innerHTML = `<div class="empty-state">When a scenario runs, each trust gate stage will light up here in order.</div>`;
    return;
  }

  stages.forEach((stage) => {
    const article = document.createElement("article");
    article.className = `pipeline-stage ${stage.status}`;

    const marker = document.createElement("div");
    marker.className = "stage-marker";

    const copy = document.createElement("div");
    copy.className = "stage-copy";

    const title = document.createElement("h3");
    title.textContent = stage.label;

    const detail = document.createElement("p");
    detail.textContent = stage.detail;

    copy.append(title, detail);
    article.append(marker, copy);
    pipeline.appendChild(article);
  });
}

function renderFeed(run) {
  const template = document.querySelector("#feedTemplate");
  feedList.innerHTML = "";
  const entries = run?.feed || [];

  if (!entries.length) {
    feedList.innerHTML = `<div class="empty-state">The threat feed will populate with live producer, attacker, and verifier notes.</div>`;
    return;
  }

  entries.forEach((entry) => {
    const fragment = template.content.cloneNode(true);
    const level = fragment.querySelector(".feed-level");
    const time = fragment.querySelector(".feed-time");
    const title = fragment.querySelector(".feed-title");
    const detail = fragment.querySelector(".feed-detail");

    level.dataset.level = entry.level;
    level.textContent = entry.level;
    time.textContent = formatTimestamp(entry.timestamp_ms);
    title.textContent = entry.title;
    detail.textContent = entry.detail;
    feedList.appendChild(fragment);
  });
}

function renderHistory(state) {
  historyGrid.innerHTML = "";
  const history = state.history || [];

  if (!history.length) {
    historyGrid.innerHTML = `<div class="empty-state">Completed runs will stay here so you can compare attacks during questions.</div>`;
    return;
  }

  history.forEach((entry) => {
    const card = document.createElement("article");
    card.className = "history-card";
    card.innerHTML = `
      <div class="history-chip ${entry.status}">${entry.status}</div>
      <h3>${entry.label}</h3>
      <p>${entry.source_label || "Unknown source"}</p>
      <p>${entry.reason}</p>
      <p style="margin-top: 10px;">Total: ${formatMs(entry.metrics?.total_time_ms)}</p>
      <p>Finished: ${formatTimestamp(entry.ended_at_ms)}</p>
    `;
    historyGrid.appendChild(card);
  });
}

function renderHero(state) {
  const run = state.active_run;
  const autoDemo = state.auto_demo;
  const selectedSource = state.sources.find((source) => source.id === state.selected_source);
  resultsPath.textContent = selectedSource?.id === "vm"
    ? selectedSource.detail
    : `Artifacts: ${state.results_path}`;

  if (!run) {
    systemStatus.textContent = autoDemo?.active ? "Auto Demo Live" : state.busy ? "Running" : "Standby";
    statusCaption.textContent = autoDemo?.active
      ? `Scenario ${autoDemo.current_index}/${autoDemo.total}: ${autoDemo.current_label} via ${autoDemo.source_label}.`
      : state.last_error || "Waiting for a scenario selection.";
    runTitle.textContent = "No scenario running";
    runDescription.textContent = "Choose a scenario to arm the live verifier pipeline.";
    runSource.textContent = `Source: ${selectedSource?.label ?? "Unknown source"}`;
    verdictChip.textContent = "Idle";
    verdictChip.className = "verdict-chip verdict-idle";
    return;
  }

  systemStatus.textContent = autoDemo?.active ? "Auto Demo Live" : state.busy ? "Live Demo Active" : "Ready";
  statusCaption.textContent = autoDemo?.active
    ? `Scenario ${autoDemo.current_index}/${autoDemo.total}: ${autoDemo.current_label} via ${autoDemo.source_label}.`
    : run.reason || run.description;
  runTitle.textContent = run.label;
  runDescription.textContent = run.description;
  runSource.textContent = `Source: ${run.source_label}`;

  const statusClass = run.status === "running" ? "verdict-running" : `verdict-${run.status}`;
  const label = run.status === "accepted"
    ? "Accepted"
    : run.status === "rejected"
      ? "Rejected"
      : run.status === "error"
        ? "Error"
        : "Running";
  verdictChip.textContent = label;
  verdictChip.className = `verdict-chip ${statusClass}`;
}

function renderMetrics(run) {
  const metrics = run?.metrics || {};
  metricSign.textContent = formatMs(metrics.sign_time_ms);
  metricQuote.textContent = formatMs(metrics.quote_time_ms);
  metricVerify.textContent = formatMs(metrics.verify_time_ms);
  metricTotal.textContent = formatMs(metrics.total_time_ms);
}

function renderAutoDemo(state) {
  const autoDemo = state.auto_demo || {};
  const selectedSource = state.sources.find((source) => source.id === state.selected_source);
  const locked = controlsLocked(state);

  if (autoDemo.active) {
    autoDemoButton.disabled = true;
    autoDemoButton.textContent = "Auto Demo Running";
    autoDemoStatus.textContent = `Scenario ${autoDemo.current_index}/${autoDemo.total}: ${autoDemo.current_label} via ${autoDemo.source_label}.`;
    return;
  }

  autoDemoButton.disabled = locked;
  autoDemoButton.textContent = autoDemo.status === "completed" ? "Run Auto Demo Again" : "Start Auto Demo";

  if (autoDemo.status === "completed" && autoDemo.ended_at_ms) {
    autoDemoStatus.textContent = `Last full sequence finished at ${formatTimestamp(autoDemo.ended_at_ms)} via ${autoDemo.source_label}.`;
    return;
  }

  if (autoDemo.status === "error" && autoDemo.ended_at_ms) {
    autoDemoStatus.textContent = `Auto Demo stopped at ${formatTimestamp(autoDemo.ended_at_ms)}. Check the threat feed for the exact failure.`;
    return;
  }

  autoDemoStatus.textContent = `Run ${autoDemo.queue?.join(" → ") || "all four scenarios"} in sequence via ${selectedSource?.label ?? "the selected source"}.`;
}

function renderVmHealth(state) {
  const health = state.vm_health || {};
  const status = health.status || "unknown";
  vmHealthBadge.textContent = health.label || "Health Unknown";
  vmHealthBadge.className = `status-pill health-pill health-${status}`;
  vmHealthDetail.textContent = health.detail || "Run a VM check to confirm SSH reachability and the TPM project path.";
  vmHealthTime.textContent = health.checked_at_ms ? `Checked ${formatTimestamp(health.checked_at_ms)}` : "";
}

function renderState(state) {
  currentState = state;
  renderSources(state);
  renderScenarios(state);
  renderHero(state);
  renderAutoDemo(state);
  renderVmHealth(state);
  renderPipeline(state.active_run);
  renderFeed(state.active_run);
  renderMetrics(state.active_run);
  createDataRows(payloadSummary, state.active_run?.payload_summary || {}, "Scenario focus will appear here once a run starts.");
  createDataRows(evidenceSummary, state.active_run?.evidence || {}, "Raw verifier evidence will appear here during the live run.");
  renderEvidenceDiff(state.active_run);
  renderHistory(state);
  resetButton.disabled = controlsLocked(state);
}

async function launchScenario(scenario) {
  try {
    const response = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, source: currentState?.selected_source }),
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to launch scenario");
    }
    renderState(payload);
  } catch (error) {
    statusCaption.textContent = error.message;
  }
}

async function setSource(source) {
  try {
    const response = await fetch("/api/source", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source }),
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to switch source");
    }
    renderState(payload);
    if (source === "vm") {
      refreshVmHealth(true);
    }
  } catch (error) {
    statusCaption.textContent = error.message;
  }
}

async function launchAutoDemo() {
  try {
    const response = await fetch("/api/auto-demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: currentState?.selected_source }),
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to start Auto Demo");
    }
    renderState(payload);
  } catch (error) {
    statusCaption.textContent = error.message;
  }
}

async function resetDashboard() {
  try {
    const response = await fetch("/api/reset", { method: "POST" });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to reset dashboard");
    }
    renderState(payload);
  } catch (error) {
    statusCaption.textContent = error.message;
  }
}

async function refreshVmHealth(force = false) {
  if (healthPollInFlight) return;
  if (!force && currentState?.selected_source !== "vm") return;

  healthPollInFlight = true;
  try {
    const response = await fetch("/api/health");
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to refresh VM health");
    }
    const mergedState = currentState ? { ...currentState, vm_health: payload } : { vm_health: payload };
    renderState(mergedState);
  } catch (error) {
    vmHealthBadge.textContent = "Health Error";
    vmHealthBadge.className = "status-pill health-pill health-error";
    vmHealthDetail.textContent = error.message;
  } finally {
    healthPollInFlight = false;
  }
}

async function loadInitialState() {
  const response = await fetch("/api/state");
  const payload = await response.json();
  renderState(payload);
  refreshVmHealth(true);
}

function startEventStream() {
  const events = new EventSource("/api/events");
  events.onmessage = (event) => {
    const payload = JSON.parse(event.data);
    renderState(payload.state);
  };
  events.onerror = () => {
    statusCaption.textContent = "Live stream interrupted. Trying to reconnect...";
  };
}

resetButton.addEventListener("click", resetDashboard);
autoDemoButton.addEventListener("click", launchAutoDemo);

loadInitialState();
startEventStream();
healthPollHandle = window.setInterval(() => refreshVmHealth(false), 15000);
