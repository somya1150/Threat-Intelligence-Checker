const form = document.getElementById("check-form");
const input = document.getElementById("indicator-input");
const button = document.getElementById("check-btn");
const statusMessage = document.getElementById("status-message");

const reportSection = document.getElementById("report-section");
const reportTitle = document.getElementById("report-title");
const reportMeta = document.getElementById("report-meta");
const reportBadge = document.getElementById("report-badge");
const reportNote = document.getElementById("report-note");
const reportScore = document.getElementById("report-score");
const reportCountry = document.getElementById("report-country");
const reportGeo = document.getElementById("report-geo");
const reportPorts = document.getElementById("report-ports");
const reportVulns = document.getElementById("report-vulns");
const reportTableBody = document.getElementById("report-table-body");

const todayDateEl = document.getElementById("today-date");
const lastCheckedEl = document.getElementById("last-checked");
const nextRecheckEl = document.getElementById("next-recheck");
const recheckStatusEl = document.getElementById("recheck-status");
const recheckBtn = document.getElementById("recheck-btn");
const dateFilter = document.getElementById("date-filter");
const showAllBtn = document.getElementById("show-all-btn");
const historyCount = document.getElementById("history-count");
const availableDatesEl = document.getElementById("available-dates");
const historyBody = document.getElementById("history-body");

const mapEl = document.getElementById("geo-map");
const mapCaption = document.getElementById("map-caption");
const countryChipsEl = document.getElementById("country-chips");

let chartsReady = false;
let latestCountryCounts = [];
let pollTimer = null;
let resizeTimer = null;

function initGoogleCharts() {
  if (!window.google || !window.google.charts) {
    mapCaption.textContent = "Map library could not load offline — showing country counts below.";
    return;
  }
  window.google.charts.load("current", { packages: ["geochart"] });
  window.google.charts.setOnLoadCallback(() => {
    chartsReady = true;
    drawMap(latestCountryCounts);
  });
}

function showMessage(text, isInfo = false) {
  statusMessage.textContent = text;
  statusMessage.classList.remove("hidden");
  statusMessage.classList.toggle("info", isInfo);
}

function hideMessage() {
  statusMessage.textContent = "";
  statusMessage.classList.add("hidden");
  statusMessage.classList.remove("info");
}

function badgeClass(status) {
  if (status === "Flagged") return "badge badge-flagged";
  if (status === "No record") return "badge badge-clean";
  if (status === "Unavailable") return "badge badge-warn";
  return "badge badge-muted";
}

function formatDateTime(isoText) {
  if (!isoText) return "Never";
  const parsed = new Date(isoText);
  if (Number.isNaN(parsed.getTime())) return isoText;
  return parsed.toLocaleString();
}

function formatGeo(geo) {
  if (!geo) return "Unknown";
  const parts = [];
  if (geo.city) parts.push(geo.city);
  if (geo.region) parts.push(geo.region);
  if (geo.country_code) parts.push(geo.country_code);
  const label = parts.join(", ");
  if (label && geo.ip) return `${label} (${geo.ip})`;
  if (label) return label;
  if (geo.ip) return `IP ${geo.ip}`;
  return "Unknown";
}

function formatPorts(portsInfo, shortMode = false) {
  if (!portsInfo) return shortMode ? "--" : "N/A";
  const status = portsInfo.status || "N/A";
  const ports = Array.isArray(portsInfo.ports) ? portsInfo.ports : [];
  if (ports.length > 0) {
    return ports.join(", ");
  }
  if (status === "Unavailable") return "Unavailable";
  if (status === "N/A") return shortMode ? "--" : "N/A (file hash)";
  return shortMode ? "--" : "None seen (Shodan)";
}

function formatVulns(portsInfo) {
  if (!portsInfo || portsInfo.status === "N/A") return "N/A";
  const vulns = Array.isArray(portsInfo.vulns) ? portsInfo.vulns : [];
  if (vulns.length === 0) {
    return portsInfo.status === "Unavailable" ? "Unavailable" : "None";
  }
  if (vulns.length <= 5) return vulns.join(", ");
  return `${vulns.slice(0, 5).join(", ")} (+${vulns.length - 5} more)`;
}

function renderReport(data) {
  reportSection.classList.remove("hidden");
  reportTitle.textContent = data.value;
  reportMeta.textContent = `Type: ${data.type.toUpperCase()} | Checked: ${formatDateTime(data.checked_at)}`;
  reportBadge.textContent = data.overall_status;
  reportBadge.className = badgeClass(data.overall_status);

  if (data.note) {
    reportNote.textContent = data.note;
    reportNote.classList.remove("hidden");
  } else {
    reportNote.textContent = "";
    reportNote.classList.add("hidden");
  }

  reportScore.textContent = String(data.score);
  reportCountry.textContent = (data.geo && data.geo.country_code) || "--";
  reportGeo.textContent = formatGeo(data.geo);
  reportPorts.textContent = formatPorts(data.ports_info, false);
  reportVulns.textContent = formatVulns(data.ports_info);

  reportTableBody.replaceChildren();
  (data.findings || []).forEach((item) => {
    const tr = document.createElement("tr");

    const tdSource = document.createElement("td");
    tdSource.textContent = item.source;

    const tdStatus = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = badgeClass(item.status);
    badge.textContent = item.status;
    tdStatus.appendChild(badge);

    const tdScore = document.createElement("td");
    tdScore.textContent = String(item.score);

    const tdDetail = document.createElement("td");
    tdDetail.textContent = item.detail;

    tr.append(tdSource, tdStatus, tdScore, tdDetail);
    reportTableBody.appendChild(tr);
  });
}

function drawMap(countryCounts) {
  latestCountryCounts = countryCounts || [];
  countryChipsEl.replaceChildren();

  latestCountryCounts.forEach((entry) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = `${entry.country_code}: ${entry.count}`;
    countryChipsEl.appendChild(chip);
  });

  if (latestCountryCounts.length === 0) {
    mapCaption.textContent = "No geolocated IPs or domains saved for this view yet.";
  } else {
    const totalCountries = latestCountryCounts.length;
    mapCaption.textContent = `Showing unique indicators across ${totalCountries} country/region(s).`;
  }

  if (!chartsReady || !window.google || !window.google.visualization) {
    return;
  }

  const rows = [["Country", "Indicators"]];
  latestCountryCounts.forEach((entry) => {
    rows.push([entry.country_code, entry.count]);
  });

  const dataTable = window.google.visualization.arrayToDataTable(rows);
  const options = {
    backgroundColor: "#0d1117",
    datalessRegionColor: "#263042",
    defaultColor: "#38bdf8",
    colorAxis: {
      minValue: 0,
      colors: ["#1e3a5f", "#38bdf8", "#f59e0b", "#ef4444"],
    },
    legend: "none",
  };

  const chart = new window.google.visualization.GeoChart(mapEl);
  chart.draw(dataTable, options);
}

function renderHistory(data) {
  todayDateEl.textContent = data.today_date || "--";
  lastCheckedEl.textContent = formatDateTime(data.last_checked);

  const sched = data.scheduler || {};
  nextRecheckEl.textContent = sched.next_run ? formatDateTime(sched.next_run) : "--";
  recheckStatusEl.textContent = sched.last_summary || (sched.running ? "Running..." : "Idle");
  recheckBtn.disabled = Boolean(sched.running);
  recheckBtn.textContent = sched.running ? "Re-checking..." : "Re-check Saved Items";

  availableDatesEl.replaceChildren();
  (data.available_dates || []).forEach((dt) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip" + (dateFilter.value === dt ? " active" : "");
    btn.textContent = dt;
    btn.addEventListener("click", () => {
      dateFilter.value = dt;
      loadHistory(dt);
    });
    availableDatesEl.appendChild(btn);
  });

  const items = data.items || [];
  historyCount.textContent = `${items.length} record(s)`;
  historyBody.replaceChildren();

  if (items.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "empty-cell";
    td.textContent = dateFilter.value
      ? `No checks found on ${dateFilter.value}.`
      : "No checks saved yet.";
    tr.appendChild(td);
    historyBody.appendChild(tr);
  } else {
    items.forEach((item) => {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = formatDateTime(item.checked_at);

      const tdValue = document.createElement("td");
      tdValue.textContent = item.value;

      const tdType = document.createElement("td");
      tdType.textContent = item.type.toUpperCase();

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = badgeClass(item.overall_status);
      badge.textContent = item.overall_status;
      tdStatus.appendChild(badge);

      const tdScore = document.createElement("td");
      tdScore.textContent = String(item.score);

      const tdPorts = document.createElement("td");
      tdPorts.textContent = formatPorts(item.ports_info, true);

      const tdCountry = document.createElement("td");
      tdCountry.textContent = (item.geo && item.geo.country_code) || "--";

      tr.append(tdTime, tdValue, tdType, tdStatus, tdScore, tdPorts, tdCountry);
      historyBody.appendChild(tr);
    });
  }

  drawMap(data.country_counts || []);

  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  if (sched.running) {
    pollTimer = setTimeout(() => loadHistory(dateFilter.value), 5000);
  }
}

async function loadHistory(selectedDate = "") {
  const qs = selectedDate ? `?date=${encodeURIComponent(selectedDate)}` : "";
  try {
    const response = await fetch(`/api/history${qs}`);
    if (!response.ok) return;
    const data = await response.json();
    renderHistory(data);
  } catch (err) {
    recheckStatusEl.textContent = "Could not load history";
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  hideMessage();
  const value = input.value.trim();
  if (!value) return;

  button.disabled = true;
  button.textContent = "Checking...";

  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value }),
    });
    const data = await response.json();

    if (!response.ok) {
      showMessage(data.detail || "Check failed.");
      return;
    }

    renderReport(data);
    dateFilter.value = "";
    await loadHistory("");
  } catch (err) {
    showMessage("Could not connect to the local server.");
  } finally {
    button.disabled = false;
    button.textContent = "Check";
  }
});

dateFilter.addEventListener("change", () => {
  loadHistory(dateFilter.value);
});

showAllBtn.addEventListener("click", () => {
  dateFilter.value = "";
  loadHistory("");
});

recheckBtn.addEventListener("click", async () => {
  hideMessage();
  recheckBtn.disabled = true;
  try {
    const response = await fetch("/api/recheck", { method: "POST" });
    const data = await response.json();
    showMessage(data.message || "Triggered re-check.", true);
    await loadHistory(dateFilter.value);
  } catch (err) {
    showMessage("Could not start background re-check.");
    recheckBtn.disabled = false;
  }
});

window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => drawMap(latestCountryCounts), 200);
});

initGoogleCharts();
loadHistory("");