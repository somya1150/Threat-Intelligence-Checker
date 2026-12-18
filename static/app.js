let activeFeed = "ip";
let selectedPath = "";
let selectedRisk = "";
let selectedDate = "";

const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c !== null && c !== undefined) node.append(c);
  }
  return node;
};

// Leaflet Map Setup
const map = L.map("threatMap", {
  minZoom: 2,
  maxBounds: [[-85, -180], [85, 180]],
  maxBoundsViscosity: 1.0,
}).setView([20, 10], 2);
L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
  maxZoom: 18,
  noWrap: true,
  attribution: "&copy; OpenStreetMap contributors",
}).addTo(map);
setTimeout(() => map.invalidateSize(), 150);
const markersLayer = L.layerGroup().addTo(map);

const riskColor = (risk) => (risk === "High" ? "#ef4444" : risk === "Medium" ? "#f59e0b" : "#22c55e");

// Navigation
document.getElementById("navDashboard").addEventListener("click", () => {
  document.getElementById("navDashboard").classList.add("active");
  document.getElementById("navManual").classList.remove("active");
  document.getElementById("viewDashboard").classList.remove("hidden");
  document.getElementById("viewManual").classList.add("hidden");
  setTimeout(() => map.invalidateSize(), 100);
});
document.getElementById("navManual").addEventListener("click", () => {
  document.getElementById("navManual").classList.add("active");
  document.getElementById("navDashboard").classList.remove("active");
  document.getElementById("viewManual").classList.remove("hidden");
  document.getElementById("viewDashboard").classList.add("hidden");
});

document.querySelectorAll(".toggle-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".toggle-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    activeFeed = btn.dataset.feed;
    selectedPath = "";
    selectedRisk = "";
    selectedDate = "";
    refreshAll();
  });
});

document.getElementById("snapshotSelect").addEventListener("change", (e) => {
  selectedPath = e.target.value;
  refreshMapAndKpi();
});

document.getElementById("pullFeedBtn").addEventListener("click", async () => {
  const msg = document.getElementById("pullMsg");
  msg.textContent = "Pulling latest feed from GitHub...";
  try {
    const r = await fetch("/api/feeds/pull", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ feed_type: activeFeed }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.detail || "Pull failed");
    msg.textContent = `Queued ${data.feed_path}: ${data.inserted} new / ${data.parsed} parsed.`;
    selectedPath = data.feed_path;
    refreshAll();
  } catch (err) {
    msg.textContent = `Error: ${err.message}`;
  }
});

// Modals
document.getElementById("liveEngineCard").addEventListener("click", () => {
  document.getElementById("telemetryModal").classList.remove("hidden");
  refreshTelemetry();
});
document.getElementById("kpiCard").addEventListener("click", () => {
  document.getElementById("kpiModal").classList.remove("hidden");
  const monthInput = document.getElementById("kpiMonthInput");
  if (!monthInput.value) monthInput.value = new Date().toISOString().slice(0, 7);
  refreshKpiModal();
});
document.querySelectorAll(".close-btn").forEach((btn) => {
  btn.addEventListener("click", () => document.getElementById(btn.dataset.close).classList.add("hidden"));
});
document.getElementById("kpiMonthInput").addEventListener("change", () => refreshKpiModal());
document.querySelectorAll(".kpi-filter").forEach((btn) => {
  btn.addEventListener("click", () => {
    selectedRisk = selectedRisk === btn.dataset.risk ? "" : btn.dataset.risk;
    document.querySelectorAll(".kpi-filter").forEach((b) => b.classList.toggle("active", b.dataset.risk === selectedRisk));
    refreshIocTable();
  });
});
document.getElementById("clearRiskFilter").addEventListener("click", () => {
  selectedRisk = "";
  selectedDate = "";
  document.querySelectorAll(".kpi-filter").forEach((b) => b.classList.remove("active"));
  refreshIocTable();
});

async function refreshFeeds() {
  const [statusRes, histRes] = await Promise.all([
    fetch("/api/feeds/status"),
    fetch(`/api/feeds/history?feed_type=${encodeURIComponent(activeFeed)}`),
  ]);
  const status = await statusRes.json();
  const hist = await histRes.json();
  const info = status[activeFeed] || {};
  const active = info.active;
  document.getElementById("currentCsvLabel").textContent = active ? active.feed_path : "None pulled";
  document.getElementById("feedMetaText").textContent = active
    ? `${active.scanned_count}/${active.total_count} scanned${info.has_newer ? " • Newer file on GitHub" : ""}`
    : "Click below to pull latest feed from GitHub.";

  const sel = document.getElementById("snapshotSelect");
  const prev = selectedPath || (active ? active.feed_path : "");
  sel.replaceChildren();
  for (const f of hist.feeds || []) {
    const opt = el("option", { value: f.feed_path, text: `${f.feed_path} (${f.file_date})` });
    if (f.feed_path === prev) opt.selected = true;
    sel.append(opt);
  }
  if (!selectedPath && active) selectedPath = active.feed_path;
}

async function refreshMapAndKpi() {
  const qp = new URLSearchParams({ feed_type: activeFeed });
  if (selectedPath) qp.set("feed_path", selectedPath);
  const [mapRes, kpiRes] = await Promise.all([
    fetch(`/api/dashboard/map?${qp}`),
    fetch(`/api/dashboard/kpi?${qp}`),
  ]);
  const mapData = await mapRes.json();
  const kpiData = await kpiRes.json();

  document.getElementById("mapSubtitle").textContent = mapData.feed_path
    ? `Active feed: ${mapData.feed_path} • ${mapData.total_tracked} indicators tracked`
    : "Pull a GitHub feed below to start scanning.";

  markersLayer.clearLayers();
  for (const m of mapData.markers || []) {
    const marker = L.circleMarker([m.lat, m.lon], {
      radius: m.risk === "High" ? 8 : m.risk === "Medium" ? 6 : 5,
      color: riskColor(m.risk),
      fillColor: riskColor(m.risk),
      fillOpacity: 0.75,
      weight: 1,
    });
    const popup = el("div", {},
      el("strong", { text: m.ioc }),
      el("div", { text: `${m.risk} (${m.flag_count}/5)` }),
      el("div", { text: [m.city, m.region, m.country_code].filter(Boolean).join(", ") }),
    );
    marker.bindPopup(popup);
    marker.addTo(markersLayer);
  }

  const regionsBox = document.getElementById("topRegionsList");
  regionsBox.replaceChildren();
  if (!(mapData.top_regions || []).length) {
    regionsBox.append(el("div", { className: "muted small", text: "No geo-resolved indicators yet." }));
  } else {
    for (const r of mapData.top_regions) {
      regionsBox.append(el("div", { className: "region-item" },
        el("strong", { text: r.country_code }),
        el("span", { className: "muted small", text: `${r.total} (H:${r.high} M:${r.medium} L:${r.low})` }),
      ));
    }
  }

  document.getElementById("kpiHigh").textContent = kpiData.active.high;
  document.getElementById("kpiMed").textContent = kpiData.active.medium;
  document.getElementById("kpiLow").textContent = kpiData.active.low;
}

async function refreshTelemetry() {
  const res = await fetch("/api/scanner/live");
  const data = await res.json();
  const pct = data.total ? Math.round((data.scanned / data.total) * 100) : 0;

  document.getElementById("sidebarStatus").textContent = data.state.status;
  document.getElementById("engineStateLabel").textContent = data.state.status;
  document.getElementById("engineDetailText").textContent = data.state.current_ioc === "Idle" ? data.state.detail : `Current: ${data.state.current_ioc}`;
  document.getElementById("progressBar").style.width = `${pct}%`;
  document.getElementById("progressCounts").textContent = `${data.scanned} / ${data.total} IOCs`;
  document.getElementById("progressPct").textContent = `${pct}%`;

  document.getElementById("modalEngineTitle").textContent = data.state.status;
  document.getElementById("telCurrent").textContent = data.state.current_ioc;
  document.getElementById("telProgress").textContent = `${data.scanned} / ${data.total} (${pct}%)`;
  document.getElementById("telCache").textContent = `${data.cache_hits} hits • ${data.api_scans} API`;
  document.getElementById("telVerdicts").textContent = `H:${data.high} M:${data.medium} L:${data.low}`;
  document.getElementById("telHashQuota").textContent = `Daily hash quota (UTC): ${data.hashes_today_utc} / ${data.daily_hash_cap}`;

  const stream = document.getElementById("eventStream");
  stream.replaceChildren();
  for (const e of data.events || []) {
    stream.append(el("div", { text: `[${e.ts}] [${e.tag}] ${e.message}` }));
  }

  const latest = document.getElementById("latestScanned");
  latest.replaceChildren();
  for (const x of data.latest || []) {
    latest.append(el("div", {
      text: `${x.ioc} -> ${x.risk} (${x.flag_count}/5) ${x.cache_hit ? "[CACHE]" : "[API]"}`,
    }));
  }
}

async function refreshKpiModal() {
  const month = document.getElementById("kpiMonthInput").value || new Date().toISOString().slice(0, 7);
  const qp = new URLSearchParams({ feed_type: activeFeed, month });
  if (selectedPath) qp.set("feed_path", selectedPath);
  const res = await fetch(`/api/dashboard/kpi?${qp}`);
  const data = await res.json();

  document.getElementById("kpiModalTitle").textContent = `KPI Intelligence Dashboard (${activeFeed.toUpperCase()})`;
  document.getElementById("mHigh").textContent = data.active.high;
  document.getElementById("mMed").textContent = data.active.medium;
  document.getElementById("mLow").textContent = data.active.low;

  const grid = document.getElementById("heatmapGrid");
  grid.replaceChildren();
  for (const d of data.heatmap || []) {
    const cls = d.high > 0 ? "high" : d.medium > 0 ? "med" : d.total > 0 ? "low" : "";
    const dateStr = `${month}-${String(d.day).padStart(2, "0")}`;
    grid.append(el("div", {
      className: `heat-cell ${cls}`,
      text: `${d.day}${d.total ? ` (${d.total})` : ""}`,
      onClick: () => { selectedDate = selectedDate === dateStr ? "" : dateStr; refreshIocTable(); },
    }));
  }

  const ms = data.monthly_status;
  const total = Math.max(ms.total, 1);
  const bars = document.getElementById("monthlyBars");
  bars.replaceChildren();
  for (const [label, key] of [["High Severity", "high"], ["Medium Severity", "medium"], ["Low Severity", "low"]]) {
    const row = el("div", { className: "bar-row" },
      el("div", { className: "row-between" }, el("span", { text: label }), el("strong", { text: String(ms[key]) })),
      el("div", { className: "bar-track" },
        el("div", { className: `bar-fill ${key}`, style: `width:${Math.round((ms[key] / total) * 100)}%` }),
      ),
    );
    bars.append(row);
  }
  document.getElementById("monthlyTotals").textContent = `Total Monthly IOCs: ${ms.total} • Pending: ${ms.pending}`;
  refreshIocTable();
}

async function refreshIocTable() {
  const qp = new URLSearchParams({ feed_type: activeFeed, limit: "200" });
  if (selectedPath && !selectedDate) qp.set("feed_path", selectedPath);
  if (selectedRisk) qp.set("risk", selectedRisk);
  if (selectedDate) qp.set("date", selectedDate);

  document.getElementById("iocTableTitle").textContent =
    `INDICATORS ${selectedDate ? `(${selectedDate})` : ""} ${selectedRisk ? `• ${selectedRisk}` : ""}`;

  const res = await fetch(`/api/iocs?${qp}`);
  const data = await res.json();
  const tbody = document.getElementById("kpiTableBody");
  tbody.replaceChildren();
  for (const row of data.items || []) {
    const loc = [row.city, row.country_code].filter(Boolean).join(", ") || "--";
    const srcText = row.scan_status === "pending"
      ? "Pending"
      : row.cache_hit
        ? `Cached via ${row.cached_from}`
        : "Direct 5-Engine Scan";
    tbody.append(el("tr", {},
      el("td", { text: row.ioc }),
      el("td", { text: loc }),
      el("td", {}, el("span", { className: `badge ${row.risk || "Low"}`, text: row.risk || "Pending" })),
      el("td", { text: row.scan_status === "pending" ? "--" : `${row.flag_count}/5` }),
      el("td", { text: srcText }),
    ));
  }
}

// Manual Scan
document.getElementById("manualForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const val = document.getElementById("manualInput").value.trim();
  const errBox = document.getElementById("manualError");
  const out = document.getElementById("manualResult");
  errBox.classList.add("hidden");
  out.classList.add("hidden");
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value: val }),
    });
    const d = await res.json();
    if (!res.ok) throw new Error(d.detail || "Check failed");

    out.replaceChildren();
    out.append(el("div", { className: "row-between" },
      el("h2", { text: d.ioc }),
      el("span", { className: `badge ${d.risk}`, text: `${d.risk} (${d.flag_count}/5)` }),
    ));
    out.append(el("div", {
      className: "muted small",
      text: `Type: ${d.ioc_type.toUpperCase()} • ${d.cache_hit ? `Cached via ${d.cached_from}` : "Direct 5-Engine Scan"} • Country: ${d.country_code || "--"} • Ports: ${(d.open_ports || []).join(", ") || "--"} • CVEs: ${(d.vulns || []).join(", ") || "None"}`,
    }));
    if (d.note) out.append(el("div", { className: "note-box", text: d.note }));

    const table = el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { text: "Engine" }),
        el("th", { text: "Status" }),
        el("th", { text: "Detail" }),
      )),
      el("tbody", {}, ...(d.engines || []).map((eng) =>
        el("tr", {},
          el("td", { text: eng.source }),
          el("td", {}, el("span", { className: `badge ${eng.status}`, text: eng.status })),
          el("td", { text: eng.detail }),
        )
      )),
    );
    out.append(el("div", { className: "table-wrap" }, table));
    out.classList.remove("hidden");
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  }
});

async function refreshAll() {
  await refreshFeeds();
  await Promise.all([refreshMapAndKpi(), refreshTelemetry()]);
}

refreshAll();
setInterval(() => {
  refreshTelemetry();
  refreshMapAndKpi();
}, 4000);