const state = {
  view: "overview",
  feedGroup: "ip",
  days: 7,
  dateFilter: "",
  calMonth: new Date().toISOString().slice(0, 7),
  barTab: "countries",
  searchType: "all",
  kpiRisk: "",
  kpiDate: "",
  lastBounds: null,
  fittedOnce: false,
  latestOverviewMarkers: [],
};

const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) node.append(c);
  return node;
};

const escHtml = (s) => String(s ?? "")
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const fmtTs = (v) => {
  if (!v) return "";
  const dt = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
};

const relativeTime = (v) => {
  if (!v) return "";
  const dt = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  if (Number.isNaN(dt.getTime())) return "";
  const diff = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} hours ago`;
  return `${Math.floor(diff / 86400)} days ago`;
};

const prioColor = (p) => (p === "Critical" ? "#ef4444" : p === "High" ? "#f97316" : p === "Medium" ? "#f59e0b" : p === "Low" ? "#22c55e" : "#64748b");

function makePriorityMeter(priority) {
  const levels = { Critical: 5, High: 4, Medium: 3, Low: 1, Unknown: 0, Pending: 0 };
  const fill = levels[priority] ?? 0;
  const wrap = el("span", { className: `prio-cell prio-${priority || "Pending"}` });
  const bars = el("span", { className: "pmeter" });
  for (let i = 1; i <= 5; i++) bars.append(el("span", { className: `pbar ${i <= fill ? priority : ""}` }));
  wrap.append(bars, el("span", { text: priority || "Pending" }));
  return wrap;
}

function makeGauge(score, priority) {
  const ns = "http://www.w3.org/2000/svg";
  const r = 34, c = 2 * Math.PI * r;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", "86"); svg.setAttribute("height", "86"); svg.setAttribute("viewBox", "0 0 86 86");
  const bg = document.createElementNS(ns, "circle");
  bg.setAttribute("cx", "43"); bg.setAttribute("cy", "43"); bg.setAttribute("r", r);
  bg.setAttribute("fill", "none"); bg.setAttribute("stroke", "#2a3142"); bg.setAttribute("stroke-width", "7");
  const fg = document.createElementNS(ns, "circle");
  fg.setAttribute("cx", "43"); fg.setAttribute("cy", "43"); fg.setAttribute("r", r);
  fg.setAttribute("fill", "none"); fg.setAttribute("stroke", prioColor(priority)); fg.setAttribute("stroke-width", "7");
  fg.setAttribute("stroke-linecap", "round");
  fg.setAttribute("stroke-dasharray", String(c));
  fg.setAttribute("stroke-dashoffset", String(c * (1 - Math.max(0, Math.min(100, score)) / 100)));
  fg.setAttribute("transform", "rotate(-90 43 43)");
  const txt = document.createElementNS(ns, "text");
  txt.setAttribute("x", "43"); txt.setAttribute("y", "47"); txt.setAttribute("text-anchor", "middle");
  txt.setAttribute("fill", "#e6e9f2"); txt.setAttribute("font-size", "19"); txt.setAttribute("font-weight", "800");
  txt.textContent = String(score);
  const sub = document.createElementNS(ns, "text");
  sub.setAttribute("x", "43"); sub.setAttribute("y", "60"); sub.setAttribute("text-anchor", "middle");
  sub.setAttribute("fill", "#8b95a7"); sub.setAttribute("font-size", "8.5");
  sub.textContent = "/ 100";
  svg.append(bg, fg, txt, sub);
  return svg;
}

/* Dark Leaflet Map */
const map = L.map("overviewMap", {
  minZoom: 2,
  maxBounds: [[-85, -180], [85, 180]],
  maxBoundsViscosity: 1.0,
}).setView([20, 10], 2);
L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
  maxZoom: 18,
  noWrap: true,
  attribution: "&copy; OpenStreetMap &copy; CARTO",
}).addTo(map);
const markersLayer = L.layerGroup().addTo(map);

/* Navigation */
const viewMap = {
  overview: ["navOverview", "viewOverview"],
  checker: ["navChecker", "viewChecker"],
  search: ["navSearch", "viewSearch"],
  feeds: ["navFeeds", "viewFeeds"],
};
function switchView(name) {
  state.view = name;
  for (const [k, [btnId, viewId]] of Object.entries(viewMap)) {
    document.getElementById(btnId).classList.toggle("active", k === name);
    document.getElementById(viewId).classList.toggle("hidden", k !== name);
  }
  if (name === "overview") {
    setTimeout(() => map.invalidateSize(), 120);
    refreshOverview();
  } else if (name === "search") {
    refreshSearch();
  } else if (name === "feeds") {
    refreshFeedsPage();
  }
}
document.getElementById("navOverview").addEventListener("click", () => switchView("overview"));
document.getElementById("navChecker").addEventListener("click", () => switchView("checker"));
document.getElementById("navSearch").addEventListener("click", () => switchView("search"));
document.getElementById("navFeeds").addEventListener("click", () => switchView("feeds"));

/* Modals */
document.querySelectorAll(".close-btn").forEach((b) =>
  b.addEventListener("click", () => document.getElementById(b.dataset.close).classList.add("hidden"))
);
document.getElementById("sidebarEnginePill").addEventListener("click", () => {
  document.getElementById("telemetryModal").classList.remove("hidden");
  refreshTelemetry();
});
document.getElementById("slimEngineCard").addEventListener("click", () => {
  document.getElementById("telemetryModal").classList.remove("hidden");
  refreshTelemetry();
});
document.getElementById("ovKpiBtn").addEventListener("click", () => {
  const mInput = document.getElementById("kpiMonthInput");
  if (!mInput.value) mInput.value = state.calMonth;
  document.getElementById("kpiModal").classList.remove("hidden");
  refreshKpiModal();
});

/* Sidebar Controls */
document.querySelectorAll(".tpill").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".tpill").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    state.days = Number(b.dataset.days);
    state.dateFilter = "";
    state.fittedOnce = false;
    refreshOverview();
    if (state.view === "search") refreshSearch();
  })
);
document.querySelectorAll(".grp-btn").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".grp-btn").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    state.feedGroup = b.dataset.group;
    state.fittedOnce = false;
    refreshOverview();
  })
);

function shiftMonth(delta) {
  const [y, m] = state.calMonth.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1 + delta, 1));
  state.calMonth = dt.toISOString().slice(0, 7);
  refreshOverview();
}
document.getElementById("calPrevBtn").addEventListener("click", () => shiftMonth(-1));
document.getElementById("calNextBtn").addEventListener("click", () => shiftMonth(1));

document.getElementById("tabCountries").addEventListener("click", () => {
  state.barTab = "countries";
  document.getElementById("tabCountries").classList.add("active");
  document.getElementById("tabC2Tags").classList.remove("active");
  refreshOverview();
});
document.getElementById("tabC2Tags").addEventListener("click", () => {
  state.barTab = "c2";
  document.getElementById("tabC2Tags").classList.add("active");
  document.getElementById("tabCountries").classList.remove("active");
  refreshOverview();
});
document.getElementById("fitPinsBtn").addEventListener("click", () => {
  if (state.lastBounds) map.fitBounds(state.lastBounds, { padding: [26, 26], maxZoom: 5 });
});

/* Pull helpers */
async function triggerFeedPull(feedType, days, btnEl) {
  const statusEl = document.getElementById("feedsPullStatus");
  const prevText = btnEl ? btnEl.textContent : "";
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = "Pulling…"; }
  if (statusEl) statusEl.textContent = `Pulling ${feedType.toUpperCase()} (${days} day(s)) from GitHub…`;
  try {
    const r = await fetch("/api/feeds/pull", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ feed_type: feedType, days }),
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || "Pull failed");
    const msg = `Queued ${d.total_inserted} new (${d.total_parsed} parsed) across ${d.pulled_files} file(s). Latest: ${d.latest_path}`;
    if (statusEl) statusEl.textContent = msg;
    document.getElementById("ovSubtitle").textContent = msg;
    state.fittedOnce = false;
    refreshAll();
  } catch (err) {
    if (statusEl) statusEl.textContent = `Error: ${err.message}`;
    document.getElementById("ovSubtitle").textContent = `Pull error: ${err.message}`;
  } finally {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = prevText; }
  }
}
document.getElementById("ovPullLatestBtn").addEventListener("click", (e) => triggerFeedPull(state.feedGroup, 1, e.target));
document.getElementById("ovBackfillBtn").addEventListener("click", (e) => triggerFeedPull(state.feedGroup === "hash" ? "ip" : state.feedGroup, 7, e.target));

/* Export CSV */
function exportCsv(feedType) {
  const qp = new URLSearchParams();
  if (feedType && feedType !== "all") qp.set("feed_type", feedType);
  if (state.dateFilter) qp.set("date", state.dateFilter);
  else if (state.days > 0) qp.set("days", String(state.days));
  const q = document.getElementById("searchInput").value.trim();
  if (state.view === "search" && q) qp.set("q", q);
  const p = document.getElementById("searchPriority").value;
  if (state.view === "search" && p) qp.set("priority", p);
  window.location.href = `/api/export/csv?${qp}`;
}
document.getElementById("ovExportBtn").addEventListener("click", () => exportCsv(state.feedGroup));
document.getElementById("searchExportBtn").addEventListener("click", () => exportCsv(state.searchType));

/* Reports (TXT + Printable PDF HTML) */
function downloadTxtReport(d) {
  const m = d.meta || {};
  const lines = [
    `THREAT INTELLIGENCE INVESTIGATION REPORT`,
    `Indicator: ${d.ioc} (${(d.ioc_type || "").toUpperCase()})`,
    `Priority: ${d.priority || d.risk || "Unknown"} | Heuristic Score: ${d.score_100 ?? m.score_100 ?? 0}/100`,
    `Live API Votes: ${d.flag_count ?? 0} flagged | Sources Responded: ${m.sources_responded ?? 0} of ${m.sources_total ?? (d.engines || []).length}`,
    `C2 Tag / Feed: ${d.c2_tag || "None"} | ${d.source_name || d.feed_path || "Manual Scan"}`,
    `Network / Geo: ${[m.org, m.asn, d.city, d.region, d.country_code].filter(Boolean).join(" | ") || "Unknown"}`,
    `Open Ports (Shodan InternetDB): ${(d.open_ports || []).join(", ") || "None"}`,
    `Known CVEs: ${(d.vulns || []).join(", ") || "None"}`,
    "",
    "SOURCE EVIDENCE:",
    ...(d.engines || []).map((e) => `- ${e.source}: ${e.status} (+${e.points ?? 0} pts) — ${e.detail}`),
    "",
    `Generated: ${new Date().toLocaleString()}`,
    "Boundary: Heuristic triage score only, not a probability of maliciousness. A missing record does not establish safety.",
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/plain" });
  const a = el("a", { href: URL.createObjectURL(blob), download: `report_${d.ioc.replace(/[^a-z0-9.-]/gi, "_")}.txt` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function openPrintableReport(d) {
  const m = d.meta || {};
  const prio = d.priority || d.risk || "Unknown";
  const score = d.score_100 ?? m.score_100 ?? 0;
  const rows = (d.engines || []).map((e) =>
    `<tr><td>${escHtml(e.source)}</td><td><strong>${escHtml(e.status)}</strong></td><td>+${escHtml(e.points ?? 0)}</td><td>${escHtml(e.detail)}</td></tr>`
  ).join("");
  const advice = prio === "Critical" || prio === "High"
    ? "Block or avoid interaction until independently verified through a trusted security channel."
    : prio === "Medium"
      ? "Quarantine and manually verify context before allowing."
      : "Low observed signals. Remember that a missing record does not prove safety.";

  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Report - ${escHtml(d.ioc)}</title>
  <style>body{font-family:system-ui,Segoe UI,sans-serif;max-width:820px;margin:32px auto;color:#111827;line-height:1.45;padding:0 16px}
  h1{margin:0 0 4px;font-size:24px}.sub{color:#4b5563;font-size:13px;margin-bottom:20px}
  .box{border:1px solid #d1d5db;border-radius:8px;padding:14px;margin:14px 0;background:#f9fafb}
  table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
  th,td{border:1px solid #d1d5db;padding:8px;text-align:left}th{background:#f3f4f6}
  .print-btn{background:#2563eb;color:#fff;border:none;border-radius:6px;padding:8px 14px;cursor:pointer;font-weight:600}
  @media print{.print-btn{display:none}}</style></head><body>
  <h1>Threat Intelligence Report</h1>
  <div class="sub">Generated ${escHtml(new Date().toLocaleString())} • Threat Intelligence Checker</div>
  <div class="box"><strong>Indicator:</strong> ${escHtml(d.ioc)} (${escHtml((d.ioc_type || "").toUpperCase())})<br>
  <strong>Verdict:</strong> ${escHtml(prio)} priority • Heuristic score <strong>${escHtml(score)}/100</strong><br>
  <strong>Sources Responded:</strong> ${escHtml(m.sources_responded ?? 0)} of ${escHtml(m.sources_total ?? (d.engines || []).length)} (${escHtml(d.flag_count ?? 0)} live flag(s))<br>
  <strong>Network / Geo:</strong> ${escHtml([m.org, m.asn, d.city, d.country_code].filter(Boolean).join(" • ") || "Unknown")}<br>
  <strong>Open Ports / CVEs:</strong> ${escHtml((d.open_ports || []).join(", ") || "None")} | ${escHtml((d.vulns || []).join(", ") || "None")}</div>
  <h3>Source Evidence</h3>
  <table><thead><tr><th>Source</th><th>Status</th><th>Points</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table>
  <div class="box"><strong>Recommended action:</strong> ${escHtml(advice)}</div>
  <p class="sub">Note: Heuristic score supports preliminary security triage only and is not a probability of maliciousness. A missing record cannot establish safety.</p>
  <button class="print-btn" onclick="window.print()">Print or Save as PDF</button></body></html>`;
  const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function renderInvestigation(container, d, onRescanned) {
  container.replaceChildren();
  const m = d.meta || {};
  const prio = d.priority || d.risk || "Unknown";
  const score = d.score_100 ?? m.score_100 ?? 0;
  const vt = m.vt_stats || {};
  const engines = d.engines || [];
  const responded = m.sources_responded ?? engines.filter((e) => ["Flagged", "No record"].includes(e.status)).length;
  const totalSrc = m.sources_total ?? engines.filter((e) => e.source !== "Criminal IP C2 Daily" && e.source !== "Criminal IP Phishing" && e.source !== "Malicious Hash List").length;
  const advice = (prio === "Critical" || prio === "High")
    ? "Significant threat warning reported. Avoid interaction and verify via a trusted channel."
    : prio === "Medium"
      ? "Partial or feed-level evidence found. Quarantine and review manually before trusting."
      : prio === "Unknown"
        ? "Sources could not respond. Check API keys or network and re-scan before deciding."
        : "Low observed signals. A missing record does not establish safety.";

  const rescanBtn = d.id
    ? el("button", {
        className: "btn-ghost",
        type: "button",
        text: "Scan now",
        onClick: async (e) => {
          e.target.disabled = true;
          e.target.textContent = "Scanning…";
          try {
            const r = await fetch(`/api/iocs/${d.id}/rescan`, { method: "POST" });
            const fresh = await r.json();
            if (!r.ok) throw new Error(fresh.detail || "Rescan failed");
            renderInvestigation(container, fresh, onRescanned);
            if (onRescanned) onRescanned(fresh);
          } catch (err) {
            e.target.textContent = `Error: ${err.message}`;
          }
        },
      })
    : null;

  container.append(
    el("div", { className: "rep-header" },
      el("div", {},
        el("div", { className: "panel-label", text: `${(d.ioc_type || "").toUpperCase()} REPORT${d.c2_tag ? ` • ${d.c2_tag}` : ""}` }),
        el("div", { className: "rep-ioc", text: d.ioc }),
        el("div", { className: "muted small", text: [m.org, m.asn, d.city, d.country_code].filter(Boolean).join(" • ") || "No ASN / geolocation resolved" }),
      ),
      el("div", { className: "top-actions" },
        rescanBtn,
        el("button", { className: "btn-ghost", type: "button", text: "Get report (.txt)", onClick: () => downloadTxtReport(d) }),
        el("button", { className: "btn-primary", type: "button", text: "Print / PDF", onClick: () => openPrintableReport(d) }),
      ),
    ),
  );

  if (d.note) container.append(el("div", { className: "note-box", text: d.note }));

  container.append(
    el("div", { className: "rep-grid" },
      el("div", { className: "gauge-card" },
        makeGauge(score, prio),
        el("div", {},
          el("div", { className: "panel-label", text: "RISK PRIORITY (HEURISTIC)" }),
          el("div", { style: "margin-bottom:6px" }, makePriorityMeter(prio)),
          el("div", { className: "muted small", text: advice }),
        ),
      ),
      el("div", { className: "subpanel" },
        el("div", { className: "card-head", style: "margin-bottom:4px" },
          el("span", { className: "panel-label", text: "VIRUSTOTAL VERDICTS" }),
          el("span", { className: "muted small", text: `${responded} of ${totalSrc} sources responded` }),
        ),
        el("div", { className: "vt-grid" },
          el("div", { className: "vt-cell mal" }, el("strong", { text: String(vt.malicious ?? "--") }), el("span", { className: "tl-sub", text: "Malicious" })),
          el("div", { className: "vt-cell susp" }, el("strong", { text: String(vt.suspicious ?? "--") }), el("span", { className: "tl-sub", text: "Suspicious" })),
          el("div", { className: "vt-cell" }, el("strong", { text: String(vt.undetected ?? "--") }), el("span", { className: "tl-sub", text: "Undetected" })),
          el("div", { className: "vt-cell harm" }, el("strong", { text: String(vt.harmless ?? "--") }), el("span", { className: "tl-sub", text: "Harmless" })),
        ),
        el("div", { className: "muted small", text: `Open Ports: ${(d.open_ports || []).join(", ") || "None"} • CVEs: ${(d.vulns || []).join(", ") || "None"}` }),
      ),
    ),
  );

  container.append(
    el("div", { className: "subpanel", style: "margin-bottom:12px" },
      el("div", { className: "panel-label", text: `PROVIDER EVIDENCE • ${d.flag_count ?? 0} LIVE API FLAG(S)${d.cache_hit ? ` • CACHED VIA ${d.cached_from}` : ""}` }),
      el("div", { className: "table-wrap" },
        el("table", {},
          el("thead", {}, el("tr", {},
            el("th", { text: "Source" }), el("th", { text: "Status" }), el("th", { text: "Pts" }), el("th", { text: "Evidence" }),
          )),
          el("tbody", {}, ...engines.map((e) =>
            el("tr", {},
              el("td", { text: e.source }),
              el("td", {}, el("span", { className: `badge ${e.status}`, text: e.status })),
              el("td", { text: e.points ? `+${e.points}` : "0" }),
              el("td", { text: e.detail }),
            )
          )),
        ),
      ),
    ),
  );

  const sightings = m.feed_sightings || [];
  const tlItems = [
    ["First seen", "VirusTotal", m.first_seen],
    ["Latest analysis", "VirusTotal", m.last_analysis],
    ["Record updated", "VirusTotal", m.record_updated],
    ["Feed imported", sightings[0]?.source_name || d.source_name || d.feed_path || "", d.feed_imported_at || sightings[0]?.pulled_at],
    ["Report / check recorded", d.cache_hit ? `Cache (${d.cached_from})` : "Threat Checker", d.scanned_at],
  ].filter(([, , ts]) => Boolean(fmtTs(ts)));

  if (tlItems.length) {
    container.append(
      el("div", { className: "subpanel" },
        el("div", { className: "panel-label", text: "THREAT TIMELINE (LOCAL TIME)" }),
        el("div", { className: "timeline" }, ...tlItems.map(([lbl, src, ts]) =>
          el("div", { className: "tl-item" },
            el("div", {}, el("strong", { text: lbl }), el("div", { className: "tl-sub", text: src })),
            el("div", { style: "text-align:right" },
              el("div", { text: fmtTs(ts) }),
              el("div", { className: "tl-sub", text: relativeTime(ts) }),
            ),
          )
        )),
      ),
    );
  }
}

async function openDetailById(rowId) {
  const modal = document.getElementById("detailModal");
  const body = document.getElementById("detailModalBody");
  body.replaceChildren(el("div", { className: "muted", text: "Loading indicator report…" }));
  modal.classList.remove("hidden");
  try {
    const r = await fetch(`/api/iocs/${rowId}`);
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || "Not found");
    renderInvestigation(body, d, () => { refreshOverview(); if (state.view === "search") refreshSearch(); });
  } catch (err) {
    body.replaceChildren(el("div", { className: "error-box", text: err.message }));
  }
}

/* Render Helpers */
function renderCalendar(calendarDays) {
  const [y, m] = state.calMonth.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, 1));
  document.getElementById("calMonthLabel").textContent = dt.toLocaleString(undefined, { month: "long", year: "numeric", timeZone: "UTC" });
  const startDow = (dt.getUTCDay() + 6) % 7; // Mon=0
  const daysInMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const grid = document.getElementById("calGrid");
  grid.replaceChildren();
  for (let i = 0; i < startDow; i++) grid.append(el("span"));
  for (let d = 1; d <= daysInMonth; d++) {
    const key = `${state.calMonth}-${String(d).padStart(2, "0")}`;
    const info = calendarDays[key];
    const cls = ["cal-day"];
    if (info) cls.push(info.high > 0 ? "has-high" : "has-data");
    if (state.dateFilter === key) cls.push("selected");
    grid.append(el("button", {
      className: cls.join(" "),
      type: "button",
      title: info ? `${info.total} record(s)` : key,
      text: String(d),
      onClick: () => {
        state.dateFilter = state.dateFilter === key ? "" : key;
        state.fittedOnce = false;
        refreshOverview();
        if (state.view === "search") refreshSearch();
      },
    }));
  }
}

function renderIocRow(row, showScore = false) {
  const m = row.meta || {};
  const cov = row.scan_status === "pending" ? "Pending" : `${m.sources_responded ?? 0}/${m.sources_total ?? 0}`;
  const iocCell = el("td");
  if (row.country_code) iocCell.append(el("span", { className: "cc-tag", text: row.country_code }));
  iocCell.append(el("span", { text: row.ioc }));

  const cells = [
    iocCell,
    el("td", { className: "muted", text: row.source_name || row.feed_path }),
    el("td", {}, row.c2_tag ? el("span", { className: "tag-pill", text: row.c2_tag }) : el("span", { className: "muted", text: "—" })),
    el("td", {}, makePriorityMeter(row.scan_status === "pending" ? "Pending" : (row.priority || row.risk))),
  ];
  if (showScore) cells.push(el("td", { text: row.scan_status === "pending" ? "—" : `${row.score_100 ?? 0}/100` }));
  cells.push(
    el("td", { className: "muted", text: cov }),
    el("td", { className: "muted", text: row.file_date || "—" }),
    el("td", { className: "muted", text: "›" }),
  );
  return el("tr", { className: "clickable-row", onClick: () => openDetailById(row.id) }, ...cells);
}

/* Data Loaders */
async function refreshHealth() {
  try {
    const r = await fetch("/api/health");
    const d = await r.json();
    const box = document.getElementById("apiHealthText");
    box.textContent = `${d.keys_configured}/${d.keys_total} API keys loaded`;
    box.classList.toggle("warn", d.keys_configured < d.keys_total);
  } catch {}
}

async function refreshOverview() {
  const qp = new URLSearchParams({ feed_type: state.feedGroup, days: String(state.days || 30), month: state.calMonth });
  if (state.dateFilter) qp.set("date", state.dateFilter);
  const tblQp = new URLSearchParams({ feed_type: state.feedGroup, limit: "25" });
  if (state.dateFilter) tblQp.set("date", state.dateFilter);
  else if (state.days > 0) tblQp.set("days", String(state.days));

  const [ovRes, tblRes] = await Promise.all([
    fetch(`/api/dashboard/overview?${qp}`),
    fetch(`/api/iocs?${tblQp}`),
  ]);
  const ov = await ovRes.json();
  const tbl = await tblRes.json();

  const t = ov.totals;
  const denom = Math.max(t.all_indicators, 1);
  document.getElementById("statAll").textContent = t.all_indicators.toLocaleString();
  document.getElementById("statAllSub").textContent = `Across ${t.feeds_count} feed snapshot(s)`;
  document.getElementById("statIp").textContent = t.ip_count.toLocaleString();
  document.getElementById("statIpSub").textContent = `${Math.round((t.ip_count / denom) * 100)}% of total`;
  document.getElementById("statDomain").textContent = t.domain_count.toLocaleString();
  document.getElementById("statDomainSub").textContent = `${Math.round((t.domain_count / denom) * 100)}% of total`;
  document.getElementById("statHash").textContent = t.hash_count.toLocaleString();
  document.getElementById("statHashSub").textContent = `${Math.round((t.hash_count / denom) * 100)}% of total`;
  document.getElementById("grpIpCount").textContent = t.ip_count.toLocaleString();
  document.getElementById("grpDomainCount").textContent = t.domain_count.toLocaleString();
  document.getElementById("grpHashCount").textContent = t.hash_count.toLocaleString();
  document.getElementById("ovTimestamp").textContent = `Checked ${new Date().toISOString().slice(11, 19)} UTC`;

  renderCalendar(ov.calendar_days || {});

  // Repeat IPs chart
  const rc = document.getElementById("repeatChart");
  rc.replaceChildren();
  const series = ov.repeat_series || [];
  if (!series.length) {
    rc.append(el("div", { className: "muted small", text: "Click Backfill 7 Days to compare repeat indicators across days." }));
    document.getElementById("repeatHeaderCount").textContent = "No multi-day history yet";
  } else {
    const latest = series[series.length - 1];
    document.getElementById("repeatHeaderCount").textContent = `${latest.repeats} of ${latest.total} seen previously (${latest.file_date})`;
    const maxTot = Math.max(...series.map((s) => s.total), 1);
    for (const s of series) {
      const totPct = Math.round((s.total / maxTot) * 100);
      const hitPct = s.total ? Math.round((s.repeats / s.total) * 100) : 0;
      rc.append(el("div", { className: "rep-col" },
        el("span", { className: "rep-num", text: String(s.repeats) }),
        el("div", { className: "rep-bar-wrap", title: `${s.file_date}: ${s.repeats} repeat / ${s.total} total` },
          el("div", { className: "rep-bar-total", style: `height:${totPct}%` },
            el("div", { className: "rep-bar-hit", style: `height:${hitPct}%` }),
          ),
        ),
        el("span", { className: "rep-lbl", text: s.file_date.slice(5) }),
      ));
    }
  }

  // Dark Map Markers
  markersLayer.clearLayers();
  const pts = [];
  for (const mk of ov.markers || []) {
    pts.push([mk.lat, mk.lon]);
    const color = prioColor(mk.priority || mk.risk);
    const circle = L.circleMarker([mk.lat, mk.lon], {
      radius: mk.priority === "Critical" ? 7 : 5,
      color, fillColor: color, fillOpacity: 0.8, weight: 1,
    });
    circle.bindTooltip(`${mk.ioc} • ${mk.priority || mk.risk} (${mk.country_code})`);
    circle.on("click", () => openDetailById(mk.id));
    circle.addTo(markersLayer);
  }
  state.lastBounds = pts.length ? L.latLngBounds(pts) : null;
  if (state.lastBounds && !state.fittedOnce && state.view === "overview") {
    map.fitBounds(state.lastBounds, { padding: [24, 24], maxZoom: 5 });
    state.fittedOnce = true;
  }

  // Horizontal bars
  const bl = document.getElementById("barListBox");
  bl.replaceChildren();
  const items = state.barTab === "countries"
    ? (ov.top_countries || []).map((x) => [x.country_code, x.total])
    : (ov.top_c2_tags || []).map((x) => [x.tag, x.total]);
  if (!items.length) {
    bl.append(el("div", { className: "muted small", text: state.barTab === "countries" ? "No geo-resolved records yet." : "No C2 tags in current filter." }));
  } else {
    const mx = Math.max(...items.map((x) => x[1]), 1);
    for (const [label, cnt] of items) {
      bl.append(el("div", { className: "hbar-item" },
        el("div", { className: "hbar-top" }, el("span", { text: label }), el("strong", { text: String(cnt) })),
        el("div", { className: "hbar-track" }, el("div", { className: "hbar-fill", style: `width:${Math.round((cnt / mx) * 100)}%` })),
      ));
    }
  }

  const tbody = document.getElementById("ovTableBody");
  tbody.replaceChildren();
  if (!(tbl.items || []).length) {
    tbody.append(el("tr", {}, el("td", { colspan: "7", className: "muted", text: "No indicators pulled yet. Click Backfill 7 Days or Pull Latest above." })));
  } else {
    for (const row of tbl.items) tbody.append(renderIocRow(row, false));
  }
}

async function refreshTelemetry() {
  const res = await fetch("/api/scanner/live");
  const d = await res.json();
  const pct = d.total ? Math.round((d.scanned / d.total) * 100) : 0;
  const scanning = d.state.status === "Scanning";

  document.getElementById("sidebarEngineText").textContent = d.state.status;
  document.getElementById("slimEngineStatus").textContent = d.state.status;
  document.getElementById("slimEngineDetail").textContent = d.state.current_ioc === "Idle" ? d.state.detail : `${d.state.current_ioc} • ${d.state.detail}`;
  document.getElementById("slimProgressBar").style.width = `${pct}%`;
  document.getElementById("slimProgressCounts").textContent = `${d.scanned} / ${d.total} (${pct}%)`;
  document.querySelectorAll(".dot").forEach((dot) => dot.classList.toggle("scanning", scanning));

  document.getElementById("modalEngineTitle").textContent = d.state.status;
  document.getElementById("telCurrent").textContent = d.state.current_ioc;
  document.getElementById("telProgress").textContent = `${d.scanned} / ${d.total} (${pct}%)`;
  document.getElementById("telCache").textContent = `${d.cache_hits} hits · ${d.api_scans} API`;
  document.getElementById("telVerdicts").textContent = `H:${d.high} M:${d.medium} L:${d.low}`;
  document.getElementById("telHashQuota").textContent = `Daily hash quota (UTC): ${d.hashes_today_utc} / ${d.daily_hash_cap}`;
  document.getElementById("feedsHashQuota").textContent = `Daily hash quota: ${d.hashes_today_utc} / ${d.daily_hash_cap} UTC`;

  const stream = document.getElementById("eventStream");
  stream.replaceChildren(...(d.events || []).map((e) => el("div", { text: `[${e.ts}] [${e.tag}] ${e.message}` })));

  const latest = document.getElementById("latestScanned");
  latest.replaceChildren(...(d.latest || []).map((x) =>
    el("div", {
      className: "stream-click",
      text: `${x.ioc} → ${x.priority || x.risk} (${x.score_100 ?? 0}/100) ${x.cache_hit ? "[CACHE]" : "[API]"}`,
      onClick: () => openDetailById(x.id),
    })
  ));
}

async function refreshSearch() {
  const qp = new URLSearchParams({ limit: "120" });
  if (state.searchType !== "all") qp.set("feed_type", state.searchType);
  const q = document.getElementById("searchInput").value.trim();
  if (q) qp.set("q", q);
  const p = document.getElementById("searchPriority").value;
  if (p) qp.set("priority", p);
  if (state.dateFilter) qp.set("date", state.dateFilter);
  const res = await fetch(`/api/iocs?${qp}`);
  const d = await res.json();
  document.getElementById("searchResultMeta").textContent = `Showing ${(d.items || []).length} of ${d.total} matching indicator(s) — click any row to open full report`;
  const tbody = document.getElementById("searchTableBody");
  tbody.replaceChildren(...(d.items || []).map((row) => renderIocRow(row, true)));
}

let searchTimer = null;
document.getElementById("searchInput").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(refreshSearch, 220);
});
document.getElementById("searchPriority").addEventListener("change", refreshSearch);
document.querySelectorAll(".spill").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".spill").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    state.searchType = b.dataset.type;
    refreshSearch();
  })
);

async function refreshFeedsPage() {
  const [stRes, hRes] = await Promise.all([fetch("/api/feeds/status"), fetch("/api/feeds/history")]);
  const st = await stRes.json();
  const h = await hRes.json();
  const meta = [
    ["ip", "Criminal IP C2 Daily", "criminalip/C2-Daily-Feed", true],
    ["domain", "Criminal IP Phishing", "criminalip/Daily-Mal-Phishing", true],
    ["hash", "Malicious Hash List", "amitambekar510/Malicious-Hash-Threat-List", false],
  ];
  const grid = document.getElementById("feedsListContainer");
  grid.replaceChildren(...meta.map(([ft, name, repo, canBackfill]) => {
    const active = st[ft]?.active;
    return el("div", { className: "card" },
      el("div", { className: "panel-label", text: ft.toUpperCase() + " FEED" }),
      el("div", { className: "card-title", text: name }),
      el("div", { className: "mono-dim", style: "margin:4px 0 8px", text: repo }),
      el("div", { className: "muted small", style: "margin-bottom:12px", text: active ? `Active: ${active.feed_path} (${active.scanned_count}/${active.total_count} scanned)` : "Not pulled yet" }),
      el("div", { className: "top-actions" },
        el("button", { className: "btn-primary", type: "button", text: "Pull Latest", onClick: (e) => triggerFeedPull(ft, 1, e.target) }),
        canBackfill ? el("button", { className: "btn-ghost", type: "button", text: "Backfill 7 Days", onClick: (e) => triggerFeedPull(ft, 7, e.target) }) : null,
      ),
    );
  }));
  const tbody = document.getElementById("feedHistoryBody");
  tbody.replaceChildren(...(h.feeds || []).map((f) =>
    el("tr", {},
      el("td", { text: f.source_name || f.feed_type.toUpperCase() }),
      el("td", { className: "mono-dim", text: f.feed_path }),
      el("td", { text: f.file_date }),
      el("td", { text: `${f.scanned_count}/${f.total_count}` }),
      el("td", { text: `${f.critical_count || 0} / ${f.high_count} / ${f.medium_count} / ${f.low_count}` }),
    )
  ));
}

async function refreshKpiModal() {
  const month = document.getElementById("kpiMonthInput").value || state.calMonth;
  const qp = new URLSearchParams({ feed_type: state.feedGroup, month });
  const res = await fetch(`/api/dashboard/kpi?${qp}`);
  const d = await res.json();
  document.getElementById("kpiModalTitle").textContent = `KPI Dashboard (${state.feedGroup.toUpperCase()})`;
  document.getElementById("mHigh").textContent = d.active.high;
  document.getElementById("mMed").textContent = d.active.medium;
  document.getElementById("mLow").textContent = d.active.low;

  const grid = document.getElementById("heatmapGrid");
  grid.replaceChildren(...(d.heatmap || []).map((day) => {
    const cls = day.high > 0 ? "high" : day.medium > 0 ? "med" : day.total > 0 ? "low" : "";
    const ds = `${month}-${String(day.day).padStart(2, "0")}`;
    return el("div", {
      className: `heat-cell ${cls}`,
      text: `${day.day}${day.total ? ` (${day.total})` : ""}`,
      onClick: () => { state.kpiDate = state.kpiDate === ds ? "" : ds; refreshKpiTable(); },
    });
  }));

  const ms = d.monthly_status;
  const tot = Math.max(ms.total, 1);
  const bars = document.getElementById("monthlyBars");
  bars.replaceChildren(...[["High / Critical", "high"], ["Medium", "medium"], ["Low", "low"]].map(([lbl, k]) =>
    el("div", { className: "mbar-row" },
      el("div", { className: "card-head", style: "margin:0" }, el("span", { text: lbl }), el("strong", { text: String(ms[k]) })),
      el("div", { className: "mbar-track" }, el("div", { className: `mbar-fill ${k}`, style: `width:${Math.round((ms[k] / tot) * 100)}%` })),
    )
  ));
  document.getElementById("monthlyTotals").textContent = `Monthly total: ${ms.total} • Pending: ${ms.pending}`;
  refreshKpiTable();
}

async function refreshKpiTable() {
  const qp = new URLSearchParams({ feed_type: state.feedGroup, limit: "100" });
  if (state.kpiRisk) qp.set("risk", state.kpiRisk);
  if (state.kpiDate) qp.set("date", state.kpiDate);
  document.getElementById("kpiTableTitle").textContent = `INDICATORS ${state.kpiDate || ""} ${state.kpiRisk || ""}`;
  const res = await fetch(`/api/iocs?${qp}`);
  const d = await res.json();
  const tbody = document.getElementById("kpiTableBody");
  tbody.replaceChildren(...(d.items || []).map((r) => {
    const m = r.meta || {};
    return el("tr", { className: "clickable-row", onClick: () => openDetailById(r.id) },
      el("td", { text: r.ioc }),
      el("td", { text: r.c2_tag || "—" }),
      el("td", { text: [r.city, r.country_code].filter(Boolean).join(", ") || "—" }),
      el("td", {}, makePriorityMeter(r.scan_status === "pending" ? "Pending" : (r.priority || r.risk))),
      el("td", { text: r.scan_status === "pending" ? "—" : `${m.sources_responded ?? 0}/${m.sources_total ?? 0}` }),
      el("td", { text: r.cache_hit ? `Cached via ${r.cached_from}` : "Direct scan" }),
    );
  }));
}
document.getElementById("kpiMonthInput").addEventListener("change", refreshKpiModal);
document.querySelectorAll(".kpi-filter").forEach((b) =>
  b.addEventListener("click", () => {
    state.kpiRisk = state.kpiRisk === b.dataset.risk ? "" : b.dataset.risk;
    document.querySelectorAll(".kpi-filter").forEach((x) => x.classList.toggle("active", x.dataset.risk === state.kpiRisk));
    refreshKpiTable();
  })
);
document.getElementById("clearRiskFilter").addEventListener("click", () => {
  state.kpiRisk = ""; state.kpiDate = "";
  document.querySelectorAll(".kpi-filter").forEach((x) => x.classList.remove("active"));
  refreshKpiTable();
});

/* Local File SHA-256 Hashing */
document.getElementById("fileHashInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const st = document.getElementById("fileHashStatus");
  st.textContent = `Hashing ${file.name} locally…`;
  try {
    const buf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buf);
    const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    document.getElementById("manualInput").value = hex;
    st.textContent = `SHA-256 computed locally for ${file.name} (file was NOT uploaded).`;
  } catch (err) {
    st.textContent = `Could not hash file: ${err.message}`;
  }
});

/* Manual Check with Scanning Pulse */
document.getElementById("manualForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const val = document.getElementById("manualInput").value.trim();
  const force = document.getElementById("forceRefreshCheck").checked;
  const errBox = document.getElementById("manualError");
  const pulse = document.getElementById("scanPulseBox");
  const wrap = document.getElementById("manualReportWrap");
  const btn = document.getElementById("manualSubmitBtn");

  errBox.classList.add("hidden");
  wrap.classList.add("hidden");
  pulse.classList.remove("hidden");
  document.getElementById("scanPulseIoc").textContent = val;
  btn.disabled = true;
  let secs = 0;
  document.getElementById("scanPulseTimer").textContent = "Scanning for threats... 0s";
  const timer = setInterval(() => {
    secs += 1;
    document.getElementById("scanPulseTimer").textContent = `Scanning for threats... ${secs}s`;
  }, 1000);

  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value: val, force_refresh: force }),
    });
    const d = await res.json();
    if (!res.ok) throw new Error(d.detail || "Check failed");
    renderInvestigation(wrap, d, () => { refreshOverview(); });
    wrap.classList.remove("hidden");
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  } finally {
    clearInterval(timer);
    pulse.classList.add("hidden");
    btn.disabled = false;
  }
});

async function refreshAll() {
  await Promise.all([refreshHealth(), refreshOverview(), refreshTelemetry()]);
  if (state.view === "feeds") refreshFeedsPage();
}
refreshAll();
setInterval(() => {
  refreshTelemetry();
  if (state.view === "overview") refreshOverview();
  else if (state.view === "feeds") refreshFeedsPage();
}, 4000);