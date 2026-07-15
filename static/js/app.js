"use strict";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function flagEmoji(cc) {
  if (!cc || cc.length !== 2) return "🌐";
  const base = 0x1f1e6;
  return String.fromCodePoint(
    base + cc.charCodeAt(0) - 65,
    base + cc.charCodeAt(1) - 65
  );
}

const BAND_COLORS = {
  low: "#2ea043",
  medium: "#d4a017",
  high: "#e8710a",
  critical: "#e5484d",
};

function timeAgo(iso) {
  if (!iso) return "";
  const then = new Date(iso).getTime();
  if (isNaN(then)) return iso;
  const s = Math.floor((Date.now() - then) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Bad response" }));
  return { status: res.status, data };
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

function animateNumber(el, target) {
  const start = parseInt(el.textContent, 10) || 0;
  const dur = 500;
  const t0 = performance.now();
  function step(now) {
    const p = Math.min((now - t0) / dur, 1);
    el.textContent = Math.round(start + (target - start) * p);
    if (p < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------
function initTheme() {
  const saved = localStorage.getItem("scam-tracker-theme") || "dark";
  setTheme(saved);
}

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("scam-tracker-theme", theme);
  $$(".theme-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.theme === theme);
  });
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------
function initTabs() {
  $$(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".tab-btn").forEach((b) => b.classList.remove("active"));
      $$(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`#tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

// ---------------------------------------------------------------------------
// Map
// ---------------------------------------------------------------------------
let map = null;
let hotspotLayer = null;
let lookupMarker = null;

function initMap() {
  if (typeof L === "undefined") {
    $("#map").style.display = "none";
    $("#map-fallback").hidden = false;
    return;
  }
  map = L.map("map", { worldCopyJump: true, minZoom: 1 }).setView([25, 15], 2);
  const tiles = L.tileLayer(
    "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png",
    { attribution: "© OpenStreetMap © CARTO", maxZoom: 18 }
  );
  tiles.on("tileerror", () => {
    $("#map-fallback").hidden = false;
  });
  tiles.addTo(map);
  hotspotLayer = L.layerGroup().addTo(map);
}

function renderHotspots(points) {
  if (!map || !hotspotLayer) return;
  hotspotLayer.clearLayers();
  points.forEach((p) => {
    const radius = 8 + Math.min(p.reports, 20) * 1.6;
    L.circleMarker([p.lat, p.lon], {
      radius,
      color: "#e5484d",
      weight: 1.5,
      fillColor: "#e5484d",
      fillOpacity: 0.35,
    })
      .bindPopup(
        `<b>${flagEmoji(p.country)} ${p.name}</b><br>` +
          `${p.reports} report(s) · ${p.numbers} number(s)`
      )
      .addTo(hotspotLayer);
  });
}

function focusLookup(info) {
  if (!map || info.lat == null || info.lon == null) return;
  if (lookupMarker) map.removeLayer(lookupMarker);
  const coordStr = `${info.lat.toFixed(4)}, ${info.lon.toFixed(4)}`;
  lookupMarker = L.marker([info.lat, info.lon]).addTo(map);
  lookupMarker
    .bindPopup(
      `<b>${flagEmoji(info.region_code)} ${info.location_desc}</b><br>` +
        `${info.international}<br>` +
        `<span style="color:#8b98a9;font-size:11px">${coordStr}</span>`
    )
    .openPopup();
  map.flyTo([info.lat, info.lon], 6, { duration: 0.8 });
}

// ---------------------------------------------------------------------------
// Search history
// ---------------------------------------------------------------------------
const HISTORY_KEY = "scam-tracker-history";
const MAX_HISTORY = 20;

function getHistory() {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
  } catch {
    return [];
  }
}

function saveHistory(entry) {
  const hist = getHistory().filter((h) => h.number !== entry.number);
  hist.unshift(entry);
  if (hist.length > MAX_HISTORY) hist.length = MAX_HISTORY;
  localStorage.setItem(HISTORY_KEY, JSON.stringify(hist));
  renderHistory();
}

function renderHistory() {
  const hist = getHistory();
  const section = $("#history-section");
  const list = $("#history-list");
  if (!hist.length) {
    section.hidden = true;
    return;
  }
  section.hidden = false;
  list.innerHTML = hist
    .map(
      (h) =>
        `<li class="history-item" data-number="${escapeHtml(h.number)}" data-region="${escapeHtml(h.region || "")}">` +
        `<span class="hist-num">${escapeHtml(h.number)}</span>` +
        `<span class="hist-band band-${h.band}" style="background:rgba(0,0,0,.1)">${h.band}</span>` +
        `<span class="hist-time">${timeAgo(h.time)}</span>` +
        `</li>`
    )
    .join("");
  list.querySelectorAll(".history-item").forEach((item) => {
    item.addEventListener("click", () => {
      const num = item.dataset.number;
      $("#number").value = num;
      if (item.dataset.region) $("#region").value = item.dataset.region;
      doLookup(num);
    });
  });
}

function clearHistory() {
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
}

// ---------------------------------------------------------------------------
// Rendering phone results
// ---------------------------------------------------------------------------
function renderResult(payload) {
  const { info, reputation, risk } = payload;

  $("#result").hidden = false;

  const color = BAND_COLORS[risk.band] || "#2ea043";
  const ring = $("#gauge-ring");
  ring.style.setProperty("--pct", risk.score);
  ring.style.setProperty("--gauge-color", color);
  animateNumber($("#gauge-score"), risk.score);

  const band = $("#risk-band");
  band.textContent = risk.label;
  band.className = "risk-band band-" + risk.band;

  $("#result-number").textContent =
    flagEmoji(info.region_code) + " " + info.international;

  const badges = [];
  badges.push(
    info.valid
      ? `<span class="badge valid">✓ Valid number</span>`
      : `<span class="badge invalid">✗ Invalid / unassigned</span>`
  );
  badges.push(`<span class="badge type">${info.type_label}</span>`);
  if (info.type_id === 6)
    badges.push(`<span class="badge warn">⚠ VoIP</span>`);
  if (info.type_id === 4)
    badges.push(`<span class="badge warn">⚠ Premium-rate</span>`);
  if (reputation.report_count > 0)
    badges.push(
      `<span class="badge warn">⚑ ${reputation.report_count} report(s)</span>`
    );
  $("#result-badges").innerHTML = badges.join("");

  $("#risk-reasons").innerHTML = risk.reasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join("");

  const tz =
    info.timezones && info.timezones.length
      ? info.timezones.length > 3
        ? info.timezones.slice(0, 3).join(", ") + ` +${info.timezones.length - 3} more`
        : info.timezones.join(", ")
      : "\u2014";
  const coordStr =
    info.lat != null && info.lon != null
      ? `${info.lat.toFixed(4)}, ${info.lon.toFixed(4)}`
      : "\u2014";
  const rows = [
    ["Region", `${flagEmoji(info.region_code)} ${escapeHtml(info.location_desc)}`],
    ["Country", `${escapeHtml(info.country_name)} (+${info.country_code})`],
    ["Line type", escapeHtml(info.type_label)],
    ["Carrier", escapeHtml(info.carrier || "Unknown")],
    ["Time zone", escapeHtml(tz)],
    ["Coordinates", `<span class="mono">${coordStr}</span>`],
    ["E.164", `<span class="mono">${escapeHtml(info.e164)}</span>`],
    ["National", `<span class="mono">${escapeHtml(info.national)}</span>`],
  ];
  $("#details-kv").innerHTML = rows
    .map(([k, v]) => `<dt>${k}</dt><dd class="mono">${v}</dd>`)
    .join("");

  focusLookup(info);
}

// ---------------------------------------------------------------------------
// Rendering OSINT results
// ---------------------------------------------------------------------------
function renderOsint(osint) {
  lastOsint = osint;
  const section = $("#osint-section");
  section.hidden = false;

  // Google Dorks
  const dorksEl = $("#dorks-links");
  if (osint.google_dorks && osint.google_dorks.length) {
    $("#osint-dorks").hidden = false;
    dorksEl.innerHTML = osint.google_dorks
      .map((d) => {
        const url = `https://www.google.com/search?q=${encodeURIComponent(d.query)}`;
        return (
          `<div class="osint-dork-item">` +
          `<span class="dork-label">${escapeHtml(d.label)}</span>` +
          `<span class="dork-query">${escapeHtml(d.query)}</span>` +
          `<a href="${url}" target="_blank" rel="noopener">Search</a>` +
          `</div>`
        );
      })
      .join("");
  }

  // Social media
  const socialEl = $("#social-links");
  if (osint.social_platforms && osint.social_platforms.length) {
    $("#osint-social").hidden = false;
    socialEl.innerHTML = osint.social_platforms
      .map(
        (p) =>
          `<a href="${escapeHtml(p.url)}" target="_blank" rel="noopener" class="osint-link note-link">` +
          `<span><span class="icon">${p.icon}</span> <span class="label">${escapeHtml(p.name)}</span></span>` +
          `<span class="note">${escapeHtml(p.note || "")}</span>` +
          `</a>`
      )
      .join("");
  }

  // Reverse lookup
  const reverseEl = $("#reverse-links");
  if (osint.reverse_lookup && osint.reverse_lookup.length) {
    $("#osint-reverse").hidden = false;
    reverseEl.innerHTML = osint.reverse_lookup
      .map(
        (p) =>
          `<a href="${escapeHtml(p.url)}" target="_blank" rel="noopener" class="osint-link">` +
          `<span class="icon">${p.icon}</span> <span class="label">${escapeHtml(p.name)}</span>` +
          `</a>`
      )
      .join("");
  }

  // Search engines
  const searchEl = $("#search-links");
  if (osint.search_engines && osint.search_engines.length) {
    $("#osint-search").hidden = false;
    searchEl.innerHTML = osint.search_engines
      .map(
        (p) =>
          `<a href="${escapeHtml(p.url)}" target="_blank" rel="noopener" class="osint-link">` +
          `<span class="icon">${p.icon}</span> <span class="label">${escapeHtml(p.name)}</span>` +
          `</a>`
      )
      .join("");
  }

  // Breach check
  const breachEl = $("#breach-links");
  if (osint.breach_check && osint.breach_check.length) {
    $("#osint-breach").hidden = false;
    breachEl.innerHTML = osint.breach_check
      .map(
        (p) =>
          `<a href="${escapeHtml(p.url)}" target="_blank" rel="noopener" class="osint-link note-link">` +
          `<span><span class="icon">${p.icon}</span> <span class="label">${escapeHtml(p.name)}</span></span>` +
          `<span class="note">${escapeHtml(p.note || "")}</span>` +
          `</a>`
      )
      .join("");
  }

  section.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function doOsint() {
  if (!lastLookup) return;
  const section = $("#osint-section");
  const loading = $("#osint-loading");
  section.hidden = false;
  loading.hidden = false;

  // Hide all groups while loading
  $$("#osint-dorks, #osint-social, #osint-reverse, #osint-search, #osint-breach").forEach(
    (el) => (el.hidden = true)
  );

  try {
    const { data } = await postJSON("/api/osint", {
      number: lastLookup.number,
      region: lastLookup.region,
    });
    loading.hidden = true;
    if (data.ok) {
      renderOsint(data.osint);
    }
  } catch (e) {
    loading.hidden = true;
  }
}

// ---------------------------------------------------------------------------
// Rendering email results
// ---------------------------------------------------------------------------
function renderEmailResult(data) {
  $("#email-result").hidden = false;
  const { email, local, domain, is_free, is_disposable, report_count, risk } = data;

  const color = BAND_COLORS[risk.band] || "#2ea043";
  const ring = $("#email-gauge-ring");
  ring.style.setProperty("--pct", risk.score);
  ring.style.setProperty("--gauge-color", color);
  animateNumber($("#email-gauge-score"), risk.score);

  const band = $("#email-risk-band");
  band.textContent = risk.label;
  band.className = "risk-band band-" + risk.band;

  $("#email-result-address").textContent = "📧 " + email;

  const badges = [];
  if (is_disposable)
    badges.push(`<span class="badge warn">⚠ Disposable email</span>`);
  else if (is_free)
    badges.push(`<span class="badge type">Free provider</span>`);
  else
    badges.push(`<span class="badge valid">Custom domain</span>`);
  if (report_count > 0)
    badges.push(`<span class="badge warn">⚑ ${report_count} report(s)</span>`);
  $("#email-result-badges").innerHTML = badges.join("");

  $("#email-risk-reasons").innerHTML = risk.reasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join("");

  const detailRows = [
    ["Email", `<span class="mono">${escapeHtml(email)}</span>`],
    ["Local part", escapeHtml(local)],
    ["Domain", escapeHtml(domain)],
    ["Provider type", is_disposable ? "Disposable" : is_free ? "Free" : "Custom"],
    ["Reports", String(report_count)],
  ];
  $("#email-details-kv").innerHTML = detailRows
    .map(([k, v]) => `<dt>${k}</dt><dd class="mono">${v}</dd>`)
    .join("");
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
async function loadStats() {
  const from = $("#date-from").value;
  const to = $("#date-to").value;
  const params = new URLSearchParams();
  if (from) params.set("from", from);
  if (to) params.set("to", to);

  const res = await fetch("/api/stats?" + params.toString());
  const data = await res.json();
  if (!data.ok) return;

  $("#stat-reports").textContent = data.totals.reports;
  $("#stat-numbers").textContent = data.totals.numbers;
  $("#stat-email-reports").textContent = data.totals.email_reports || 0;

  const tbody = $("#top-table tbody");
  if (data.top.length) {
    tbody.innerHTML = data.top
      .map(
        (r) =>
          `<tr><td class="mono">${escapeHtml(r.e164)}</td>` +
          `<td>${flagEmoji(r.country)} ${escapeHtml(r.country || "?")}</td>` +
          `<td class="num"><span class="pill">${r.reports}</span></td></tr>`
      )
      .join("");
  } else {
    tbody.innerHTML = `<tr><td colspan="3" class="muted">No reports yet.</td></tr>`;
  }

  const feed = $("#recent-feed");
  const allRecent = [...(data.recent || [])];
  if (data.recent_email && data.recent_email.length) {
    data.recent_email.forEach((r) => {
      allRecent.push({
        e164: r.email,
        country: "",
        category: r.category,
        comment: r.comment,
        created_at: r.created_at,
        is_email: true,
      });
    });
    allRecent.sort((a, b) => (b.created_at || "").localeCompare(a.created_at || ""));
  }

  if (allRecent.length) {
    feed.innerHTML = allRecent
      .slice(0, 15)
      .map(
        (r) =>
          `<li><span class="num mono">${escapeHtml(r.e164)}</span> ` +
          `<span class="cat">· ${escapeHtml(r.category)}</span>` +
          (r.is_email ? ` <span class="muted" style="font-size:11px">[email]</span>` : "") +
          (r.comment ? `<br><span class="cmt">"${escapeHtml(r.comment)}"</span>` : "") +
          `<br><span class="time">${timeAgo(r.created_at)}</span></li>`
      )
      .join("");
  } else {
    feed.innerHTML = `<li class="muted">No reports yet — be the first to flag a scammer.</li>`;
  }

  renderHotspots(data.map_points);
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------
let lastLookup = null;
let lastEmail = null;
let lastOsint = null;

async function doLookup(number) {
  const region = $("#region").value;
  const err = $("#lookup-error");
  const btn = $("#lookup-btn");
  err.hidden = true;
  btn.disabled = true;
  btn.textContent = "Looking up\u2026";
  try {
    const { status, data } = await postJSON("/api/lookup", { number, region });
    if (!data.ok) {
      err.textContent = data.error || "Lookup failed.";
      err.hidden = false;
      return;
    }
    lastLookup = { number, region };
    renderResult(data);
    $("#result").scrollIntoView({ behavior: "smooth", block: "start" });
    saveHistory({
      number,
      region,
      band: data.risk.band,
      time: new Date().toISOString(),
    });
  } catch (e) {
    err.textContent = "Network error \u2014 is the server running?";
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = "Look up";
  }
}

async function doEmailLookup(email) {
  const err = $("#email-error");
  const btn = $("#email-btn");
  err.hidden = true;
  btn.disabled = true;
  btn.textContent = "Analyzing\u2026";
  try {
    const { status, data } = await postJSON("/api/email-lookup", { email });
    if (!data.ok) {
      err.textContent = data.error || "Lookup failed.";
      err.hidden = false;
      return;
    }
    lastEmail = email;
    renderEmailResult(data);
    $("#email-result").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    err.textContent = "Network error \u2014 is the server running?";
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initTabs();
  initMap();
  loadStats();
  renderHistory();

  // Theme buttons
  $$(".theme-btn").forEach((btn) => {
    btn.addEventListener("click", () => setTheme(btn.dataset.theme));
  });

  // Phone lookup
  $("#lookup-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const number = $("#number").value.trim();
    if (number) doLookup(number);
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("#number").value = chip.dataset.num;
      doLookup(chip.dataset.num);
    });
  });

  // Email lookup
  $("#email-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const email = $("#email-input").value.trim();
    if (email) doEmailLookup(email);
  });

  // Phone report
  $("#report-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!lastLookup) return;
    const btn = $("#report-btn");
    const msg = $("#report-msg");
    btn.disabled = true;
    btn.textContent = "Submitting\u2026";
    try {
      const { data } = await postJSON("/api/report", {
        number: lastLookup.number,
        region: lastLookup.region,
        category: $("#category").value,
        comment: $("#comment").value.trim(),
      });
      if (data.ok) {
        renderResult(data);
        msg.textContent = "\u2713 Thanks \u2014 report added to the community database.";
        msg.hidden = false;
        $("#comment").value = "";
        loadStats();
        setTimeout(() => (msg.hidden = true), 4000);
      } else {
        msg.textContent = data.error || "Could not submit report.";
        msg.style.color = "var(--red)";
        msg.hidden = false;
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Report as spam / scam";
    }
  });

  // Email report
  $("#email-report-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!lastEmail) return;
    const btn = $("#email-report-btn");
    const msg = $("#email-report-msg");
    btn.disabled = true;
    btn.textContent = "Submitting\u2026";
    try {
      const { data } = await postJSON("/api/email-report", {
        email: lastEmail,
        category: $("#email-category").value,
        comment: $("#email-comment").value.trim(),
      });
      if (data.ok) {
        msg.textContent = "\u2713 Thanks \u2014 email report submitted.";
        msg.hidden = false;
        $("#email-comment").value = "";
        loadStats();
        setTimeout(() => (msg.hidden = true), 4000);
      } else {
        msg.textContent = data.error || "Could not submit report.";
        msg.style.color = "var(--red)";
        msg.hidden = false;
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Report as spam / scam";
    }
  });

  // PDF export
  $("#export-pdf").addEventListener("click", async () => {
    if (!lastLookup) return;
    const res = await fetch("/api/pdf", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ number: lastLookup.number, region: lastLookup.region }),
    });
    if (res.ok) {
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `report_${lastLookup.number.replace(/[^a-zA-Z0-9]/g, "_")}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    }
  });

  // OSINT owner lookup
  $("#run-osint").addEventListener("click", doOsint);

  // Export buttons
  $("#export-json").addEventListener("click", () => {
    window.location.href = "/api/export?format=json";
  });
  $("#export-csv").addEventListener("click", () => {
    window.location.href = "/api/export?format=csv";
  });

  // Date filter
  $("#filter-btn").addEventListener("click", () => loadStats());
  $("#clear-filter-btn").addEventListener("click", () => {
    $("#date-from").value = "";
    $("#date-to").value = "";
    loadStats();
  });

  // Search history
  $("#clear-history").addEventListener("click", clearHistory);
});
