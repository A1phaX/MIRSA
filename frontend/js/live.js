// =====================================================
// MIRSA - live mode (v1.12)
// Signed-in staff see REAL data from the Python API (events, alerts, assets, statistics).
// Visitors who are not signed in keep the simulated demo, exactly as before.
// Loaded AFTER dashboard.js (which calls bindLive() at the end of init()).
//
// Still simulated in live mode (no backend source yet): network throughput and system-health
// panels, notifications, and the browser-local incident cases / rules / containment lists.
// =====================================================

"use strict";

const LIVE = {
    api: location.protocol.startsWith("http") ? "" : "http://localhost:8000",
    tokenKey: "mirsa.token",
    userKey: "mirsa.user",
    staffRoles: ["owner", "admin", "analyst", "viewer"],
    socket: null,
    socketOpen: false,
    pollTimer: null,
    debounce: null,
    busy: false,
    events24: [],          // real events from the last 24 hours (for chart bar details)
    events24At: 0,
    eventsTotal24: 0,
    scopeCompany: null,    // a company id when the signed-in staff member belongs to one
    started: false
};

function liveToken() {
    try { return localStorage.getItem(LIVE.tokenKey); } catch (e) { return null; }
}

function liveUser() {
    try { return JSON.parse(localStorage.getItem(LIVE.userKey) || "null"); } catch (e) { return null; }
}

function liveEndSession() {
    try { localStorage.removeItem(LIVE.tokenKey); localStorage.removeItem(LIVE.userKey); } catch (e) { /* ignore */ }
}

async function liveFetch(path, options) {
    const opts = options || {};
    const response = await fetch(LIVE.api + "/api/v1" + path, {
        method: opts.method || "GET",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + liveToken() },
        body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    if (response.status === 401) {
        const error = new Error("Your session ended. Sign in again.");
        error.expired = true;
        throw error;
    }
    let data = null;
    try { data = await response.json(); } catch (e) { /* no body */ }
    if (!response.ok) {
        const detail = data && data.detail;
        throw new Error(typeof detail === "string" ? detail : "Request failed (" + response.status + ").");
    }
    return data;
}

function liveScope(prefix) {
    return LIVE.scopeCompany === null ? "" : prefix + "company_id=" + LIVE.scopeCompany;
}

// ----- mapping API rows to the shapes dashboard.js already renders -----
function liveMapEvent(row) {
    return {
        id: row.id, title: row.title, description: row.description || "", severity: row.severity,
        type: row.blocked ? "blocked" : "normal", category: row.category || "Event",
        source: row.source, target: row.target, time: new Date(row.ts)
    };
}

function liveMapAlert(row, existing) {
    const alert = existing || {};
    Object.assign(alert, {
        id: row.id, title: row.title, source: row.source, target: row.target, severity: row.severity,
        status: row.status, time: new Date(row.ts), category: row.category || "Detection",
        ruleName: row.rule_name || undefined,
        resolution: row.status === "Resolved"
            ? { outcome: row.outcome, notes: row.resolution_notes || "", time: new Date(row.resolved_at || row.ts), by: row.resolved_by }
            : null
    });
    return alert;
}

function liveMapAsset(row) {
    return { name: row.name, type: row.type, ip: row.ip, status: row.status, lastSeen: new Date(row.last_seen || Date.now()) };
}

// ----- loading -----
async function liveLoadEvents24() {
    const since = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
    const collected = [];
    let total = 0;
    for (let page = 0; page < 3; page++) {
        const data = await liveFetch("/events?since=" + encodeURIComponent(since) + "&limit=200&offset=" + page * 200 + liveScope("&"));
        total = data.total;
        data.items.forEach((row) => collected.push(liveMapEvent(row)));
        if (collected.length >= data.total) break;
    }
    LIVE.events24 = collected;
    LIVE.eventsTotal24 = total;
    LIVE.events24At = Date.now();
}

async function liveLoad(forceDetail) {
    if (LIVE.busy) return;
    LIVE.busy = true;
    try {
        const needDetail = forceDetail || Date.now() - LIVE.events24At > 30000;
        const [stats, events, alerts, assets] = await Promise.all([
            liveFetch("/stats/overview" + liveScope("?")),
            liveFetch("/events?limit=" + CONFIG.maxEvents + liveScope("&")),
            liveFetch("/alerts?limit=100" + liveScope("&")),
            liveFetch("/assets" + liveScope("?"))
        ]);
        if (needDetail) await liveLoadEvents24();
        liveApply(stats, events.items, alerts.items, assets);
    } finally {
        LIVE.busy = false;
    }
}

function liveApply(stats, eventRows, alertRows, assetRows) {
    const previousTop = state.events.length ? state.events[0].id : null;
    state.totalEvents = stats.events_total;
    SEVERITIES.forEach((name) => { state.severityCounts[name] = (stats.events_by_severity || {})[name] || 0; });
    state.byTitle = {};
    (stats.top_titles || []).forEach((row) => { state.byTitle[row.title] = row.count; });
    state.bySource = {};
    (stats.top_sources || []).forEach((row) => { state.bySource[row.source] = row.count; });
    state.hourly = (stats.events_hourly || []).map((row) => row.count);
    state.currentHour = new Date().getHours();

    state.events = eventRows.map(liveMapEvent);
    state.freshEventId = state.events.length && state.events[0].id !== previousTop && previousTop !== null ? state.events[0].id : null;

    // Keep the same alert objects between refreshes, so browser-local cases that point at them stay valid.
    const known = new Map(state.alerts.map((alert) => [alert.id, alert]));
    state.alerts = alertRows.map((row) => liveMapAlert(row, known.get(row.id)));
    state.assets = assetRows.map(liveMapAsset);

    if (typeof recordHistory === "function") recordHistory();
    renderAll();
    setText("last-refreshed", "Last refreshed: " + formatTime(new Date()));
    state.freshEventId = null;
}

function liveSchedule(delay) {
    clearTimeout(LIVE.debounce);
    LIVE.debounce = setTimeout(() => {
        liveLoad(false).catch(liveHandleError);
    }, delay === undefined ? 700 : delay);
}

function liveHandleError(error) {
    if (error && error.expired) {
        liveEndSession();
        liveLeave("Your session ended, so MIRSA switched back to the simulated demo. Sign in again for live data.");
        return;
    }
    console.warn("MIRSA live refresh failed:", error);
}

// Manual refresh button.
async function liveRefresh() {
    document.body.classList.add("is-refreshing");
    const main = document.getElementById("main");
    if (main) main.classList.add("is-loading");
    try {
        await liveLoad(true);
        showToast("Dashboard refreshed from the server.");
    } catch (error) {
        if (error && error.expired) liveHandleError(error);
        else showToast("Could not reach the server: " + error.message);
    } finally {
        document.body.classList.remove("is-refreshing");
        if (main) main.classList.remove("is-loading");
    }
}

// Save an alert change (status, outcome, notes) to the server.
async function liveSyncAlert(alert) {
    if (state.mode !== "live") return;
    const body = { status: alert.status };
    if (alert.status === "Resolved") {
        body.outcome = alert.resolution && alert.resolution.outcome;
        body.notes = ((alert.resolution && alert.resolution.notes) || "").slice(0, 400);
    }
    try {
        await liveFetch("/alerts/" + alert.id, { method: "PATCH", body: body });
    } catch (error) {
        if (error.expired) { liveHandleError(error); return; }
        showToast("Not saved: " + error.message);
        liveSchedule(0);   // pull the server's version back in
    }
}

// ----- live push (WebSocket) with polling as the fallback -----
function liveConnect() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const host = LIVE.api ? LIVE.api.replace(/^https?:\/\//, "") : location.host;
    let socket;
    try {
        socket = new WebSocket(proto + "//" + host + "/ws?token=" + encodeURIComponent(liveToken()));
    } catch (e) { return; }
    LIVE.socket = socket;
    socket.onopen = () => { LIVE.socketOpen = true; renderFeedStatus(); };
    socket.onmessage = (message) => {
        let data = null;
        try { data = JSON.parse(message.data); } catch (e) { return; }
        if (data && /^(event|alert|incident|rule)\./.test(data.type || "")) liveSchedule();
    };
    socket.onclose = () => {
        LIVE.socketOpen = false;
        if (state.mode === "live") {
            renderFeedStatus();
            setTimeout(liveConnect, 5000);
        }
    };
    socket.onerror = () => { try { socket.close(); } catch (e) { /* ignore */ } };
}

function liveStatusText() {
    return LIVE.socketOpen ? "Live (real data)" : "Live (polling)";
}

// ----- chart bar details from real events -----
function liveBucketDetail(bucket) {
    const sev = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const types = {}, sources = {}, targets = {};
    const series = new Array(60).fill(0);
    const start = bucket.start.getTime(), end = bucket.end.getTime();
    let sampled = 0;
    LIVE.events24.forEach((event) => {
        const t = event.time.getTime();
        if (t < start || t >= end) return;
        sampled++;
        sev[event.severity] = (sev[event.severity] || 0) + 1;
        types[event.title] = (types[event.title] || 0) + 1;
        sources[event.source] = (sources[event.source] || 0) + 1;
        targets[event.target] = (targets[event.target] || 0) + 1;
        series[Math.min(59, Math.floor((t - start) / 60000))]++;
    });
    const alerts = state.alerts.filter((alert) => alert.time.getTime() >= start && alert.time.getTime() < end).length;
    return {
        bucket: bucket, total: bucket.value, sev: sev, types: types, sources: sources, targets: targets,
        series: series, seriesLabels: (m) => hourLabel(bucket.hour).slice(0, 3) + pad2(m),
        peakIndex: series.indexOf(Math.max.apply(null, series)), alerts: alerts, sampled: sampled
    };
}

// ----- demo / real switch -----
function modePref() {
    try { return localStorage.getItem("mirsa.mode"); } catch (e) { return null; }
}

function setupModeSwitch() {
    const real = liveToken() && liveUser() && LIVE.staffRoles.indexOf(liveUser().role) !== -1 && modePref() !== "demo";
    document.querySelectorAll(".mode-switch .seg-btn").forEach((button) => {
        button.setAttribute("aria-pressed", String((button.dataset.mode === "real") === !!real));
        button.addEventListener("click", () => {
            const want = button.dataset.mode;
            if (want === "real" && !(liveToken() && liveUser() && LIVE.staffRoles.indexOf(liveUser().role) !== -1)) {
                location.href = "login.html";
                return;
            }
            try { localStorage.setItem("mirsa.mode", want); } catch (e) { /* ignore */ }
            location.reload();
        });
    });
    const simBanner = document.querySelector(".sim-banner");
    if (simBanner && real) simBanner.classList.add("live");
}

// ----- entering and leaving live mode -----
function liveEnter(user) {
    state.mode = "live";
    LIVE.scopeCompany = user.company_id ? user.company_id : null;
    stopFeed();                                   // no more simulated events
    state.notifications = [];

    // 7d and 30d would need stored history the API does not summarise yet, so only the real 24 hours are shown.
    document.querySelectorAll(".seg-btn[data-range]").forEach((button) => { if (button.dataset.range !== "24h") button.hidden = true; });
    RANGES["24h"].subtitle = "Real events per hour from the MIRSA server. Select any bar for details.";
    if (typeof setChartRange === "function") setChartRange("24h");
    const simButton = document.getElementById("sim-run-btn");
    if (simButton) simButton.hidden = true;       // the scripted attack is demo-only
    window.bucketDetail = liveBucketDetail;       // insights.js looks this up at call time

    const banner = document.querySelector(".sim-banner");
    if (banner) {
        banner.classList.add("live");
        banner.textContent = "Real mode: events, alerts, assets, cases and rules come from your MIRSA server. Network throughput and system health charts are still simulated.";
    }
    VIEWS.threats.subtitle = "Summary of event types seen in the last 24 hours.";
    VIEWS.reports.subtitle = "Export the data held on your MIRSA server (last 24 hours).";
    VIEWS.containment.subtitle = "Blocked addresses, isolated hosts and disabled accounts. Saved on the server.";
    const casesHint = document.querySelector("#view-incidents .panel-header p");
    if (casesHint && /Kept in this browser/.test(casesHint.textContent)) casesHint.textContent = "Open one from any alert. Saved on the server.";
    const subtitle = document.getElementById("activity-subtitle");
    if (subtitle) subtitle.textContent = RANGES["24h"].subtitle;

    liveConnect();
    if (typeof lrStart === "function") lrStart();   // cases, containment and rules now come from the server
    LIVE.pollTimer = setInterval(() => liveLoad(false).catch(liveHandleError), 30000);
    renderFeedStatus();
    renderAll();
}

function liveLeave(message) {
    state.mode = "demo";
    clearInterval(LIVE.pollTimer);
    if (LIVE.socket) { try { LIVE.socket.close(); } catch (e) { /* ignore */ } }
    showToast(message);
    setTimeout(() => location.reload(), 2500);
}

async function bindLive() {
    if (LIVE.started) return;
    LIVE.started = true;
    const user = liveUser();
    setupModeSwitch();
    if (modePref() === "demo") return;                 // the person chose the simulated demo
    if (!liveToken() || !user || LIVE.staffRoles.indexOf(user.role) === -1) return;   // not signed in: stay in demo mode
    LIVE.scopeCompany = user.company_id ? user.company_id : null;
    stopFeed();   // pause the simulated feed while the first real data loads
    try {
        await liveLoad(true);
    } catch (error) {
        if (state.settings.liveFeed) startFeed();
        if (error && error.expired) {
            liveEndSession();
            showToast("Your session ended. Showing the simulated demo. Sign in again for live data.");
        } else {
            showToast("Could not reach the MIRSA server, so this is the simulated demo. (" + error.message + ")");
        }
        return;
    }
    liveEnter(user);
}

// dashboard.js starts itself as soon as it has loaded (deferred scripts run after parsing), which is before this file.
// So start here once dashboard.js has set up its state.
if (typeof state !== "undefined" && typeof renderAll === "function") bindLive();
else document.addEventListener("DOMContentLoaded", () => { if (typeof bindLive === "function") bindLive(); });
