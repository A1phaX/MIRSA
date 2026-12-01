// =====================================================
// MIRSA - Dashboard JavaScript
// Version 1.8 (frontend only, all data is SIMULATED)
//
// Sections:
//  1. Configuration        2. Simulated data templates
//  3. Application state    4. Small helpers
//  5. Data creation        6. Event processing (live feed)
//  7. Rendering            8. Detail dialog, toasts, search
//  9. Notifications       10. Navigation
// 11. Settings and export 12. Event listeners and startup
// =====================================================

"use strict";

// -----------------------------------------------------
// 1. CONFIGURATION
// -----------------------------------------------------
const CONFIG = {
    eventIntervalMs: 3000,   // a new simulated event every 3 seconds
    maxEvents: 8,            // event history never exceeds this
    maxAlerts: 30,
    maxNotifications: 20,
    settingsKey: "mirsa.settings"
};

const SEVERITIES = ["Critical", "High", "Medium", "Low"];

// Titles and subtitles for each view. Views with a "placeholder" entry
// have no real data yet and show an explanation of what they need.
const VIEWS = {
    overview: { title: "Security Overview", subtitle: "Monitor and manage your security environment." },
    events: { title: "Security Events", subtitle: "Simulated event stream with filtering and detail view." },
    threats: { title: "Threat Detection", subtitle: "Summary of event types seen in this session." },
    alerts: { title: "Alerts", subtitle: "Review, filter and triage security alerts." },
    assets: { title: "Assets", subtitle: "Simulated inventory of monitored systems." },
    reports: { title: "Reports", subtitle: "Export the simulated data held in this session." },
    settings: { title: "Settings", subtitle: "Dashboard preferences." },
    about: { title: "About MIRSA", subtitle: "Our mission, what we are building and where we are heading." },
    vulnerabilities: { title: "Exposure and hygiene", subtitle: "Systems that are down, silent or under pressure." },
    rules: { title: "Detection Rules", subtitle: "Rules that turn simulated events into alerts." },
    incidents: { title: "Incidents", subtitle: "Investigate cases, respond and resolve them." },
    containment: { title: "Containment", subtitle: "Blocked addresses, isolated hosts and disabled accounts (simulated)." },
    intelligence: { title: "Threat intelligence", subtitle: "Who is acting on your systems, built from your own events." },
    drills: { title: "Attack drills", subtitle: "A controlled lab attack against a fake company, scored against what MIRSA caught." }
};

// -----------------------------------------------------
// 2. SIMULATED DATA TEMPLATES
// -----------------------------------------------------
// Same six event types as the original dashboard, plus category and
// target information used by the detail dialog.
const eventTemplates = [
    { title: "Failed Login Attempt", description: "Unsuccessful authentication detected.", severity: "Medium", type: "warning", category: "Authentication", targetKind: "user" },
    { title: "Suspicious Network Connection", description: "Unrecognized external connection identified.", severity: "High", type: "warning", category: "Network", targetKind: "asset", external: true },
    { title: "Firewall Activity", description: "Unusual inbound traffic detected.", severity: "Medium", type: "normal", category: "Firewall", targetKind: "asset", external: true },
    { title: "Unauthorized Access Attempt", description: "Access attempt against a restricted resource.", severity: "Critical", type: "warning", category: "Access Control", targetKind: "user" },
    { title: "System Monitoring Active", description: "Monitoring services operating normally.", severity: "Low", type: "normal", category: "System", targetKind: "asset" },
    { title: "Administrative Change", description: "System configuration modification detected.", severity: "High", type: "warning", category: "Configuration", targetKind: "asset" }
];

const USER_NAMES = ["admin", "administrator", "employee01", "employee02", "svc-backup", "jsmith"];

// Asset inventory: [name prefix, how many, type]. Totals 44, as in the original dashboard.
const ASSET_GROUPS = [
    ["SERVER", 8, "Server"],
    ["WS", 24, "Workstation"],
    ["SW", 6, "Network switch"],
    ["DB", 4, "Database"],
    ["FW", 2, "Firewall"]
];

// Starting alerts: [detection, source IP, target, severity, status, minutes ago]
const SEED_ALERTS = [
    ["Possible Brute Force", "192.168.1.105", "admin", "High", "Open", 4],
    ["Unusual Login Time", "192.168.1.120", "employee01", "Medium", "Investigating", 9],
    ["Privilege Modification", "192.168.1.110", "administrator", "Critical", "Open", 17],
    ["Suspicious Network Connection", "203.0.113.45", "SERVER-02", "High", "Open", 26],
    ["Unauthorized Access Attempt", "192.168.2.31", "DB-01", "Critical", "Investigating", 41],
    ["Firewall Activity", "198.51.100.23", "FW-01", "Medium", "Open", 58],
    ["Failed Login Attempt", "192.168.1.88", "employee02", "Medium", "Open", 75],
    ["Administrative Change", "192.168.1.110", "SERVER-01", "Low", "Open", 120]
];

// -----------------------------------------------------
// 3. APPLICATION STATE
// -----------------------------------------------------
const state = {
    view: "overview",
    events: [],
    alerts: [],
    assets: [],
    notifications: [],
    totalEvents: 12458,
    // Lifetime counters. Baseline values make the chart and bars meaningful on first load.
    severityCounts: { Critical: 38, High: 212, Medium: 1460, Low: 10748 },
    byTitle: {},
    bySource: {},
    hourly: [],
    currentHour: new Date().getHours(),
    filters: { events: "all", alerts: "all", alertStatus: "all", assetStatus: "all" },
    assetQuery: "",
    settings: { liveFeed: true, notify: true, clock24: false },
    nextId: 1,
    freshEventId: null,   // newest event ID, used once to animate its arrival
    traffic: [],          // last 48 simulated throughput readings (Mbps)
    trafficBoost: 0,      // extra traffic added when a serious event arrives
    history: { total: [], alerts: [], critical: [] },   // values behind the stat-card sparklines
    displayed: {},        // numbers currently shown, used by the count-up animation
    rules: [],            // detection rules (saved in this browser)
    ruleHits: {},         // recent matches per rule, used to count events inside a time window
    incidents: [],        // investigation cases, newest first
    selectedIncident: null,
    nextIncidentId: 1,
    containment: { ips: [], hosts: [], accounts: [] },   // active simulated response controls
    sim: { running: false, events: [], alerts: [] },   // attack simulation progress
    feedTimer: null,
    mode: "demo"          // "demo" = simulated data, "live" = real data from the API (live.js)
};

// -----------------------------------------------------
// 4. SMALL HELPERS
// -----------------------------------------------------
const $ = (selector, root = document) => root.querySelector(selector);

// Create an element safely. Text is set with textContent, never innerHTML.
function createEl(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
}

function svgEl(tag, attributes) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attributes || {}).forEach(([key, value]) => element.setAttribute(key, value));
    return element;
}

// Set text on an element by ID. Does nothing if the element is missing.
function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
}

// Count-up: animate a statistic from its current value to a new one.
function setNumber(id, value, withCommas) {
    const element = document.getElementById(id);
    if (!element) return;
    const show = (n) => { element.textContent = withCommas ? Math.round(n).toLocaleString() : Math.round(n); };
    const from = state.displayed[id];
    state.displayed[id] = value;
    if (from === undefined || from === value) { show(value); return; }

    const start = performance.now();
    const duration = 600;
    function step(now) {
        const progress = Math.min((now - start) / duration, 1);
        show(from + (value - from) * (1 - Math.pow(1 - progress, 3)));   // ease-out
        if (progress < 1 && state.displayed[id] === value) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
}

const randomInt = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;
const pick = (list) => list[Math.floor(Math.random() * list.length)];
const severityKey = (severity) => String(severity || "Low").toLowerCase();

function formatTime(date) {
    return date.toLocaleTimeString([], { hour12: !state.settings.clock24 });
}

function formatDateTime(date) {
    return date.toLocaleDateString() + " " + formatTime(date);
}

function severityBadge(severity) {
    return createEl("span", "severity " + severityKey(severity), severity);
}

function statusPill(status) {
    return createEl("span", "status-pill status-" + status.toLowerCase(), status);
}

function createEmptyRow(tag, message, colSpan) {
    // Used for both tables (tr/td) and lists (li)
    if (tag === "tr") {
        const row = createEl("tr");
        const cell = createEl("td", "empty-state", message);
        cell.colSpan = colSpan;
        row.appendChild(cell);
        return row;
    }
    return createEl("li", "empty-state", message);
}

function filterBySeverity(list, severity) {
    return severity === "all" ? list : list.filter((item) => item.severity === severity);
}

// -----------------------------------------------------
// 5. DATA CREATION
// -----------------------------------------------------
function buildAssets() {
    let groupIndex = 0;
    ASSET_GROUPS.forEach(([prefix, count, type]) => {
        for (let i = 1; i <= count; i++) {
            const sequence = state.assets.length + 1;
            let status = "Online";
            if (sequence % 23 === 0) status = "Offline";
            else if (sequence % 11 === 0) status = "Degraded";
            state.assets.push({
                name: prefix + "-" + String(i).padStart(2, "0"),
                type: type,
                ip: "10.0." + groupIndex + "." + (i + 10),
                status: status,
                lastSeen: new Date()
            });
        }
        groupIndex++;
    });
}

function randomSourceIp(external) {
    if (external) return randomInt(11, 223) + "." + randomInt(0, 255) + "." + randomInt(0, 255) + "." + randomInt(1, 254);
    return "192.168." + randomInt(0, 3) + "." + randomInt(2, 250);
}

function createEvent(template, time) {
    const target = template.targetKind === "user" ? pick(USER_NAMES) : pick(state.assets).name;
    return {
        id: state.nextId++,
        title: template.title,
        description: template.description,
        severity: template.severity,
        type: template.type,
        category: template.category,
        source: randomSourceIp(template.external),
        target: target,
        time: time || new Date()
    };
}

// Record an event in the lifetime counters used by the charts and bars.
function countEvent(event) {
    state.byTitle[event.title] = (state.byTitle[event.title] || 0) + 1;
    state.bySource[event.source] = (state.bySource[event.source] || 0) + 1;
}

function createAlertFromEvent(event) {
    return {
        id: state.nextId++,
        title: event.title,
        source: event.source,
        target: event.target,
        severity: event.severity,
        status: "Open",
        time: event.time,
        category: event.category
    };
}

function seedData() {
    buildAssets();

    // Alerts, newest first
    SEED_ALERTS.forEach(([title, source, target, severity, status, minutesAgo]) => {
        state.alerts.push({
            id: state.nextId++, title, source, target, severity, status,
            time: new Date(Date.now() - minutesAgo * 60000),
            category: "Seeded example"
        });
    });

    // A few starting events so the stream is not empty. They do not raise alerts.
    for (let i = 4; i >= 0; i--) {
        const event = createEvent(pick(eventTemplates), new Date(Date.now() - (i + 1) * 20000));
        countEvent(event);
        state.events.unshift(event);
    }

    // Hourly activity: smooth simulated curve, 24 buckets, oldest first
    state.hourly = Array.from({ length: 24 }, (_, i) => Math.round(260 + 140 * Math.sin(i / 3) + Math.random() * 90));
}

// -----------------------------------------------------
// 6. EVENT PROCESSING (LIVE FEED)
// -----------------------------------------------------
// Move to a new hourly bucket when the clock hour changes.
function advanceHourBucket() {
    const hour = new Date().getHours();
    while (state.currentHour !== hour) {
        state.hourly.shift();
        state.hourly.push(0);
        state.currentHour = (state.currentHour + 1) % 24;
    }
}

// Called every three seconds by the feed timer.
function generateSecurityEvent() {
    advanceHourBucket();
    const event = createEvent(pick(eventTemplates));
    processEvent(event);
    console.log("MIRSA SIMULATED EVENT:", event);
}

function processEvent(event, options) {
    // Active containment controls turn matching events into harmless "blocked" events
    applyContainment(event);

    // Newest first, never more than CONFIG.maxEvents entries
    state.events.unshift(event);
    if (state.events.length > CONFIG.maxEvents) state.events.length = CONFIG.maxEvents;

    state.totalEvents++;
    state.severityCounts[event.severity]++;
    state.hourly[state.hourly.length - 1]++;
    if (typeof trackLiveEvent === "function") trackLiveEvent(event);
    countEvent(event);

    // Simulated detection rule: Critical always raises an alert, High about a third of the time
    // Scenario events skip this random rule, because the scripted scenario and the rules below handle them.
    const isScenarioEvent = Boolean(options && options.scenario);
    const raisesAlert = !isScenarioEvent && (event.severity === "Critical" || (event.severity === "High" && Math.random() < 0.35));
    if (raisesAlert) registerAlert(createAlertFromEvent(event));

    state.sim.collecting = isScenarioEvent;   // alerts raised below belong to the attack simulation
    evaluateRules(event);                                            // user-defined detection rules
    if (event.scriptedAlert) registerAlert(createScriptedAlert(event));   // attack simulation story alerts
    state.sim.collecting = false;

    if (state.settings.notify && (event.severity === "Critical" || event.severity === "High")) {
        state.notifications.unshift({ event: event, read: false });
        if (state.notifications.length > CONFIG.maxNotifications) state.notifications.length = CONFIG.maxNotifications;
    }

    state.trafficBoost += { Critical: 60, High: 35, Medium: 15, Low: 0 }[event.severity] + (event.trafficBoost || 0);
    recordHistory();
    state.freshEventId = event.id;
    renderAll();
    state.freshEventId = null;
}

// Start the timer once. Calling this twice never creates a second timer.
function startFeed() {
    if (state.mode === "live") { renderFeedStatus(); return; }   // real data replaces the simulator
    if (state.feedTimer === null) {
        state.feedTimer = setInterval(generateSecurityEvent, CONFIG.eventIntervalMs);
    }
    renderFeedStatus();
}

function stopFeed() {
    if (state.feedTimer !== null) {
        clearInterval(state.feedTimer);
        state.feedTimer = null;
    }
    renderFeedStatus();
}

// -----------------------------------------------------
// 7. RENDERING
// -----------------------------------------------------
function updateClock() {
    const clock = document.getElementById("current-time");
    if (clock) clock.textContent = formatTime(new Date());
}

function unresolvedAlerts() {
    return state.alerts.filter((alert) => alert.status !== "Resolved");
}

function renderStats() {
    const active = unresolvedAlerts();
    setNumber("total-events", state.totalEvents, true);
    setNumber("active-alerts", active.length);
    setNumber("critical-threats", active.filter((alert) => alert.severity === "Critical").length);
    setText("monitored-assets", state.assets.length);
    setText("nav-alert-count", active.length);
    const unhealthy = state.assets.filter((asset) => asset.status !== "Online").length;
    setText("assets-note", unhealthy + " need attention");
}

function renderFeedStatus() {
    const live = state.mode === "live" && typeof liveStatusText === "function";
    const running = live || state.feedTimer !== null;
    document.querySelectorAll("#feed-status, [data-feed-badge]").forEach((badge) => {
        badge.textContent = live ? liveStatusText() : running ? "Live (simulated)" : "Paused";
        badge.classList.toggle("paused", !running);
    });
}

// Generic horizontal bar list used by several panels.
function renderBars(containerId, items, emptyMessage, squareRoot) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.replaceChildren();
    if (items.length === 0) {
        container.appendChild(createEl("p", "muted", emptyMessage));
        return;
    }
    const max = Math.max(...items.map((item) => item.value), 1);
    items.forEach((item) => {
        const row = createEl("div", "bar-row");
        const track = createEl("div", "bar-track");
        const fill = createEl("div", "bar-fill " + item.className);
        // Square-root scale keeps small values visible next to very large ones
        const ratio = squareRoot ? Math.sqrt(item.value / max) : item.value / max;
        fill.style.width = (item.value > 0 ? Math.max(ratio * 100, 3) : 0) + "%";
        track.appendChild(fill);
        row.append(createEl("span", "bar-label", item.label), track, createEl("span", "bar-value", item.value.toLocaleString()));
        container.appendChild(row);
    });
}

function renderSeverityBars() {
    const items = SEVERITIES.map((severity) => ({
        label: severity, value: state.severityCounts[severity], className: "sev-" + severityKey(severity)
    }));
    renderBars("severity-bars", items, "No data yet.", true);
    const container = document.getElementById("severity-bars");
    if (container) container.classList.add("compact");
}

function topEntries(counts, limit) {
    return Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, limit);
}

function renderThreatSummaries() {
    setText("threat-category-count", eventTemplates.length);
    setText("threat-source-count", Object.keys(state.bySource).length);
    renderBars("classification-bars",
        topEntries(state.byTitle, 6).map(([label, value]) => ({ label, value, className: "sev-neutral" })),
        "Waiting for events.");
    renderBars("source-bars",
        topEntries(state.bySource, 6).map(([label, value]) => ({ label, value, className: "sev-neutral" })),
        "Waiting for events.");
}

// Posture score: more unresolved severe alerts lowers the score smoothly (never below 0).
function renderPosture() {
    const weights = { Critical: 10, High: 4, Medium: 1.5, Low: 0.5 };
    const penalty = unresolvedAlerts().reduce((sum, alert) => sum + weights[alert.severity], 0);
    const score = Math.round(100 * (1 - penalty / (penalty + 80)));
    let label = "High risk";
    if (score >= 80) label = "Strong";
    else if (score >= 60) label = "Moderate";
    else if (score >= 40) label = "Elevated risk";

    setText("posture-score", score);
    setText("posture-label", label);
    const ring = document.getElementById("posture-ring");
    if (ring) ring.style.strokeDashoffset = 263.9 * (1 - score / 100);
}

// Decide which color a bar gets: busier hours move from blue to teal to amber.
function barLevel(ratio, isCurrent) {
    if (isCurrent) return "now";
    if (ratio >= 0.8) return "peak";
    if (ratio >= 0.55) return "high";
    return "low";
}

function addGradient(defs, id, topColor, bottomColor, topOpacity) {
    const gradient = svgEl("linearGradient", { id: id, x1: 0, y1: 0, x2: 0, y2: 1 });
    gradient.appendChild(svgEl("stop", { offset: "0%", "stop-color": topColor, "stop-opacity": topOpacity || 1 }));
    gradient.appendChild(svgEl("stop", { offset: "100%", "stop-color": bottomColor, "stop-opacity": topOpacity ? 0 : 1 }));
    defs.appendChild(gradient);
}

// renderActivityChart() lives in insights.js (ranges, tooltip and clickable bars).

// One renderer for every event list (overview and events view).
function renderEventList(container, events, emptyMessage) {
    if (!container) return;
    container.replaceChildren();
    if (events.length === 0) {
        container.appendChild(createEmptyRow("li", emptyMessage));
        return;
    }
    events.forEach((event) => {
        const item = createEl("li", "event-item");
        item.dataset.eventId = event.id;
        item.tabIndex = 0;
        if (event.id === state.freshEventId) item.classList.add("is-new");

        const body = createEl("div", "event-body");
        body.append(createEl("strong", "", event.title), createEl("p", "", event.source + " to " + event.target + " - " + event.description));

        const time = createEl("time", "", formatTime(event.time));
        time.dateTime = event.time.toISOString();

        item.append(createEl("span", "event-indicator sev-" + severityKey(event.severity)), body, severityBadge(event.severity), time);
        container.appendChild(item);
    });
}

function renderEvents() {
    renderEventList(document.getElementById("overview-event-list"), state.events, "No events yet.");

    const filtered = filterBySeverity(state.events, state.filters.events);
    renderEventList(document.getElementById("events-view-list"), filtered, "No events match this filter.");
    setText("events-count", "Showing " + filtered.length + " of the latest " + state.events.length + " events");
}

// One renderer for every alert table.
function renderAlertRows(tbody, alerts, emptyMessage) {
    if (!tbody) return;
    tbody.replaceChildren();
    if (alerts.length === 0) {
        tbody.appendChild(createEmptyRow("tr", emptyMessage, 6));
        return;
    }
    alerts.forEach((alert) => {
        const row = createEl("tr");
        row.dataset.alertId = alert.id;
        row.tabIndex = 0;

        const severityCell = createEl("td");
        severityCell.appendChild(severityBadge(alert.severity));
        const statusCell = createEl("td");
        statusCell.appendChild(statusPill(alert.status));

        row.append(createEl("td", "", alert.title), createEl("td", "mono", alert.source), createEl("td", "", alert.target),
            severityCell, statusCell, createEl("td", "mono", formatTime(alert.time)));
        tbody.appendChild(row);
    });
}

function renderAlerts() {
    renderAlertRows(document.getElementById("overview-alerts-body"), state.alerts.slice(0, 5), "No alerts.");

    let filtered = filterBySeverity(state.alerts, state.filters.alerts);
    if (state.filters.alertStatus !== "all") {
        filtered = filtered.filter((alert) => alert.status === state.filters.alertStatus);
    }
    renderAlertRows(document.getElementById("alerts-body"), filtered, "No alerts match these filters.");
    setText("alerts-count", "Showing " + filtered.length + " of " + state.alerts.length + " alerts");
}

function renderAssets() {
    const counts = { Online: 0, Degraded: 0, Offline: 0, Isolated: 0 };
    state.assets.forEach((asset) => counts[asset.status]++);
    setText("assets-online", counts.Online);
    setText("assets-degraded", counts.Degraded);
    setText("assets-offline", counts.Offline);
    setText("assets-isolated", counts.Isolated);

    const tbody = document.getElementById("assets-body");
    if (!tbody) return;
    const query = state.assetQuery.trim().toLowerCase();
    const shown = state.assets.filter((asset) =>
        (state.filters.assetStatus === "all" || asset.status === state.filters.assetStatus) &&
        (!query || [asset.name, asset.type, asset.ip, asset.status].some((field) => field.toLowerCase().includes(query))));
    setText("assets-count", "Showing " + shown.length + " of " + state.assets.length);

    tbody.replaceChildren();
    if (shown.length === 0) {
        tbody.appendChild(createEmptyRow("tr", "No assets match this filter.", 5));
        return;
    }
    shown.forEach((asset) => {
        const statusCell = createEl("td");
        statusCell.appendChild(statusPill(asset.status));
        const row = createEl("tr");
        row.append(createEl("td", "", asset.name), createEl("td", "", asset.type), createEl("td", "mono", asset.ip), statusCell, createEl("td", "mono", formatTime(asset.lastSeen)));
        tbody.appendChild(row);
    });
}

// ----- Live ticker: the four newest events as chips -----
function renderTicker() {
    const line = document.getElementById("ticker-line");
    if (!line) return;
    line.replaceChildren();
    state.events.slice(0, 4).forEach((event) => {
        const chip = createEl("span", "ticker-chip" + (event.id === state.freshEventId ? " is-new" : ""));
        chip.dataset.eventId = event.id;   // clicking a chip opens the event detail
        chip.tabIndex = 0;
        chip.setAttribute("role", "button");
        chip.append(
            createEl("span", "event-indicator sev-" + severityKey(event.severity)),
            document.createTextNode(formatTime(event.time) + "   " + event.title + "   " + event.source)
        );
        line.appendChild(chip);
    });
}

// ----- Radar: each recent event becomes a dot. Position comes from the event ID,
//       external addresses sit on the outer rings. -----
// Faint dots for every monitored asset. They are created once and sit
// at fixed positions, so the sweep appears to "find" them each lap.
function ensureAssetDots(radar) {
    if (radar.querySelector(".asset-dot") || state.assets.length === 0) return;
    state.assets.forEach((asset, index) => {
        const angle = (index * 137.508) % 360;
        const distance = 10 + ((index * 7) % 36);   // percent of the radar width
        const dot = createEl("span", "asset-dot");
        dot.dataset.angle = String((angle + 90) % 360);
        dot.dataset.asset = asset.name;
        const radians = angle * Math.PI / 180;
        dot.style.left = (50 + distance * Math.cos(radians)) + "%";
        dot.style.top = (50 + distance * Math.sin(radians)) + "%";
        radar.appendChild(dot);
    });
}

function renderRadar() {
    const radar = document.getElementById("radar");
    if (!radar) return;
    ensureAssetDots(radar);
    radar.querySelectorAll(".asset-dot").forEach((dot) => {
        const asset = state.assets.find((item) => item.name === dot.dataset.asset);
        dot.className = "asset-dot" + (asset ? " st-" + asset.status.toLowerCase() : "");
        dot.title = asset ? asset.name + " - " + asset.status : "";
    });
    radar.querySelectorAll(".blip").forEach((blip) => blip.remove());
    state.events.forEach((event) => {
        const external = !event.source.startsWith("192.168.");
        const angle = ((event.id * 137.5) % 360) * Math.PI / 180;
        const distance = (external ? 30 : 9) + (event.id * 53) % 14;   // percent of the radar width
        const blip = createEl("span", "blip sev-" + severityKey(event.severity) + (event.id === state.freshEventId ? " is-new" : ""));
        blip.style.left = (50 + distance * Math.cos(angle)) + "%";
        blip.style.top = (50 + distance * Math.sin(angle)) + "%";
        blip.style.background = "currentColor";
        blip.dataset.angle = String(((angle * 180 / Math.PI) + 90 + 360) % 360);   // degrees clockwise from the top, like the sweep
        blip.dataset.age = String(1 - (state.events.indexOf(event) / Math.max(state.events.length, 1)) * 0.5);   // older events are dimmer
        blip.title = event.title + " - " + event.source;
        radar.appendChild(blip);
    });
}

// ----- Sparklines inside the stat cards -----
function renderSpark(id, values) {
    const svg = document.getElementById(id);
    if (!svg || values.length < 2) return;
    const min = Math.min(...values), max = Math.max(...values), range = max - min || 1;
    const points = values.map((value, index) => [index / (values.length - 1) * 100, 25 - (value - min) / range * 21]);
    const line = points.map((point, index) => (index ? "L" : "M") + point[0].toFixed(1) + " " + point[1].toFixed(1)).join(" ");
    svg.replaceChildren(svgEl("path", { class: "area", d: line + " L100 28 L0 28 Z" }), svgEl("path", { class: "line", d: line }));
}

function renderSparks() {
    renderSpark("spark-total", state.history.total);
    renderSpark("spark-alerts", state.history.alerts);
    renderSpark("spark-critical", state.history.critical);
}

function pushHistory(list, value) {
    list.push(value);
    if (list.length > 24) list.shift();
}

// Called whenever a new event arrives, so the sparklines move with the data.
function recordHistory() {
    const active = unresolvedAlerts();
    pushHistory(state.history.total, state.totalEvents);
    pushHistory(state.history.alerts, active.length);
    pushHistory(state.history.critical, active.filter((alert) => alert.severity === "Critical").length);
}

// ----- Throughput line chart (updates every second, see startLiveTimers) -----
function renderTraffic() {
    const host = document.getElementById("traffic-chart");
    if (!host || state.traffic.length < 2) return;

    const width = 720, height = 175, top = 10, bottom = 8;
    const max = Math.max(...state.traffic, 100) * 1.15;
    const points = state.traffic.map((value, index) => [
        index / (state.traffic.length - 1) * width,
        top + (height - top - bottom) * (1 - value / max)
    ]);
    const line = points.map((point, index) => (index ? "L" : "M") + point[0].toFixed(1) + " " + point[1].toFixed(1)).join(" ");

    const svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, preserveAspectRatio: "none", role: "img", "aria-label": "Line chart of simulated network throughput" });
    const defs = svgEl("defs");
    addGradient(defs, "trafficFill", "#38BDF8", "#38BDF8", 0.35);
    svg.appendChild(defs);
    svg.appendChild(svgEl("path", { class: "t-area", d: line + " L" + width + " " + height + " L0 " + height + " Z" }));
    svg.appendChild(svgEl("path", { class: "t-line", d: line, "vector-effect": "non-scaling-stroke" }));
    host.replaceChildren(svg);
    setText("traffic-value", Math.round(state.traffic[state.traffic.length - 1]) + " Mbps");
}

function tickTraffic() {
    if (state.feedTimer === null) return;   // paused feed means paused charts
    const last = state.traffic[state.traffic.length - 1];
    let next = last + randomInt(-14, 14) + state.trafficBoost - (last - 120) * 0.04;   // drifts back toward 120
    state.trafficBoost = 0;
    next = Math.max(40, Math.min(next, 320));
    state.traffic.push(next);
    if (state.traffic.length > 48) state.traffic.shift();
    renderTraffic();
}

// ----- Simulated component response times -----
function renderHealth() {
    ["health-log", "health-engine", "health-db", "health-api"].forEach((id) => setText(id, randomInt(8, 48) + " ms"));
}

function seedLiveData() {
    let value = 120;
    for (let i = 0; i < 48; i++) {
        value = Math.max(40, Math.min(value + randomInt(-14, 14), 320));
        state.traffic.push(value);
    }
    // Plausible earlier values so the sparklines have a shape from the start
    for (let i = 23; i >= 1; i--) {
        pushHistory(state.history.total, state.totalEvents - i * randomInt(4, 9));
        pushHistory(state.history.alerts, 8 + randomInt(-2, 2));
        pushHistory(state.history.critical, 2 + randomInt(-1, 1));
    }
    recordHistory();
}

function renderAll() {
    renderStats();
    renderActivityChart();
    if (typeof renderStatusBanner === "function") renderStatusBanner();
    renderSeverityBars();
    renderPosture();
    renderEvents();
    renderAlerts();
    renderThreatSummaries();
    renderAssets();
    renderNotifications();
    renderTicker();
    renderRadar();
    renderSparks();
    renderTraffic();
    updateRuleCounts();
    renderIncidentList();
    renderIncidentDetail(false);
}

// Manual refresh button: re-renders and updates asset "last seen" times.
function refreshDashboard() {
    if (state.mode === "live" && typeof liveRefresh === "function") { liveRefresh(); return; }
    document.body.classList.add("is-refreshing");
    const main = document.getElementById("main");
    if (main) main.classList.add("is-loading");

    setTimeout(() => {
        state.assets.forEach((asset) => { if (asset.status !== "Offline") asset.lastSeen = new Date(); });
        renderAll();
        setText("last-refreshed", "Last refreshed: " + formatTime(new Date()));
        document.body.classList.remove("is-refreshing");
        if (main) main.classList.remove("is-loading");
        showToast("Dashboard refreshed (simulated data).");
    }, 500);
}

// -----------------------------------------------------
// 8. DETAIL DIALOG, TOASTS AND SEARCH
// -----------------------------------------------------
let lastFocusedElement = null;

// rows: [[label, value], ...] where value is a string or a DOM node.
// actions: [{ label, primary, handler }]
function openModal(title, subtitle, rows, actions, options) {
    const modal = document.getElementById("modal");
    if (!modal) return;
    setText("modal-title", title);
    setText("modal-subtitle", subtitle);

    clearTimeout(modalCloseTimer);
    modal.classList.remove("closing");
    const opts = options || {};
    modal.querySelector(".modal-dialog").classList.toggle("wide", Boolean(opts.wide));
    const extra = document.getElementById("modal-extra");
    if (extra) {
        extra.replaceChildren();
        extra.hidden = !opts.node;
        if (opts.node) extra.appendChild(opts.node);
    }
    const body = document.getElementById("modal-body");
    body.hidden = Boolean(opts.node) && rows.length === 0;
    body.replaceChildren();
    rows.forEach(([label, value]) => {
        const term = createEl("dt", "", label);
        const definition = createEl("dd");
        if (value instanceof Node) definition.appendChild(value);
        else definition.textContent = value;
        body.append(term, definition);
    });

    const actionBar = document.getElementById("modal-actions");
    actionBar.replaceChildren();
    (actions || []).forEach((action) => {
        const button = createEl("button", "btn" + (action.primary ? " primary" : ""), action.label);
        button.type = "button";
        button.addEventListener("click", action.handler);
        actionBar.appendChild(button);
    });

    if (modal.hidden) lastFocusedElement = document.activeElement;
    modal.hidden = false;
    document.body.classList.add("modal-open");
    const dialog = modal.querySelector(".modal-dialog");
    if (dialog) dialog.scrollTop = 0;
    document.getElementById("modal-close").focus();
}

let modalCloseTimer = null;
function closeModal() {
    const modal = document.getElementById("modal");
    if (!modal || modal.hidden) return;
    document.body.classList.remove("modal-open");
    const finish = () => {
        modal.hidden = true;
        modal.classList.remove("closing");
        if (lastFocusedElement && lastFocusedElement.focus) lastFocusedElement.focus();
    };
    // Short fade-out before hiding (skipped when the visitor prefers reduced motion)
    if (REDUCED_MOTION) { finish(); return; }
    modal.classList.add("closing");
    clearTimeout(modalCloseTimer);
    modalCloseTimer = setTimeout(finish, 180);
}

function openEventDetail(event) {
    openModal(event.title, "Simulated security event", [
        ["Severity", severityBadge(event.severity)],
        ["Category", event.category],
        ["Description", event.description],
        ["Source", event.source],
        ["Target", event.target],
        ["Timestamp", formatDateTime(event.time)],
        ["Event ID", "EVT-" + String(event.id).padStart(5, "0")],
        ["Data origin", state.mode === "live" ? "Received by the MIRSA server" : "Simulated by the frontend. Not a real detection."]
    ], [{ label: "Close", handler: closeModal }]);
}

function openAlertDetail(alertId) {
    const alert = state.alerts.find((item) => item.id === alertId);
    if (!alert) {
        showToast("That alert is no longer in the list.");
        return;
    }

    function setStatus(status) {
        alert.status = status;
        if (status !== "Resolved") alert.resolution = null;
        if (typeof liveSyncAlert === "function") liveSyncAlert(alert);
        renderAll();
        openAlertDetail(alertId);   // reopen with the updated status
        showToast("Alert marked " + status.toLowerCase() + ".");
    }

    const actions = [];
    if (alert.status === "Open") actions.push({ label: "Start investigating", handler: () => setStatus("Investigating") });
    if (alert.status !== "Resolved") actions.push({ label: "Resolve", primary: true, handler: () => resolveAlertWithDialog(alert) });
    else actions.push({ label: "Reopen", handler: () => setStatus("Open") });
    actions.push({ label: alert.incidentId ? "View incident" : "Open incident case", handler: () => openIncidentForAlert(alert) });

    openModal(alert.title, state.mode === "live" ? "Alert from the MIRSA server" : "Simulated alert", [
        ["Severity", severityBadge(alert.severity)],
        ["Status", statusPill(alert.status)],
        ["Source IP", alert.source],
        ["Target", alert.target],
        ["Raised", formatDateTime(alert.time)],
        ["Detected by", alert.ruleName ? "Rule: " + alert.ruleName : (alert.category || "Simulated detection")],
        ["Guidance", typeof FEAT !== "undefined" ? FEAT.guidanceBlock(alert) : "-"],
        ["Evidence", alert.evidence ? alert.evidence.length + " related events" : "Not recorded"],
        ["Resolution", alert.resolution ? alert.resolution.outcome + (alert.resolution.notes ? ": " + alert.resolution.notes : "") : "Not resolved"],
        ["Alert ID", "ALR-" + String(alert.id).padStart(5, "0")],
        ["Data origin", state.mode === "live" ? "Live. Status changes are saved on the MIRSA server." : "Simulated. Status changes are kept in this browser session only."]
    ], actions);
}

function showToast(message) {
    const region = document.getElementById("toast-region");
    if (!region) return;
    const toast = createEl("div", "toast", message);
    region.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

// ----- Search (events and alerts) -----
function matchesQuery(item, query) {
    const fields = [item.title, item.description, item.source, item.target, item.severity, item.category, item.status];
    return fields.some((field) => field && String(field).toLowerCase().includes(query));
}

function renderSearchResults(query) {
    const container = document.getElementById("search-results");
    if (!container) return;
    container.replaceChildren();

    if (!query) {
        container.hidden = true;
        return;
    }

    const eventHits = state.events.filter((event) => matchesQuery(event, query)).slice(0, 4);
    const alertHits = state.alerts.filter((alert) => matchesQuery(alert, query)).slice(0, 4);

    if (eventHits.length === 0 && alertHits.length === 0) {
        container.appendChild(createEl("p", "empty-state", "No events or alerts match \"" + query + "\"."));
    }

    function addGroup(label, hits, dataName) {
        if (hits.length === 0) return;
        container.appendChild(createEl("div", "search-group", label));
        hits.forEach((hit) => {
            const button = createEl("button", "search-hit");
            button.type = "button";
            button.dataset[dataName] = hit.id;
            const text = createEl("span", "", hit.title);
            text.appendChild(createEl("small", "", hit.source + " to " + hit.target));
            button.append(text, severityBadge(hit.severity));
            container.appendChild(button);
        });
    }
    addGroup("Events", eventHits, "searchEvent");
    addGroup("Alerts", alertHits, "searchAlert");
    container.hidden = false;
}

function clearSearch() {
    const input = document.getElementById("search-input");
    if (input) input.value = "";
    renderSearchResults("");
}

// -----------------------------------------------------
// 9. NOTIFICATIONS
// -----------------------------------------------------
function renderNotifications() {
    const unread = state.notifications.filter((item) => !item.read).length;
    const badge = document.getElementById("notif-count");
    if (badge) {
        badge.textContent = unread > 9 ? "9+" : unread;
        badge.hidden = unread === 0;
    }

    const list = document.getElementById("notif-list");
    if (!list) return;
    list.replaceChildren();
    if (state.notifications.length === 0) {
        list.appendChild(createEmptyRow("li", "No notifications."));
        return;
    }
    state.notifications.forEach((item, index) => {
        const entry = createEl("li");
        const button = createEl("button", "notif-item" + (item.read ? "" : " unread"));
        button.type = "button";
        button.dataset.notifIndex = index;
        const text = createEl("span");
        text.append(createEl("strong", "", item.event.title), createEl("small", "", item.event.severity + " - " + formatTime(item.event.time)));
        button.append(createEl("span", "event-indicator sev-" + severityKey(item.event.severity)), text);
        entry.appendChild(button);
        list.appendChild(entry);
    });
}

function setNotificationPanel(open) {
    const panel = document.getElementById("notif-panel");
    const button = document.getElementById("notif-btn");
    if (!panel || !button) return;
    panel.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (open) setAccountPanel(false);
}

function setAccountPanel(open) {
    const panel = document.getElementById("account-panel");
    const button = document.getElementById("account-btn");
    if (!panel || !button) return;
    panel.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
}

// -----------------------------------------------------
// 10. NAVIGATION
// -----------------------------------------------------
// The URL hash (#alerts) decides which view is shown.
let navigatedOnce = false;
function navigate() {
    // After the first load, page changes cross-fade with the View Transitions API when the browser has it.
    const animate = navigatedOnce && !REDUCED_MOTION && typeof document.startViewTransition === "function";
    navigatedOnce = true;
    if (animate) {
        try {
            document.documentElement.classList.add("vt-active");   // stops the view's own fade so it is not captured half-invisible
            const transition = document.startViewTransition(applyNavigation);
            transition.finished.finally(() => document.documentElement.classList.remove("vt-active"));
            return;
        } catch (error) { document.documentElement.classList.remove("vt-active"); }
    }
    applyNavigation();
}

function applyNavigation() {
    const key = location.hash.slice(1);
    const viewKey = VIEWS[key] ? key : "overview";
    const view = VIEWS[viewKey];
    state.view = viewKey;

    document.querySelectorAll(".view").forEach((section) => { section.hidden = true; });
    const sectionId = view.placeholder ? "view-placeholder" : "view-" + viewKey;
    const section = document.getElementById(sectionId);
    if (section) section.hidden = false;

    if (view.placeholder) {
        setText("placeholder-title", view.title + " - not available yet");
        setText("placeholder-text", view.placeholder.text);
        const needs = document.getElementById("placeholder-needs");
        if (needs) {
            needs.replaceChildren();
            view.placeholder.needs.forEach((need) => needs.appendChild(createEl("li", "", need)));
        }
    }

    document.querySelectorAll(".nav-item").forEach((link) => {
        if (link.dataset.view === viewKey) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
    });

    setText("page-title", view.title);
    setText("page-subtitle", view.subtitle);
    document.title = view.title + " | MIRSA";

    if (viewKey === "rules") renderRules();
    if (viewKey === "incidents") { renderIncidentList(); renderIncidentDetail(true); }
    if (viewKey === "containment") renderContainment();
    if (viewKey === "reports") renderReports();
    if (viewKey === "vulnerabilities" && typeof renderExposure === "function") renderExposure();
    if (viewKey === "intelligence" && typeof renderIntel === "function") renderIntel();
    if (viewKey === "drills" && typeof renderDrills === "function") renderDrills();

    setSidebar(false);
    setNotificationPanel(false);
    window.scrollTo(0, 0);
    moveNavIndicator();
}

// Slides the glowing marker in the sidebar to the active page link.
function moveNavIndicator() {
    const indicator = document.getElementById("nav-indicator");
    const active = document.querySelector(".nav-item[aria-current=\"page\"]");
    if (!indicator || !active) return;
    indicator.style.transform = "translateY(" + active.offsetTop + "px)";
    indicator.style.height = active.offsetHeight + "px";
    indicator.style.opacity = "1";
}

function setSidebar(open) {
    const sidebar = document.getElementById("sidebar");
    const scrim = document.getElementById("scrim");
    const toggle = document.getElementById("menu-toggle");
    if (sidebar) sidebar.classList.toggle("open", open);
    if (scrim) scrim.hidden = !open;
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
}

// -----------------------------------------------------
// 11. SETTINGS AND EXPORT
// -----------------------------------------------------
function loadSettings() {
    try {
        const saved = JSON.parse(localStorage.getItem(CONFIG.settingsKey));
        if (saved && typeof saved === "object") Object.assign(state.settings, saved);
    } catch (error) {
        console.warn("MIRSA: could not read saved settings.", error);
    }
}

function saveSettings() {
    try {
        localStorage.setItem(CONFIG.settingsKey, JSON.stringify(state.settings));
    } catch (error) {
        console.warn("MIRSA: could not save settings.", error);
    }
}

function syncSettingsControls() {
    const controls = { "setting-live-feed": "liveFeed", "setting-notify": "notify", "setting-clock24": "clock24" };
    Object.entries(controls).forEach(([id, key]) => {
        const input = document.getElementById(id);
        if (input) input.checked = state.settings[key];
    });
}

function handleSettingChange(key, value) {
    state.settings[key] = value;
    saveSettings();
    if (key === "liveFeed") value ? startFeed() : stopFeed();
    updateClock();
    renderAll();
}

function csvCell(value) {
    let text = String(value === undefined || value === null ? "" : value);
    if (/^[=+\-@]/.test(text)) text = "'" + text;   // prevents spreadsheet formula injection
    return '"' + text.replace(/"/g, '""') + '"';
}

function downloadCsv(filename, headers, rows) {
    const lines = [headers.map(csvCell).join(",")].concat(rows.map((row) => row.map(csvCell).join(",")));
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = createEl("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Downloaded " + filename);
}

function exportEvents() {
    downloadCsv("mirsa-simulated-events.csv",
        ["Time", "Title", "Severity", "Category", "Source", "Target", "Description"],
        state.events.map((e) => [e.time.toISOString(), e.title, e.severity, e.category, e.source, e.target, e.description]));
}

function exportAlerts() {
    downloadCsv("mirsa-simulated-alerts.csv",
        ["Time", "Detection", "Severity", "Status", "Source", "Target", "Outcome", "Resolution notes"],
        state.alerts.map((a) => [a.time.toISOString(), a.title, a.severity, a.status, a.source, a.target,
            a.resolution ? a.resolution.outcome : "", a.resolution ? a.resolution.notes : ""]));
}

function exportAssets() {
    downloadCsv("mirsa-simulated-assets.csv", ["Asset", "Type", "IP address", "Status", "Last seen"],
        state.assets.map((a) => [a.name, a.type, a.ip, a.status, a.lastSeen.toISOString()]));
}

function exportIncidents() {
    downloadCsv("mirsa-simulated-incidents.csv",
        ["Case", "Title", "Severity", "Status", "Assigned to", "Opened", "Alerts", "Playbook", "Outcome", "Notes"],
        state.incidents.map((i) => [incidentLabel(i), i.title, i.severity, i.status, i.assignee, i.created.toISOString(), i.alerts.length,
            playbookProgress(i), i.resolution ? i.resolution.outcome : "", i.resolution ? i.resolution.notes : ""]));
}

function exportRules() {
    downloadCsv("mirsa-detection-rules.csv", ["Rule", "Event type", "Count", "Window (s)", "Grouped by", "Severity", "Enabled", "Times triggered"],
        state.rules.map((r) => [r.name, r.eventTitle, r.threshold, r.windowSec, GROUP_LABELS[r.group], r.severity, r.enabled ? "Yes" : "No", r.triggered]));
}

function exportSummary() {
    const open = unresolvedAlerts();
    const lines = [
        "MIRSA SECURITY SUMMARY",
        "SIMULATED DATA from the frontend prototype. Not a real assessment.",
        "Generated: " + formatDateTime(new Date()),
        "",
        "ALERTS",
        "  Total held: " + state.alerts.length + ", unresolved: " + open.length,
        "  Critical unresolved: " + open.filter((a) => a.severity === "Critical").length,
        "  High unresolved: " + open.filter((a) => a.severity === "High").length,
        "",
        "INCIDENT CASES",
        "  Open: " + state.incidents.filter((i) => i.status !== "Resolved").length + ", resolved: " + state.incidents.filter((i) => i.status === "Resolved").length,
        "",
        "CONTAINMENT (simulated)",
        "  Blocked addresses: " + (state.containment.ips.map((e) => e.key).join(", ") || "none"),
        "  Isolated hosts: " + (state.containment.hosts.map((e) => e.key).join(", ") || "none"),
        "  Disabled accounts: " + (state.containment.accounts.map((e) => e.key).join(", ") || "none"),
        "",
        "ASSETS",
        "  Online " + state.assets.filter((a) => a.status === "Online").length + ", degraded " + state.assets.filter((a) => a.status === "Degraded").length +
            ", offline " + state.assets.filter((a) => a.status === "Offline").length + ", isolated " + state.assets.filter((a) => a.status === "Isolated").length,
        "",
        "DETECTION RULES",
        "  " + state.rules.filter((r) => r.enabled).length + " of " + state.rules.length + " enabled"
    ];
    downloadText("mirsa-security-summary.txt", lines.join("\n"));
}

function renderReports() {
    setText("report-events", state.events.length);
    setText("report-alerts", state.alerts.length);
    setText("report-cases", state.incidents.length + " / " + state.rules.length);
}

// -----------------------------------------------------
// 13. ALERT REGISTRATION
// -----------------------------------------------------
// Every alert, whatever created it, goes through here so the
// 30-alert cap and automatic incident linking happen in one place.
function registerAlert(alert) {
    if (!alert.id) alert.id = state.nextId++;
    state.alerts.unshift(alert);
    if (state.alerts.length > CONFIG.maxAlerts) state.alerts.length = CONFIG.maxAlerts;
    if (state.sim.running && state.sim.collecting) state.sim.alerts.push(alert);   // only alerts caused by scenario events

    // Join an open incident if this alert involves the same address
    const incident = state.incidents.find((item) =>
        item.status !== "Resolved" && (item.source === alert.source || item.source === alert.target));
    if (incident) linkAlertToIncident(incident, alert);
    return alert;
}

function createScriptedAlert(event) {
    return {
        id: state.nextId++,
        title: event.scriptedAlert.title,
        source: event.source,
        target: event.target,
        severity: event.scriptedAlert.severity,
        status: "Open",
        time: event.time,
        category: "Attack simulation (scripted)",
        evidence: state.sim.events.slice()
    };
}

// -----------------------------------------------------
// 14. DETECTION RULES
// -----------------------------------------------------
// A rule says: "if EVENT TYPE happens N times within S seconds (for the
// same source, same target, or anywhere), raise an alert". This is the
// same idea the real backend detection engine will use.
const RULES_KEY = "mirsa.rules";
const GROUP_LABELS = { source: "same source IP", target: "same target", none: "any source" };

const DEFAULT_RULES = [
    { id: "r-brute", name: "Possible brute force", eventTitle: "Failed Login Attempt", threshold: 5, windowSec: 60, group: "source", severity: "High", enabled: true, builtin: true },
    { id: "r-exfil", name: "Possible data exfiltration", eventTitle: "Suspicious Network Connection", threshold: 2, windowSec: 60, group: "source", severity: "High", enabled: true, builtin: true },
    { id: "r-unauth", name: "Repeated unauthorized access", eventTitle: "Unauthorized Access Attempt", threshold: 4, windowSec: 60, group: "none", severity: "Critical", enabled: true, builtin: true }
];

function isValidRule(rule) {
    return Boolean(rule) && typeof rule.id === "string" && typeof rule.name === "string" &&
        typeof rule.eventTitle === "string" && Number.isFinite(rule.threshold) && Number.isFinite(rule.windowSec) &&
        Object.keys(GROUP_LABELS).includes(rule.group) && SEVERITIES.includes(rule.severity);
}

function loadRules() {
    let saved = null;
    try {
        saved = JSON.parse(localStorage.getItem(RULES_KEY));
    } catch (error) {
        console.warn("MIRSA: could not read saved rules.", error);
    }
    const valid = Array.isArray(saved) ? saved.filter(isValidRule) : [];
    const source = valid.length > 0 ? valid : DEFAULT_RULES;
    state.rules = source.map((rule) => Object.assign({}, rule, { triggered: 0 }));
}

function saveRules() {
    try {
        const plain = state.rules.map((rule) => ({
            id: rule.id, name: rule.name, eventTitle: rule.eventTitle, threshold: rule.threshold,
            windowSec: rule.windowSec, group: rule.group, severity: rule.severity, enabled: rule.enabled, builtin: rule.builtin
        }));
        localStorage.setItem(RULES_KEY, JSON.stringify(plain));
    } catch (error) {
        console.warn("MIRSA: could not save rules.", error);
    }
}

// Check one new event against every enabled rule.
function evaluateRules(event) {
    const now = event.time.getTime();
    state.rules.forEach((rule) => {
        if (!rule.enabled || rule.eventTitle !== event.title) return;

        const groupKey = rule.group === "source" ? event.source : (rule.group === "target" ? event.target : "all");
        const buckets = state.ruleHits[rule.id] || (state.ruleHits[rule.id] = {});

        // Keep only matches that are still inside the time window, then add this one
        const recent = (buckets[groupKey] || []).filter((hit) => now - hit.time <= rule.windowSec * 1000);
        recent.push({ time: now, event: event });

        if (recent.length >= rule.threshold) {
            buckets[groupKey] = [];   // start counting again after firing
            rule.triggered++;
            registerAlert({
                id: state.nextId++,
                title: rule.name,
                source: event.source,
                target: event.target,
                severity: rule.severity,
                status: "Open",
                time: event.time,
                category: "Rule detection",
                ruleName: rule.name,
                evidence: recent.map((hit) => hit.event)
            });
        } else {
            buckets[groupKey] = recent;
        }
    });
}

function populateRuleEvents() {
    const select = document.getElementById("rule-event");
    if (!select) return;
    const titles = eventTemplates.map((template) => template.title);
    titles.push("Successful Login");
    select.replaceChildren();
    titles.forEach((title) => {
        const option = createEl("option", "", title);
        option.value = title;
        select.appendChild(option);
    });
}

function renderRules() {
    const body = document.getElementById("rules-body");
    if (!body) return;
    body.replaceChildren();
    setText("rules-count", state.rules.length + (state.rules.length === 1 ? " rule" : " rules"));

    if (state.rules.length === 0) {
        body.appendChild(createEmptyRow("tr", "No rules. Add one below.", 6));
        return;
    }

    state.rules.forEach((rule) => {
        const row = createEl("tr");

        const enabledCell = createEl("td");
        const label = createEl("label", "switch");
        const input = createEl("input");
        input.type = "checkbox";
        input.checked = rule.enabled;
        input.dataset.ruleToggle = rule.id;
        label.append(input, createEl("span", "slider"), createEl("span", "sr-only", "Enable rule " + rule.name));
        enabledCell.appendChild(label);

        const severityCell = createEl("td");
        severityCell.appendChild(severityBadge(rule.severity));

        const countCell = createEl("td", "mono", String(rule.triggered));
        countCell.dataset.ruleCount = rule.id;

        const actionCell = createEl("td");
        if (rule.builtin) {
            actionCell.appendChild(createEl("span", "muted", "Built-in"));
        } else {
            const remove = createEl("button", "link-btn", "Remove");
            remove.type = "button";
            remove.dataset.ruleDelete = rule.id;
            actionCell.appendChild(remove);
        }

        const condition = rule.threshold + "x " + rule.eventTitle + " within " + rule.windowSec + "s, " + GROUP_LABELS[rule.group];
        row.append(enabledCell, createEl("td", "", rule.name), createEl("td", "rule-cond", condition), severityCell, countCell, actionCell);
        body.appendChild(row);
    });
}

// Update only the "Triggered" numbers so the table is not rebuilt every 3 seconds.
function updateRuleCounts() {
    document.querySelectorAll("[data-rule-count]").forEach((cell) => {
        const rule = state.rules.find((item) => item.id === cell.dataset.ruleCount);
        if (rule) cell.textContent = String(rule.triggered);
    });
}

function handleRuleSubmit(submitEvent) {
    submitEvent.preventDefault();
    const nameInput = document.getElementById("rule-name");
    const name = nameInput ? nameInput.value.trim() : "";
    if (!name) {
        showToast("Give the rule a name.");
        return;
    }
    const clamp = (value, min, max, fallback) => Number.isFinite(value) ? Math.min(Math.max(value, min), max) : fallback;

    const rule = {
        id: "r-" + Date.now(),
        name: name,
        eventTitle: document.getElementById("rule-event").value,
        threshold: clamp(parseInt(document.getElementById("rule-threshold").value, 10), 1, 50, 3),
        windowSec: clamp(parseInt(document.getElementById("rule-window").value, 10), 5, 300, 60),
        group: document.getElementById("rule-group").value,
        severity: document.getElementById("rule-severity").value,
        enabled: true,
        builtin: false,
        triggered: 0
    };
    state.rules.push(rule);
    saveRules();
    renderRules();
    nameInput.value = "";
    showToast("Rule added: " + rule.name);
}

function deleteRule(ruleId) {
    state.rules = state.rules.filter((rule) => rule.id !== ruleId || rule.builtin);
    delete state.ruleHits[ruleId];
    saveRules();
    renderRules();
    showToast("Rule removed.");
}

// -----------------------------------------------------
// 15. INCIDENTS, RESPONSE PLAYBOOK AND RESOLUTION
// -----------------------------------------------------
// A case groups related alerts. Each case gets a response playbook:
// containment steps that need an approval, plus manual steps.
// Approved steps change the SIMULATED environment (blocked addresses,
// isolated hosts, disabled accounts). Nothing real is touched.
const ASSIGNEES = ["Unassigned", "Analyst A", "Analyst B", "Analyst C"];

const OUTCOMES = [
    "Confirmed threat - contained",
    "Confirmed threat - fully remediated",
    "False positive",
    "Authorized or expected activity"
];

// Which containment list each control type writes to
const CONTROL_LISTS = { "block-ip": "ips", "isolate-host": "hosts", "disable-account": "accounts" };

const CONTROL_TEXT = {
    "block-ip": {
        label: (value) => "Block " + value,
        action: (value) => "Block " + value + " at the firewall",
        why: "Drops all traffic to and from this address."
    },
    "isolate-host": {
        label: (value) => "Isolate " + value,
        action: (value) => "Isolate " + value + " from the network",
        why: "Cuts the host off so an attacker cannot use it. It stops serving its normal users."
    },
    "disable-account": {
        label: (value) => "Disable account " + value,
        action: (value) => "Disable the account " + value,
        why: "Stops this account from logging in until it is re-enabled."
    }
};

function findAsset(value) {
    return state.assets.find((asset) => asset.name === value || asset.ip === value) || null;
}

function incidentLabel(incident) {
    return "INC-" + String(incident.id).padStart(4, "0");
}

function highestSeverity(alerts) {
    return SEVERITIES.find((severity) => alerts.some((alert) => alert.severity === severity)) || "Low";
}

function addTimeline(incident, kind, text, time) {
    incident.timeline.push({ kind: kind, text: text, time: time || new Date() });
}

// ----- Containment controls (simulated) -----
function isControlActive(type, key) {
    return state.containment[CONTROL_LISTS[type]].some((entry) => entry.key === key);
}

function applyControl(type, key, incident) {
    if (isControlActive(type, key)) return;
    state.containment[CONTROL_LISTS[type]].unshift({ key: key, time: new Date(), incidentId: incident ? incident.id : null });
    if (type === "isolate-host") {
        const asset = findAsset(key);
        if (asset) { asset.previousStatus = asset.status; asset.status = "Isolated"; }
    }
}

// Undo a control. Any playbook step that applied it is marked not done again.
function removeControl(type, key) {
    const list = state.containment[CONTROL_LISTS[type]];
    const index = list.findIndex((entry) => entry.key === key);
    if (index === -1) return;
    list.splice(index, 1);
    if (type === "isolate-host") {
        const asset = findAsset(key);
        if (asset && asset.status === "Isolated") asset.status = asset.previousStatus || "Online";
    }
    state.incidents.forEach((incident) => {
        incident.playbook.forEach((step) => {
            if (step.kind === type && step.value === key && step.done) {
                step.done = false;
                addTimeline(incident, "action", "SIMULATED: Reverted - " + CONTROL_TEXT[type].action(key) + " was undone.");
            }
        });
    });
}

// Turn a live event into a "blocked" event when a control is active.
// Blocked events are Low severity and never raise alerts.
function applyContainment(event) {
    const c = state.containment;
    const touches = (key) => event.source === key || event.target === key;
    const hostHit = c.hosts.some((entry) => {
        const asset = findAsset(entry.key);
        return touches(entry.key) || (asset && (touches(asset.ip) || touches(asset.name)));
    });
    const ipHit = c.ips.some((entry) => touches(entry.key));
    const accountHit = event.category === "Authentication" && c.accounts.some((entry) => entry.key === event.target);

    if (!ipHit && !hostHit && !accountHit) return;
    const login = accountHit && !ipHit && !hostHit;
    event.title = login ? "Login Blocked" : "Connection Blocked";
    event.description = "Stopped by a simulated containment control. Original: " + event.source + " to " + event.target + ".";
    event.severity = "Low";
    event.type = "normal";
    event.category = "Containment";
    event.blocked = true;
    delete event.scriptedAlert;
    delete event.trafficBoost;
}

// ----- Playbook -----
function addStep(incident, step) {
    if (incident.playbook.some((item) => item.kind === step.kind && item.value === step.value)) return;
    step.id = "s" + (incident.playbook.length + 1) + "-" + step.kind;
    step.done = step.kind !== "manual" && isControlActive(step.kind, step.value);   // already in place
    step.doneAt = step.done ? new Date() : null;
    // Containment steps go above the manual steps
    const firstManual = incident.playbook.findIndex((item) => item.kind === "manual");
    if (step.kind === "manual" || firstManual === -1) incident.playbook.push(step);
    else incident.playbook.splice(firstManual, 0, step);
}

// Called when a case is created and whenever an alert joins it.
function updatePlaybook(incident) {
    incident.alerts.forEach((alert) => {
        [alert.source, alert.target].forEach((value) => {
            if (USER_NAMES.includes(value)) addStep(incident, { kind: "disable-account", value: value });
            else if (findAsset(value)) addStep(incident, { kind: "isolate-host", value: findAsset(value).name });
        });
    });
    // Block the case's source address unless it is one of our own assets
    if (!findAsset(incident.source) && !USER_NAMES.includes(incident.source)) {
        addStep(incident, { kind: "block-ip", value: incident.source });
    }
    addStep(incident, { kind: "manual", value: "review", label: "Review the evidence and confirm whether the activity was authorized" });
    addStep(incident, { kind: "manual", value: "credentials", label: "Reset credentials and check for changes made during the incident" });
    addStep(incident, { kind: "manual", value: "document", label: "Record what happened and what was changed" });
}

function stepLabel(step) {
    return step.kind === "manual" ? step.label : CONTROL_TEXT[step.kind].label(step.value);
}

function playbookProgress(incident) {
    const done = incident.playbook.filter((step) => step.done).length;
    return done + " of " + incident.playbook.length + " steps done";
}

function completePlaybookStep(incident, step) {
    applyControl(step.kind, step.value, incident);
    step.done = true;
    step.doneAt = new Date();
    if (incident.status === "Open") incident.status = "Investigating";
    addTimeline(incident, "action", "SIMULATED: " + CONTROL_TEXT[step.kind].action(step.value) + ". Approved by Administrator. No real action was taken.");
    renderAll();
    renderContainment();
    renderIncidentDetail(true);
    showToast((state.mode === "live" ? "Applied: " : "Applied (simulated): ") + stepLabel(step));
}

// Every containment step needs an explicit approval first
function confirmPlaybookStep(incident, step) {
    openModal("Approval required", incidentLabel(incident) + " - containment action", [
        ["Action", CONTROL_TEXT[step.kind].action(step.value)],
        ["Effect", CONTROL_TEXT[step.kind].why],
        ["Reversible", "Yes. Undo it from the Containment page or from this case."],
        ["Scope", "Simulated. Only this dashboard changes. Nothing outside MIRSA is touched."]
    ], [
        { label: "Cancel", handler: closeModal },
        { label: "Approve and apply", primary: true, handler: () => { closeModal(); completePlaybookStep(incident, step); } }
    ]);
}

function toggleManualStep(incident, step) {
    step.done = !step.done;
    step.doneAt = step.done ? new Date() : null;
    addTimeline(incident, "action", (step.done ? "Completed: " : "Reopened: ") + step.label);
    renderIncidentDetail(true);
}

function revertPlaybookStep(incident, step) {
    removeControl(step.kind, step.value);
    renderAll();
    renderContainment();
    renderIncidentDetail(true);
    showToast("Undone: " + stepLabel(step));
}

// ----- Linking alerts to cases -----
function firstTarget(incident) {
    return incident.alerts.length > 0 ? incident.alerts[incident.alerts.length - 1].target : "the affected system";
}

function linkAlertToIncident(incident, alert) {
    if (incident.alerts.includes(alert)) return;
    incident.alerts.push(alert);
    alert.incidentId = incident.id;
    addTimeline(incident, "alert", "Alert: " + alert.title + " (" + alert.severity + ")", alert.time);

    (alert.evidence || []).forEach((event) => {
        if (incident.seenEvents.has(event.id)) return;
        incident.seenEvents.add(event.id);
        addTimeline(incident, "event", event.title + ": " + event.source + " to " + event.target, event.time);
    });
    incident.severity = highestSeverity(incident.alerts);
    updatePlaybook(incident);
}

function createIncident(alert, customTitle) {
    const incident = {
        id: state.nextIncidentId++,
        title: customTitle || (alert.title + " from " + alert.source),
        source: alert.source,
        severity: alert.severity,
        status: "Open",
        assignee: "Unassigned",
        alerts: [],
        timeline: [],
        playbook: [],
        resolution: null,
        seenEvents: new Set(),
        created: new Date()
    };
    addTimeline(incident, "system", "Case opened from alert ALR-" + String(alert.id).padStart(5, "0"));
    state.incidents.unshift(incident);

    // Pull in other alerts that involve the same address
    const related = state.alerts.filter((item) =>
        item !== alert && !item.incidentId && (item.source === alert.source || item.target === alert.source));
    [alert].concat(related).forEach((item) => linkAlertToIncident(incident, item));
    return incident;
}

function openIncidentForAlert(alert) {
    const incident = state.incidents.find((item) => item.id === alert.incidentId) || createIncident(alert);
    closeModal();
    state.selectedIncident = incident.id;
    if (location.hash === "#incidents") {
        renderIncidentList();
        renderIncidentDetail(true);
    } else {
        location.hash = "#incidents";   // navigate() draws the incident view
    }
}

function getSelectedIncident() {
    return state.incidents.find((item) => item.id === state.selectedIncident) || null;
}

// ----- Resolution -----
// Asks for an outcome and notes, then calls onConfirm(outcome, notes).
function openResolutionDialog(title, subtitle, contextRows, onConfirm) {
    const select = createEl("select");
    select.id = "resolve-outcome";
    OUTCOMES.forEach((item) => {
        const option = createEl("option", "", item);
        option.value = item;
        select.appendChild(option);
    });
    const notes = createEl("textarea");
    notes.id = "resolve-notes";
    notes.rows = 3;
    notes.maxLength = 400;
    notes.placeholder = "What was found and what was done (optional)";
    notes.setAttribute("aria-label", "Resolution notes");

    openModal(title, subtitle, contextRows.concat([["Outcome", select], ["Notes", notes]]), [
        { label: "Cancel", handler: closeModal },
        { label: "Resolve", primary: true, handler: () => { closeModal(); onConfirm(select.value, notes.value.trim()); } }
    ]);
}

function requestIncidentResolution(incident) {
    const open = incident.playbook.filter((step) => !step.done).length;
    openResolutionDialog(incident.title, incidentLabel(incident) + " - resolve case", [
        ["Linked alerts", String(incident.alerts.length)],
        ["Playbook", playbookProgress(incident) + (open > 0 ? " (unfinished steps stay unfinished)" : "")]
    ], (outcome, notes) => resolveIncident(incident, outcome, notes));
}

function resolveIncident(incident, outcome, notes) {
    const resolution = { outcome: outcome, notes: notes, time: new Date(), by: incident.assignee === "Unassigned" ? "Administrator" : incident.assignee };
    incident.status = "Resolved";
    incident.resolution = resolution;
    addTimeline(incident, "system", "Case resolved: " + outcome + (notes ? ". " + notes : ""));
    incident.alerts.forEach((alert) => {
        alert.status = "Resolved";
        alert.resolution = resolution;
        if (typeof liveSyncAlert === "function") liveSyncAlert(alert);
    });
    addTimeline(incident, "system", "Linked alerts marked resolved");
    renderAll();
    renderContainment();
    renderIncidentDetail(true);
    showToast(incidentLabel(incident) + " resolved.");
}

function resolveAlertWithDialog(alert) {
    openResolutionDialog(alert.title, "Resolve alert", [
        ["Source IP", alert.source],
        ["Target", alert.target]
    ], (outcome, notes) => {
        alert.status = "Resolved";
        alert.resolution = { outcome: outcome, notes: notes, time: new Date() };
        if (typeof liveSyncAlert === "function") liveSyncAlert(alert);
        const incident = state.incidents.find((item) => item.id === alert.incidentId);
        if (incident) addTimeline(incident, "system", "Alert resolved: " + alert.title + " - " + outcome + (notes ? ". " + notes : ""));
        renderAll();
        renderIncidentDetail(true);
        showToast("Alert resolved: " + outcome);
    });
}

function setIncidentStatus(incident, status) {
    if (incident.status === status) return;
    if (status === "Resolved") {
        requestIncidentResolution(incident);
        renderIncidentDetail(true);   // put the drop-down back until the dialog is confirmed
        return;
    }
    const reopening = incident.status === "Resolved";
    incident.status = status;
    addTimeline(incident, "system", reopening ? "Case reopened as " + status : "Status changed to " + status);
    if (reopening) {
        incident.resolution = null;
        incident.alerts.forEach((alert) => {
            if (alert.status === "Resolved") {
                alert.status = status; alert.resolution = null;
                if (typeof liveSyncAlert === "function") liveSyncAlert(alert);
            }
        });
    }
    renderAll();
    renderIncidentDetail(true);
    showToast(incidentLabel(incident) + " is now " + status.toLowerCase() + ".");
}

// ----- Case report -----
function buildIncidentReport(incident) {
    const lines = [];
    const line = (text) => lines.push(text === undefined ? "" : text);
    line("MIRSA CASE REPORT - " + incidentLabel(incident));
    line("SIMULATED DATA. Generated by the MIRSA frontend prototype. Not evidence of a real incident.");
    line();
    line("Title:       " + incident.title);
    line("Severity:    " + incident.severity);
    line("Status:      " + incident.status);
    line("Assigned to: " + incident.assignee);
    line("Opened:      " + formatDateTime(incident.created));
    if (incident.resolution) {
        line("Resolved:    " + formatDateTime(incident.resolution.time) + " by " + incident.resolution.by);
        line("Outcome:     " + incident.resolution.outcome);
        if (incident.resolution.notes) line("Notes:       " + incident.resolution.notes);
    }
    line();
    line("LINKED ALERTS (" + incident.alerts.length + ")");
    incident.alerts.forEach((alert) => line("- [" + alert.severity + "] " + alert.title + ": " + alert.source + " to " + alert.target + " (" + alert.status + ")"));
    line();
    line("RESPONSE PLAYBOOK (" + playbookProgress(incident) + ")");
    incident.playbook.forEach((step) => line("- [" + (step.done ? "x" : " ") + "] " + stepLabel(step)));
    line();
    line("TIMELINE");
    incident.timeline.slice().sort((a, b) => a.time - b.time).forEach((entry) => line(formatDateTime(entry.time) + "  " + entry.text));
    return lines.join("\n");
}

function downloadText(filename, text) {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = createEl("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Downloaded " + filename);
}

// ----- Incident list and detail -----
function renderIncidentList() {
    const open = state.incidents.filter((item) => item.status !== "Resolved").length;
    setText("incidents-open", open);
    setText("incidents-closed", state.incidents.length - open);
    setText("incidents-alerts", state.incidents.reduce((sum, item) => sum + item.alerts.length, 0));

    const list = document.getElementById("incident-list");
    if (!list) return;
    list.replaceChildren();
    if (state.incidents.length === 0) {
        list.appendChild(createEmptyRow("li", "No incidents yet. Open a case from any alert, or run the attack simulation on the Overview."));
        return;
    }
    state.incidents.forEach((incident) => {
        const entry = createEl("li");
        const button = createEl("button", "case-item");
        button.type = "button";
        button.dataset.incidentId = incident.id;
        if (incident.id === state.selectedIncident) button.setAttribute("aria-current", "true");
        const text = createEl("span");
        text.append(
            createEl("strong", "", incident.title),
            createEl("small", "", incidentLabel(incident) + " - " + incident.status + " - " + incident.alerts.length + " alerts")
        );
        button.append(text, severityBadge(incident.severity));
        entry.appendChild(button);
        list.appendChild(entry);
    });
}

function makeSelectField(labelText, options, value, onChange) {
    const label = createEl("label");
    const select = createEl("select");
    options.forEach((item) => {
        const option = createEl("option", "", item);
        option.value = item;
        option.selected = item === value;
        select.appendChild(option);
    });
    select.addEventListener("change", () => onChange(select.value));
    label.append(document.createTextNode(labelText), select);
    return label;
}

// The detail panel is rebuilt only when something changed, so typing a note
// or opening a drop-down is never interrupted by the 3-second live feed.
function renderIncidentDetail(force) {
    const host = document.getElementById("incident-detail");
    if (!host) return;

    const incident = getSelectedIncident();
    const signature = incident
        ? [incident.id, incident.status, incident.assignee, incident.severity, incident.timeline.length,
            incident.alerts.map((a) => a.status).join(","),
            incident.playbook.map((s) => (s.done ? 1 : 0)).join(""), incident.playbook.length,
            incident.resolution ? incident.resolution.outcome : ""].join("|")
        : "none";

    const noteInput = host.querySelector("#incident-note");
    const isTyping = noteInput && (noteInput === document.activeElement || noteInput.value);
    if (!force && (host.dataset.signature === signature || isTyping)) return;
    host.dataset.signature = signature;
    host.replaceChildren();

    if (!incident) {
        const empty = createEl("div", "empty-state big");
        empty.append(createEl("h3", "", "No case selected"), createEl("p", "", "Select a case on the left. To start one, open any alert and choose Open incident case, or watch a full investigation play out."));
        const demo = createEl("button", "btn sim", "Run the attack simulation");
        demo.type = "button";
        demo.addEventListener("click", () => {
            location.hash = "#overview";
            setTimeout(runAttackSimulation, 400);
        });
        empty.appendChild(demo);
        host.appendChild(empty);
        return;
    }

    // Header
    const header = createEl("div", "panel-header");
    const titleBox = createEl("div");
    titleBox.append(createEl("h3", "", incident.title), createEl("p", "", incidentLabel(incident) + " - opened " + formatDateTime(incident.created)));
    header.append(titleBox, severityBadge(incident.severity));

    // Status and assignee
    const controls = createEl("div", "case-controls");
    controls.append(
        makeSelectField("Status", ["Open", "Investigating", "Resolved"], incident.status, (value) => setIncidentStatus(incident, value)),
        makeSelectField("Assigned to", ASSIGNEES, incident.assignee, (value) => {
            incident.assignee = value;
            addTimeline(incident, "system", "Assigned to " + value);
            renderIncidentList();
            renderIncidentDetail(true);
        })
    );

    // Resolution banner
    let banner = null;
    if (incident.resolution) {
        banner = createEl("div", "resolution-banner");
        banner.append(createEl("strong", "", "Resolved: " + incident.resolution.outcome));
        banner.append(document.createTextNode(" on " + formatDateTime(incident.resolution.time) + " by " + incident.resolution.by +
            (incident.resolution.notes ? ". " + incident.resolution.notes : ".")));
    }

    // Playbook
    const playbook = createEl("ul", "settings-list playbook");
    incident.playbook.forEach((step) => {
        const item = createEl("li", step.done ? "step-done" : "");
        const text = createEl("div");
        text.append(createEl("strong", "", (step.done ? "Done - " : "") + stepLabel(step)));
        if (step.kind !== "manual") text.append(createEl("p", "", CONTROL_TEXT[step.kind].why));
        const buttons = createEl("div", "button-row");
        const button = createEl("button", "btn" + (step.done ? "" : " primary"));
        button.type = "button";
        if (step.kind === "manual") {
            button.textContent = step.done ? "Undo" : "Mark done";
            button.addEventListener("click", () => toggleManualStep(incident, step));
        } else if (step.done) {
            button.textContent = "Undo";
            button.addEventListener("click", () => revertPlaybookStep(incident, step));
        } else {
            button.textContent = "Review and apply";
            button.disabled = incident.status === "Resolved";
            button.addEventListener("click", () => confirmPlaybookStep(incident, step));
        }
        buttons.appendChild(button);
        item.append(text, buttons);
        playbook.appendChild(item);
    });
    const progress = createEl("p", "progress-note", playbookProgress(incident) + ". Containment steps ask for approval and can be undone.");

    // Linked alerts
    const alertList = createEl("ul", "settings-list");
    incident.alerts.forEach((alert) => {
        const item = createEl("li");
        const text = createEl("div");
        text.append(createEl("strong", "", alert.title), createEl("p", "", alert.source + " to " + alert.target + " - " + formatTime(alert.time)));
        const badges = createEl("div", "button-row");
        badges.append(severityBadge(alert.severity), statusPill(alert.status));
        item.append(text, badges);
        alertList.appendChild(item);
    });

    // Timeline, oldest first
    const timeline = createEl("ol", "case-timeline");
    incident.timeline.slice().sort((a, b) => a.time - b.time).forEach((entry) => {
        const item = createEl("li", "kind-" + entry.kind);
        item.append(createEl("time", "", formatTime(entry.time)), createEl("span", "", entry.text));
        timeline.appendChild(item);
    });

    // Add a note
    const noteForm = createEl("form", "note-form");
    const input = createEl("input");
    input.type = "text";
    input.id = "incident-note";
    input.maxLength = 200;
    input.placeholder = "Add an investigation note";
    input.setAttribute("aria-label", "Investigation note");
    const submit = createEl("button", "btn primary", "Add note");
    submit.type = "submit";
    noteForm.append(input, submit);
    noteForm.addEventListener("submit", (submitEvent) => {
        submitEvent.preventDefault();
        const text = input.value.trim();
        if (!text) return;
        addTimeline(incident, "note", "Note: " + text);
        renderIncidentDetail(true);
        const fresh = document.getElementById("incident-note");
        if (fresh) fresh.focus();
    });

    const reportButton = createEl("button", "btn", "Download case report");
    reportButton.type = "button";
    reportButton.addEventListener("click", async () => {
        if (state.mode === "live" && incident.synced && typeof lrServerReport === "function") {
            try { downloadText(incidentLabel(incident) + "-report.txt", await lrServerReport(incident)); return; } catch (e) { showToast(e.message); }
        }
        downloadText(incidentLabel(incident) + "-report.txt", buildIncidentReport(incident));
    });
    const reportRow = createEl("div", "button-row");
    reportRow.appendChild(reportButton);

    const disclaimer = createEl("p", "note", state.mode === "live"
        ? "Cases, notes and approvals are saved on the MIRSA server and recorded in the audit log. Blocks and isolations are recorded as the desired state; they take effect on a machine when a MIRSA agent running with enforcement turned on applies them."
        : "Response steps are simulated. They change this dashboard only. MIRSA is not connected to any firewall, host or directory. Cases live in this browser session only.");

    host.append(header, controls);
    if (banner) host.appendChild(banner);
    host.append(
        createEl("h4", "subhead", "Response playbook"), progress, playbook,
        createEl("h4", "subhead", "Linked alerts"), alertList,
        createEl("h4", "subhead", "Timeline"), timeline,
        noteForm, reportRow, disclaimer
    );
}

// ----- Containment page -----
function fillContainmentTable(bodyId, type, emptyMessage) {
    const tbody = document.getElementById(bodyId);
    if (!tbody) return;
    const list = state.containment[CONTROL_LISTS[type]];
    tbody.replaceChildren();
    if (list.length === 0) {
        tbody.appendChild(createEmptyRow("tr", emptyMessage, 4));
        return;
    }
    list.forEach((entry) => {
        const incident = state.incidents.find((item) => item.id === entry.incidentId);
        const undo = createEl("button", "btn", "Undo");
        undo.type = "button";
        undo.dataset.containUndo = type;
        undo.dataset.containKey = entry.key;
        const actionCell = createEl("td");
        actionCell.appendChild(undo);
        const row = createEl("tr");
        row.append(createEl("td", "mono", entry.key), createEl("td", "mono", formatTime(entry.time)), createEl("td", "", incident ? incidentLabel(incident) : "Added manually"), actionCell);
        tbody.appendChild(row);
    });
}

function renderContainment() {
    setText("contain-ips-count", state.containment.ips.length);
    setText("contain-hosts-count", state.containment.hosts.length);
    setText("contain-accounts-count", state.containment.accounts.length);
    fillContainmentTable("blocked-ips-body", "block-ip", "No addresses are blocked.");
    fillContainmentTable("isolated-hosts-body", "isolate-host", "No hosts are isolated.");
    fillContainmentTable("disabled-accounts-body", "disable-account", "No accounts are disabled.");
}

function handleBlockIpSubmit(submitEvent) {
    submitEvent.preventDefault();
    const input = document.getElementById("block-ip-input");
    const value = input.value.trim();
    const parts = value.split(".");
    const valid = parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
    if (!valid) {
        showToast("Enter a valid IPv4 address, for example 203.0.113.50.");
        return;
    }
    if (findAsset(value)) {
        showToast("That is one of your own assets. Isolate it from a case instead.");
        return;
    }
    if (isControlActive("block-ip", value)) {
        showToast(value + " is already blocked.");
        return;
    }
    applyControl("block-ip", value, null);
    input.value = "";
    renderContainment();
    showToast((state.mode === "live" ? "Blocked: " : "Blocked (simulated): ") + value);
}

// -----------------------------------------------------
// 16. ATTACK SIMULATION
// -----------------------------------------------------
// Plays a scripted multi-stage intrusion so the whole product can be
// demonstrated: failed logins, a login that succeeds, a privilege change,
// then data leaving the network. Everything is simulated.
const ATTACKER_IP = "203.0.113.77";   // reserved documentation address, not a real host

function makeEvent(fields) {
    return Object.assign({ id: state.nextId++, type: "warning", time: new Date() }, fields);
}

function buildScenario() {
    const host = state.assets.find((asset) => asset.name === "SERVER-01");
    const hostIp = host ? host.ip : "10.0.0.11";
    const steps = [];

    for (let attempt = 1; attempt <= 5; attempt++) {
        steps.push({
            label: "Failed login " + attempt + " of 5",
            event: { title: "Failed Login Attempt", description: "Unsuccessful authentication for the admin account.", severity: "Medium", category: "Authentication", source: ATTACKER_IP, target: "admin" }
        });
    }
    steps.push({
        label: "Login succeeds after failures",
        event: {
            title: "Successful Login", description: "Login succeeded after repeated failures from the same address.", severity: "High", category: "Authentication",
            source: ATTACKER_IP, target: "admin",
            scriptedAlert: { title: "Successful login after repeated failures", severity: "High" }
        }
    });
    steps.push({
        label: "Privilege change",
        event: {
            title: "Administrative Change", description: "Account added to the administrators group.", severity: "Critical", category: "Configuration",
            source: ATTACKER_IP, target: "SERVER-01",
            scriptedAlert: { title: "Privilege escalation by suspected compromised account", severity: "Critical" }
        }
    });
    for (let transfer = 1; transfer <= 3; transfer++) {
        steps.push({
            label: "Outbound transfer " + transfer + " of 3",
            event: {
                title: "Suspicious Network Connection", description: "Large outbound transfer to an unrecognized external address.", severity: "High", category: "Network",
                source: hostIp, target: ATTACKER_IP, trafficBoost: 80
            }
        });
    }
    return steps;
}

function setSimulationUi(running, message) {
    const button = document.getElementById("sim-run-btn");
    if (button) {
        button.disabled = running;
        button.classList.toggle("running", running);
        button.textContent = running ? "Simulation running..." : "Run attack simulation";
    }
    setText("sim-status", message || "");
}

function runAttackSimulation() {
    if (state.sim.running) return;
    if (state.mode === "live") { showToast("The attack simulation only runs in demo mode, so it cannot mix fake events into your real data."); return; }
    const steps = buildScenario();
    state.sim = { running: true, events: [], alerts: [] };
    showToast("Attack simulation started. All activity is simulated.");

    let index = 0;
    function runStep() {
        if (index >= steps.length) {
            finishSimulation();
            return;
        }
        const step = steps[index];
        setSimulationUi(true, "Step " + (index + 1) + " of " + steps.length + ": " + step.label);
        advanceHourBucket();
        const event = makeEvent(step.event);
        state.sim.events.push(event);
        processEvent(event, { scenario: true });
        index++;
        setTimeout(runStep, 1400);
    }
    runStep();
}

function finishSimulation() {
    // Open one case for the most serious alert; related alerts are pulled in automatically
    const alerts = state.sim.alerts;
    const lead = SEVERITIES.map((severity) => alerts.find((alert) => alert.severity === severity)).find(Boolean);
    let message = "Simulation complete.";
    if (lead) {
        const incident = createIncident(lead, "Suspected account compromise from " + ATTACKER_IP);
        state.selectedIncident = incident.id;
        message = "Simulation complete. " + incidentLabel(incident) + " opened with " + incident.alerts.length + " alerts.";
        renderAll();
        showToast(message + " Open Incidents to investigate.");
    } else {
        showToast("Simulation complete. No alerts were raised. The sources may be blocked by containment, or the detection rules may be disabled.");
    }
    state.sim.running = false;
    setSimulationUi(false, message);
    setTimeout(() => { if (!state.sim.running) setText("sim-status", ""); }, 12000);
}

// -----------------------------------------------------
// 17. LIVE RADAR AND CURSOR GLOW
// -----------------------------------------------------
// The radar sweep is driven from here (not by a CSS animation) so each dot
// can light up exactly when the sweep line passes over it.
const RADAR_PERIOD_MS = 5000;
const REDUCED_MOTION = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

let lastBearing = -1;

function radarFrame(now) {
    const radar = document.getElementById("radar");
    const sweep = radar && radar.querySelector(".radar-sweep");
    // Skip all work while the Overview is hidden
    if (radar && sweep && radar.offsetParent !== null) {
        const angle = ((now % RADAR_PERIOD_MS) / RADAR_PERIOD_MS) * 360;
        sweep.style.transform = "rotate(" + angle + "deg)";

        let found = 0, total = 0;
        radar.querySelectorAll(".blip, .asset-dot").forEach((dot) => {
            const isAsset = dot.classList.contains("asset-dot");
            const dotAngle = Number(dot.dataset.angle);
            const behind = (angle - dotAngle + 360) % 360;   // degrees since the sweep passed
            const glow = behind < 140 ? 1 - behind / 140 : 0;
            total++;
            if (dotAngle <= angle) found++;
            if (isAsset) {
                // Assets are invisible until the sweep finds them, then they fade out again
                dot.style.opacity = String(0.06 + 0.9 * glow * glow);
                dot.style.transform = "scale(" + (0.7 + 0.8 * glow) + ")";
            } else {
                const age = Number(dot.dataset.age) || 1;
                dot.style.opacity = String((0.3 + 0.7 * glow) * age);
                dot.style.transform = "scale(" + (1 + 0.7 * glow) + ")";
            }
        });

        const bearing = Math.floor(angle);
        if (bearing !== lastBearing) {
            lastBearing = bearing;
            const readout = document.getElementById("radar-readout");
            if (readout) readout.textContent = "SCANNING  " + String(bearing).padStart(3, "0") + "\u00B0  |  FOUND " + found + " OF " + total;
        }
    }
    requestAnimationFrame(radarFrame);
}

function startRadar() {
    if (REDUCED_MOTION) return;   // keep the radar still for people who ask for less motion
    requestAnimationFrame(radarFrame);
}

// A soft purple patch that follows the pointer. Purely decorative.
function setupCursorGlow() {
    if (!window.matchMedia || !window.matchMedia("(hover: hover) and (pointer: fine)").matches) return;   // not on touch screens
    const glow = createEl("div", "cursor-glow");
    glow.setAttribute("aria-hidden", "true");
    document.body.appendChild(glow);

    let x = window.innerWidth / 2, y = window.innerHeight / 2;
    let targetX = x, targetY = y;
    document.addEventListener("pointermove", (event) => {
        targetX = event.clientX;
        targetY = event.clientY;
        glow.classList.add("on");
    }, { passive: true });
    document.documentElement.addEventListener("pointerleave", () => glow.classList.remove("on"));

    function follow() {
        // Ease toward the pointer so the glow trails it slightly
        const ease = REDUCED_MOTION ? 1 : 0.22;
        x += (targetX - x) * ease;
        y += (targetY - y) * ease;
        glow.style.transform = "translate3d(" + (x - 90) + "px," + (y - 90) + "px,0)";
        requestAnimationFrame(follow);
    }
    follow();
}

// -----------------------------------------------------
// 12. EVENT LISTENERS AND STARTUP
// -----------------------------------------------------
// Every listener is registered exactly once, inside init().
function bindEvents() {
    window.addEventListener("hashchange", navigate);
    window.addEventListener("resize", moveNavIndicator);

    // One click handler for all dynamic content (event delegation)
    document.addEventListener("click", (event) => {
        const target = event.target;

        const chip = target.closest(".chip");
        if (chip) {
            const group = chip.dataset.filterGroup;
            state.filters[group] = chip.dataset.filterValue;
            document.querySelectorAll('.chip[data-filter-group="' + group + '"]').forEach((other) => {
                other.setAttribute("aria-pressed", String(other === chip));
            });
            renderEvents();
            renderAlerts();
            renderAssets();
            return;
        }

        const eventItem = target.closest("[data-event-id]");
        if (eventItem) {
            const found = state.events.find((item) => item.id === Number(eventItem.dataset.eventId));
            if (found) openEventDetail(found);
            else showToast("That event has rotated out of the 8-event history.");
            return;
        }

        const alertRow = target.closest("[data-alert-id]");
        if (alertRow) {
            openAlertDetail(Number(alertRow.dataset.alertId));
            return;
        }

        const searchHit = target.closest(".search-hit");
        if (searchHit) {
            if (searchHit.dataset.searchEvent) {
                const found = state.events.find((item) => item.id === Number(searchHit.dataset.searchEvent));
                if (found) openEventDetail(found);
                else showToast("That event has rotated out of the 8-event history.");
            } else {
                openAlertDetail(Number(searchHit.dataset.searchAlert));
            }
            clearSearch();
            return;
        }

        const notification = target.closest("[data-notif-index]");
        if (notification) {
            const item = state.notifications[Number(notification.dataset.notifIndex)];
            if (item) {
                item.read = true;
                renderNotifications();
                setNotificationPanel(false);
                openEventDetail(item.event);
            }
            return;
        }

        const ruleToggle = target.closest("[data-rule-toggle]");
        if (ruleToggle) {
            const rule = state.rules.find((item) => item.id === ruleToggle.dataset.ruleToggle);
            if (rule) {
                rule.enabled = ruleToggle.checked;
                saveRules();
                showToast("Rule " + (rule.enabled ? "enabled" : "disabled") + ": " + rule.name);
            }
            return;
        }

        const ruleDelete = target.closest("[data-rule-delete]");
        if (ruleDelete) {
            deleteRule(ruleDelete.dataset.ruleDelete);
            return;
        }

        const undoButton = target.closest("[data-contain-undo]");
        if (undoButton) {
            removeControl(undoButton.dataset.containUndo, undoButton.dataset.containKey);
            renderAll();
            renderContainment();
            renderIncidentDetail(true);
            showToast("Control removed: " + undoButton.dataset.containKey);
            return;
        }

        const incidentItem = target.closest("[data-incident-id]");
        if (incidentItem) {
            state.selectedIncident = Number(incidentItem.dataset.incidentId);
            renderIncidentList();
            renderIncidentDetail(true);
            return;
        }

        if (target.closest("[data-close-modal]")) {
            closeModal();
            return;
        }

        // Click outside: close the search results and notification panel
        if (!target.closest(".search")) renderSearchResults("");
        if (!target.closest(".notif-wrap")) { setNotificationPanel(false); setAccountPanel(false); }
    });

    // Keyboard: Enter or Space activates focused rows, Escape closes overlays, "/" focuses search
    document.addEventListener("keydown", (event) => {
        const modal = document.getElementById("modal");
        const modalOpen = modal && !modal.hidden;

        if (event.key === "Escape") {
            closeModal();
            setNotificationPanel(false);
            setAccountPanel(false);
            clearSearch();
            setSidebar(false);
            return;
        }

        if (modalOpen && event.key === "Tab") {
            const focusable = modal.querySelectorAll("button");
            const first = focusable[0], last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
            else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
            return;
        }

        const activatable = event.target.closest && event.target.closest("[data-event-id], [data-alert-id]");
        if (activatable && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            activatable.click();
            return;
        }

        const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(event.target.tagName);
        if (event.key === "/" && !typing && !modalOpen) {
            event.preventDefault();
            const input = document.getElementById("search-input");
            if (input) input.focus();
        }
    });

    const searchInput = document.getElementById("search-input");
    if (searchInput) searchInput.addEventListener("input", () => renderSearchResults(searchInput.value.trim().toLowerCase()));

    const refreshButton = document.getElementById("refresh-btn");
    if (refreshButton) refreshButton.addEventListener("click", refreshDashboard);

    const menuToggle = document.getElementById("menu-toggle");
    if (menuToggle) menuToggle.addEventListener("click", () => setSidebar(menuToggle.getAttribute("aria-expanded") !== "true"));
    const scrim = document.getElementById("scrim");
    if (scrim) scrim.addEventListener("click", () => setSidebar(false));

    const notifButton = document.getElementById("notif-btn");
    if (notifButton) notifButton.addEventListener("click", () => setNotificationPanel(notifButton.getAttribute("aria-expanded") !== "true"));
    const accountButton = document.getElementById("account-btn");
    if (accountButton) accountButton.addEventListener("click", () => setAccountPanel(accountButton.getAttribute("aria-expanded") !== "true"));
    const assetSearch = document.getElementById("asset-search");
    if (assetSearch) assetSearch.addEventListener("input", () => { state.assetQuery = assetSearch.value; renderAssets(); });
    [["export-assets-btn", exportAssets], ["export-incidents-btn", exportIncidents], ["export-rules-btn", exportRules], ["export-summary-btn", exportSummary]].forEach(([id, handler]) => {
        const button = document.getElementById(id);
        if (button) button.addEventListener("click", handler);
    });

    const markRead = document.getElementById("notif-mark-read");
    if (markRead) markRead.addEventListener("click", () => {
        state.notifications.forEach((item) => { item.read = true; });
        renderNotifications();
    });

    const statusFilter = document.getElementById("alert-status-filter");
    if (statusFilter) statusFilter.addEventListener("change", () => {
        state.filters.alertStatus = statusFilter.value;
        renderAlerts();
    });

    // Settings
    const bindSetting = (id, key) => {
        const input = document.getElementById(id);
        if (input) input.addEventListener("change", () => handleSettingChange(key, input.checked));
    };
    bindSetting("setting-live-feed", "liveFeed");
    bindSetting("setting-notify", "notify");
    bindSetting("setting-clock24", "clock24");

    const clearButton = document.getElementById("clear-data-btn");
    if (clearButton) clearButton.addEventListener("click", () => {
        state.events = [];
        state.notifications = [];
        renderAll();
        showToast("Event history and notifications cleared.");
    });

    const exportEventsButton = document.getElementById("export-events-btn");
    if (exportEventsButton) exportEventsButton.addEventListener("click", exportEvents);
    const exportAlertsButton = document.getElementById("export-alerts-btn");
    if (exportAlertsButton) exportAlertsButton.addEventListener("click", exportAlerts);

    const ruleForm = document.getElementById("rule-form");
    if (ruleForm) ruleForm.addEventListener("submit", handleRuleSubmit);

    const blockForm = document.getElementById("block-ip-form");
    if (blockForm) blockForm.addEventListener("submit", handleBlockIpSubmit);

    const simButton = document.getElementById("sim-run-btn");
    if (simButton) simButton.addEventListener("click", runAttackSimulation);
}

function init() {
    loadSettings();
    loadRules();
    seedData();
    seedLiveData();
    syncSettingsControls();
    populateRuleEvents();
    renderRules();
    renderContainment();
    bindEvents();
    startRadar();
    setupCursorGlow();

    updateClock();
    setInterval(updateClock, 1000);

    navigate();
    renderAll();
    setText("last-refreshed", "Last refreshed: " + formatTime(new Date()));

    renderHealth();
    setInterval(tickTraffic, 1000);                                              // throughput moves every second
    setInterval(() => { if (state.feedTimer !== null) renderHealth(); }, 2000);  // response times jitter

    if (state.settings.liveFeed) startFeed();
    else renderFeedStatus();

    if (typeof bindInsights === "function") bindInsights();   // status banner and chart interactions (insights.js)
    if (typeof bindLive === "function") bindLive();           // real data for signed-in staff (live.js)
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();
