// =====================================================
// MIRSA - Insights (v1.8)
// 1. Overall system status banner
// 2. Activity chart with 24h / 7d / 30d ranges and clickable bars
// 3. Bar detail dialog (severity split, minute or hour series, top types, sources, targets)
// All numbers are SIMULATED. Past periods come from a seeded generator, so a given
// hour or day always shows the same figures. The current hour also counts live events.
// Loaded BEFORE dashboard.js (which calls bindInsights() once it has started). Uses dashboard.js helpers at run time.
// =====================================================

"use strict";

// -----------------------------------------------------
// A. SMALL HELPERS
// -----------------------------------------------------
// Seeded random numbers: the same seed always gives the same sequence.
function seededRandom(seed) {
    let a = seed >>> 0;
    return function () {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

const SEV_ORDER = ["Critical", "High", "Medium", "Low"];
const TYPES_BY_SEVERITY = {
    Critical: ["Unauthorized Access Attempt"],
    High: ["Suspicious Network Connection", "Administrative Change"],
    Medium: ["Failed Login Attempt", "Firewall Activity"],
    Low: ["System Monitoring Active"]
};
const DAY_MS = 86400000, HOUR_MS = 3600000;
const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const pad2 = (n) => String(n).padStart(2, "0");
const hourLabel = (h) => pad2(h) + ":00";
const dayKeyOf = (date) => Math.floor(new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime() / DAY_MS);
const sum = (list) => list.reduce((a, b) => a + b, 0);
const fmt = (n) => Math.round(n).toLocaleString("en-US");

function startOfDay(daysAgo) {
    const d = new Date();
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - daysAgo);
    return d;
}

// Distribute `total` over `count` slots using positive weights, keeping the exact sum.
function distribute(total, weights) {
    const weightSum = sum(weights) || 1;
    const out = weights.map((w) => Math.floor(total * w / weightSum));
    let rest = total - sum(out);
    for (let i = 0; rest > 0; i = (i + 1) % out.length, rest--) out[i]++;
    return out;
}

// 24 hourly values for a past calendar day (deterministic).
function hourlyProfile(dayKey) {
    const rng = seededRandom(dayKey * 7919 + 13);
    const weekday = new Date(dayKey * DAY_MS + 12 * HOUR_MS).getDay();
    const scale = (weekday === 0 || weekday === 6) ? 0.72 : 1;
    return Array.from({ length: 24 }, (_, h) => Math.round((260 + 150 * Math.sin((h - 5) / 3.8) + rng() * 90) * scale));
}

// -----------------------------------------------------
// B. LIVE TRACKER FOR THE CURRENT HOUR
// -----------------------------------------------------
function freshLive() {
    return { hour: new Date().getHours(), total: 0, sev: {}, types: {}, sources: {}, targets: {}, minutes: new Array(60).fill(0) };
}
// Called by processEvent for every event.
function trackLiveEvent(event) {
    if (!state.live || state.live.hour !== new Date().getHours()) state.live = freshLive();
    const live = state.live;
    live.total++;
    live.sev[event.severity] = (live.sev[event.severity] || 0) + 1;
    live.types[event.title] = (live.types[event.title] || 0) + 1;
    live.sources[event.source] = (live.sources[event.source] || 0) + 1;
    live.targets[event.target] = (live.targets[event.target] || 0) + 1;
    live.minutes[new Date().getMinutes()]++;
}

function addInto(map, extra) {
    Object.keys(extra).forEach((key) => { map[key] = (map[key] || 0) + extra[key]; });
    return map;
}

function topList(map, n) {
    return Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, n);
}

// -----------------------------------------------------
// C. BUCKETS AND DETAIL DATA
// -----------------------------------------------------
const RANGES = {
    "24h": { count: 24, unit: "hour", subtitle: "Simulated events per hour. Select any bar for details." },
    "7d": { count: 7, unit: "day", subtitle: "Simulated events per day, last 7 days. Select any bar for details." },
    "30d": { count: 30, unit: "day", subtitle: "Simulated events per day, last 30 days. Select any bar for details." }
};
let chartRange = "24h";

// The 24 values for today's hours so far (live hour buckets), indexed by clock hour.
function todayHourly() {
    const hours = new Array(24).fill(0);
    state.hourly.forEach((value, index) => {
        const ago = 23 - index;
        if (ago <= state.currentHour) hours[state.currentHour - ago] = value;
    });
    return hours;
}

// Returns buckets, oldest first: { index, label, tick, start, end, value, isCurrent, series, seriesUnit }
function getBuckets(range) {
    const now = new Date();
    if (range === "24h") {
        return state.hourly.map((value, index) => {
            const hour = (state.currentHour - (23 - index) + 24) % 24;
            const start = new Date(now); start.setMinutes(0, 0, 0); start.setTime(start.getTime() - (23 - index) * HOUR_MS);
            return { index, value, hour, start, end: new Date(start.getTime() + HOUR_MS), isCurrent: index === 23,
                label: hourLabel(hour) + " - " + hourLabel((hour + 1) % 24), tick: hourLabel(hour), unit: "hour" };
        });
    }
    const count = RANGES[range].count;
    return Array.from({ length: count }, (_, index) => {
        const daysAgo = count - 1 - index;
        const start = startOfDay(daysAgo);
        const isCurrent = daysAgo === 0;
        const series = isCurrent ? todayHourly() : hourlyProfile(dayKeyOf(start));
        const tick = range === "7d" ? WEEKDAYS[start.getDay()] : pad2(start.getDate()) + " " + MONTHS[start.getMonth()];
        return { index, value: sum(series), series, start, end: new Date(start.getTime() + DAY_MS), isCurrent,
            label: WEEKDAYS[start.getDay()] + " " + pad2(start.getDate()) + " " + MONTHS[start.getMonth()], tick, unit: "day" };
    });
}

// Build the full detail record for one bucket.
function bucketDetail(bucket) {
    if (!state.live || state.live.hour !== new Date().getHours()) state.live = freshLive();
    const live = bucket.isCurrent && bucket.unit === "hour" ? state.live : null;
    const liveTotal = live ? live.total : 0;
    const base = Math.max(bucket.value - liveTotal, 0);
    const seed = Math.floor(bucket.start.getTime() / HOUR_MS) * 31 + (bucket.unit === "day" ? 7 : 3);
    const rng = seededRandom(seed);

    // Severity split: follows the session's overall mix with a little variation per period.
    const mix = SEV_ORDER.map((name) => Math.max(state.severityCounts[name] || 1, 1));
    const jitter = mix.map((v, i) => v * (i === 3 ? 1 : 0.7 + rng() * 0.8));
    const sev = {};
    const parts = distribute(base, jitter);
    SEV_ORDER.forEach((name, i) => { sev[name] = parts[i] + (live ? (live.sev[name] || 0) : 0); });

    // Event types, split inside each severity
    const types = {};
    SEV_ORDER.forEach((name) => {
        const names = TYPES_BY_SEVERITY[name];
        const split = distribute(sev[name] - (live ? (live.sev[name] || 0) : 0), names.map(() => 0.3 + rng()));
        names.forEach((title, i) => { types[title] = (types[title] || 0) + split[i]; });
    });
    if (live) addInto(types, live.types);

    // Sources and targets: a few busy ones with a long tail
    const sources = {}, targets = {};
    const sourceCount = distribute(Math.round(base * 0.62), [5, 3.4, 2.4, 1.7, 1.2, 0.8].map((w) => w * (0.6 + rng() * 0.8)));
    sourceCount.forEach((n) => {
        const external = rng() < 0.55;
        const ip = external ? Math.floor(11 + rng() * 212) + "." + Math.floor(rng() * 255) + "." + Math.floor(rng() * 255) + "." + Math.floor(1 + rng() * 253)
            : "192.168." + Math.floor(rng() * 4) + "." + Math.floor(2 + rng() * 248);
        sources[ip] = n;
    });
    const targetCount = distribute(Math.round(base * 0.55), [4, 3, 2.2, 1.5, 1, 0.7].map((w) => w * (0.6 + rng() * 0.8)));
    targetCount.forEach((n) => {
        const name = state.assets.length && rng() < 0.7 ? state.assets[Math.floor(rng() * state.assets.length)].name : ["admin", "employee01", "svc-backup", "jsmith"][Math.floor(rng() * 4)];
        targets[name] = (targets[name] || 0) + n;
    });
    if (live) { addInto(sources, live.sources); addInto(targets, live.targets); }

    // Time series: minutes for an hour, hours for a day
    let series, seriesLabels;
    if (bucket.unit === "hour") {
        const minuteNow = bucket.isCurrent ? new Date().getMinutes() : 59;
        const weights = Array.from({ length: 60 }, (_, m) => (m <= minuteNow ? 0.5 + rng() * 1.1 : 0));
        series = distribute(base, weights.some((w) => w > 0) ? weights : [1]);
        while (series.length < 60) series.push(0);
        if (live) live.minutes.forEach((n, m) => { series[m] += n; });
        seriesLabels = (m) => hourLabel(bucket.hour).slice(0, 3) + pad2(m);
    } else {
        series = bucket.series.slice();
        seriesLabels = (h) => hourLabel(h);
    }
    const peakIndex = series.indexOf(Math.max(...series));
    const alerts = sev.Critical + Math.round(sev.High * 0.35);

    return { bucket, total: bucket.value, sev, types, sources, targets, series, seriesLabels, peakIndex, alerts };
}

// Share of Critical + High events in a bucket (used for the red part of each bar).
function riskShare(bucket) {
    const detail = bucketDetail(bucket);
    return detail.total ? (detail.sev.Critical + detail.sev.High) / detail.total : 0;
}

// -----------------------------------------------------
// D. ACTIVITY CHART
// -----------------------------------------------------
let chartBuckets = [];
let chartPinned = false;   // true while the pointer or focus is inside the chart, so rebuilds do not steal it

function renderActivityChart(force) {
    const host = document.getElementById("activity-chart");
    if (!host) return;
    if (chartPinned && force !== true) return;

    const buckets = getBuckets(chartRange);
    chartBuckets = buckets;
    const values = buckets.map((b) => b.value);
    const average = sum(values) / values.length;
    const maxValue = Math.max(Math.ceil(Math.max(...values, 1) / 100) * 100, 100);

    const width = 720, height = 250, left = 40, bottom = 26, top = 14;
    const plotWidth = width - left, plotHeight = height - bottom - top;
    const slot = plotWidth / buckets.length;
    const barWidth = slot * (buckets.length > 24 ? 0.66 : 0.62);
    const unitWord = RANGES[chartRange].unit;

    const svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, role: "group",
        "aria-label": "Bar chart of "  + (state.mode === "live" ? "" : "simulated ") + "security events per " + unitWord + ". Each bar opens its details." });
    const defs = svgEl("defs");
    addGradient(defs, "barLow", "#6366F1", "#25255C");
    addGradient(defs, "barHigh", "#38BDF8", "#12456B");
    addGradient(defs, "barPeak", "#C084FC", "#4C2A7A");
    addGradient(defs, "barNow", "#E0E7FF", "#818CF8");
    addGradient(defs, "barRisk", "#F0566A", "#7A2433");
    svg.appendChild(defs);

    [0, 0.25, 0.5, 0.75, 1].forEach((fraction) => {
        const y = top + plotHeight * (1 - fraction);
        svg.appendChild(svgEl("line", { class: "chart-grid", x1: left, x2: width, y1: y, y2: y }));
        const label = svgEl("text", { class: "chart-label", x: left - 6, y: y + 4, "text-anchor": "end" });
        label.textContent = fmt(maxValue * fraction);
        svg.appendChild(label);
    });

    buckets.forEach((bucket, index) => {
        const barHeight = Math.max(bucket.value / maxValue * plotHeight, 1);
        const x = left + index * slot + (slot - barWidth) / 2;
        const y = top + plotHeight - barHeight;
        const group = svgEl("g", { class: "chart-col", tabindex: 0, role: "button", "data-bucket": index,
            "aria-label": bucket.label + ": " + fmt(bucket.value) + (state.mode === "live" ? " events" : " simulated events") + ". Open details." });
        group.appendChild(svgEl("rect", { class: "chart-hit", x: left + index * slot, y: top, width: slot, height: plotHeight }));
        group.appendChild(svgEl("rect", { class: "chart-bar " + barLevel(bucket.value / maxValue, bucket.isCurrent), x: x, y: y, width: barWidth, height: barHeight, rx: 2 }));
        const risk = riskShare(bucket);
        if (risk > 0) {
            const riskHeight = Math.max(barHeight * risk, 1.5);
            group.appendChild(svgEl("rect", { class: "chart-bar-risk", x: x, y: top + plotHeight - riskHeight, width: barWidth, height: riskHeight, rx: 2 }));
        }
        svg.appendChild(group);

        const every = chartRange === "24h" ? 3 : chartRange === "7d" ? 1 : 5;
        if (index % every === (buckets.length - 1) % every || bucket.isCurrent) {
            const tick = svgEl("text", { class: "chart-label", x: x + barWidth / 2, y: height - 8, "text-anchor": "middle" });
            tick.textContent = bucket.tick;
            svg.appendChild(tick);
        }
    });

    // Average line
    const avgY = top + plotHeight * (1 - average / maxValue);
    svg.appendChild(svgEl("line", { class: "chart-avg", x1: left, x2: width, y1: avgY, y2: avgY }));
    const avgLabel = svgEl("text", { class: "chart-avg-label", x: width - 2, y: avgY - 4, "text-anchor": "end" });
    avgLabel.textContent = "avg " + fmt(average);
    svg.appendChild(avgLabel);

    host.replaceChildren(svg);
    renderActivityStats(buckets, average);
    setText("activity-subtitle", RANGES[chartRange].subtitle);
}

function statBlock(label, value, note, tone) {
    const block = createEl("div", "a-stat" + (tone ? " " + tone : ""));
    block.append(createEl("span", "a-stat-label", label), createEl("strong", "", value), createEl("small", "", note));
    return block;
}

function renderActivityStats(buckets, average) {
    const box = document.getElementById("activity-stats");
    if (!box) return;
    const values = buckets.map((b) => b.value);
    const total = sum(values);
    const peak = buckets.reduce((best, b) => (b.value > best.value ? b : best), buckets[0]);
    const last = buckets[buckets.length - 1], prev = buckets[buckets.length - 2];
    const unit = RANGES[chartRange].unit;

    let trendText = "No earlier period", tone = "";
    if (prev && prev.value > 0) {
        const change = (last.value - prev.value) / prev.value * 100;
        trendText = (change >= 0 ? "+" : "") + change.toFixed(0) + "% vs previous " + unit;
        tone = change > 25 ? "warn" : "";
    }

    // Past 60 minutes (24h range only): the finished part of the previous hour plus this hour so far
    let recent;
    if (chartRange === "24h") {
        const minute = new Date().getMinutes();
        recent = statBlock("Past 60 minutes", fmt(last.value + prev.value * (1 - minute / 60)), (state.mode === "live" ? "estimated from the last two hours" : "estimated, simulated"));
    } else {
        recent = statBlock("Today so far", fmt(buckets[buckets.length - 1].value), "live count added to simulated history");
    }
    box.replaceChildren(
        statBlock("Total", fmt(total), "events in range"),
        statBlock("Average per " + unit, fmt(average), "across " + buckets.length + " " + unit + "s"),
        statBlock("Busiest " + unit, fmt(peak.value), peak.tick),
        statBlock("Trend", (trendText.split(" ")[0]), trendText.split(" ").slice(1).join(" "), tone),
        recent);
}

function setChartRange(range) {
    if (!RANGES[range]) return;
    chartRange = range;
    document.querySelectorAll(".seg-btn[data-range]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.range === range)));
    renderActivityChart(true);
}

// ----- tooltip -----
function showChartTooltip(column) {
    const tip = document.getElementById("chart-tooltip");
    const wrap = tip && tip.parentElement;
    if (!tip || !column) return;
    const bucket = chartBuckets[Number(column.dataset.bucket)];
    if (!bucket) return;
    const detail = bucketDetail(bucket);
    tip.replaceChildren(
        createEl("strong", "", bucket.label),
        createEl("span", "", fmt(bucket.value) + " events"),
        createEl("small", "", fmt(detail.sev.Critical) + " critical, " + fmt(detail.sev.High) + " high"),
        createEl("small", "tip-hint", "Click for details"));
    tip.hidden = false;
    const wrapBox = wrap.getBoundingClientRect(), colBox = column.getBoundingClientRect();
    let x = colBox.left - wrapBox.left + colBox.width / 2;
    x = Math.max(70, Math.min(x, wrapBox.width - 70));
    tip.style.left = x + "px";
}

function hideChartTooltip() {
    const tip = document.getElementById("chart-tooltip");
    if (tip) tip.hidden = true;
}

// -----------------------------------------------------
// E. BAR DETAIL DIALOG
// -----------------------------------------------------
function severityStrip(sev, total) {
    const strip = createEl("div", "sev-strip");
    SEV_ORDER.forEach((name) => {
        if (!sev[name]) return;
        const seg = createEl("span", "sev-seg sev-bg-" + name.toLowerCase());
        seg.style.flexGrow = sev[name];
        seg.title = name + ": " + fmt(sev[name]);
        strip.appendChild(seg);
    });
    const legend = createEl("div", "sev-legend");
    SEV_ORDER.forEach((name) => {
        const item = createEl("span");
        item.append(createEl("i", "dot sev-bg-" + name.toLowerCase()), document.createTextNode(name + " " + fmt(sev[name] || 0) + (total ? " (" + Math.round((sev[name] || 0) / total * 100) + "%)" : "")));
        legend.appendChild(item);
    });
    const wrap = createEl("div");
    wrap.append(strip, legend);
    return wrap;
}

function seriesChart(detail) {
    const { series, bucket } = detail;
    const width = 640, height = 120, bottom = 18;
    const max = Math.max(...series, 1);
    const slot = width / series.length;
    const svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, role: "img",
        "aria-label": "Events per " + (bucket.unit === "hour" ? "minute" : "hour") + " during " + bucket.label });
    const defs = svgEl("defs");
    addGradient(defs, "serLow", "#6366F1", "#25255C");
    addGradient(defs, "serPeak", "#C084FC", "#4C2A7A");
    svg.appendChild(defs);
    svg.appendChild(svgEl("line", { class: "chart-grid", x1: 0, x2: width, y1: height - bottom, y2: height - bottom }));
    series.forEach((value, i) => {
        const h = value / max * (height - bottom - 6);
        const rect = svgEl("rect", { class: "chart-bar " + (i === detail.peakIndex ? "peak" : "low"), x: i * slot + slot * 0.15, y: height - bottom - h, width: slot * 0.7, height: Math.max(h, value ? 1 : 0), rx: 1 });
        const title = svgEl("title");
        title.textContent = detail.seriesLabels(i) + " - " + value + " events";
        rect.appendChild(title);
        svg.appendChild(rect);
    });
    const ticks = bucket.unit === "hour" ? [0, 15, 30, 45, 59] : [0, 6, 12, 18, 23];
    ticks.forEach((i) => {
        const t = svgEl("text", { class: "chart-label", x: Math.min(Math.max(i * slot + slot / 2, 14), width - 14), y: height - 4, "text-anchor": "middle" });
        t.textContent = bucket.unit === "hour" ? ":" + pad2(i) : hourLabel(i);
        svg.appendChild(t);
    });
    return svg;
}

function topColumn(title, entries, total, mono) {
    const col = createEl("div", "top-col");
    col.appendChild(createEl("h4", "", title));
    const max = entries.length ? entries[0][1] : 1;
    entries.forEach(([label, value]) => {
        const row = createEl("div", "top-row");
        const name = createEl("span", "top-name" + (mono ? " mono" : ""), label);
        name.title = label;
        const bar = createEl("span", "top-bar");
        const fill = createEl("i");
        fill.style.width = Math.max(value / max * 100, 4) + "%";
        bar.appendChild(fill);
        row.append(name, createEl("b", "", fmt(value)), bar);
        col.appendChild(row);
    });
    if (!entries.length) col.appendChild(createEl("p", "muted", "No data."));
    return col;
}

function openBucketDetail(index) {
    const bucket = chartBuckets[index];
    if (!bucket) return;
    const detail = bucketDetail(bucket);
    const prev = chartBuckets[index - 1];

    const root = createEl("div", "bucket-detail");

    const kpis = createEl("div", "bd-kpis");
    const vs = prev && prev.value ? (bucket.value - prev.value) / prev.value * 100 : null;
    kpis.append(
        statBlock("Total events", fmt(detail.total), bucket.isCurrent ? "so far (live)" : "in this " + bucket.unit),
        statBlock("Alerts raised", fmt(detail.alerts), "estimated from rules"),
        statBlock("Peak " + (bucket.unit === "hour" ? "minute" : "hour"), fmt(detail.series[detail.peakIndex]),
            "at " + (bucket.unit === "hour" ? hourLabel(bucket.hour).slice(0, 3) + pad2(detail.peakIndex) : hourLabel(detail.peakIndex))),
        statBlock("Change", vs === null ? "n/a" : (vs >= 0 ? "+" : "") + vs.toFixed(0) + "%", "vs previous " + bucket.unit, vs !== null && vs > 25 ? "warn" : ""));

    const sevSection = createEl("section", "bd-section");
    sevSection.append(createEl("h4", "", "Severity split"), severityStrip(detail.sev, detail.total));

    const seriesSection = createEl("section", "bd-section");
    seriesSection.append(createEl("h4", "", bucket.unit === "hour" ? "Events per minute" : "Events per hour"), seriesChart(detail));

    const columns = createEl("div", "top-grid");
    columns.append(
        topColumn("Top event types", topList(detail.types, 5), detail.total, false),
        topColumn("Top sources", topList(detail.sources, 5), detail.total, true),
        topColumn("Top targets", topList(detail.targets, 5), detail.total, false));

    const quiet = detail.series.reduce((best, v, i) => (v < detail.series[best] ? i : best), 0);
    const notes = createEl("ul", "bd-notes");
    notes.append(
        createEl("li", "", "Busiest " + (bucket.unit === "hour" ? "minute" : "hour") + ": " + (bucket.unit === "hour" ? hourLabel(bucket.hour).slice(0, 3) + pad2(detail.peakIndex) : hourLabel(detail.peakIndex)) + " with " + fmt(detail.series[detail.peakIndex]) + " events."),
        createEl("li", "", "Quietest " + (bucket.unit === "hour" ? "minute" : "hour") + ": " + (bucket.unit === "hour" ? hourLabel(bucket.hour).slice(0, 3) + pad2(quiet) : hourLabel(quiet)) + " with " + fmt(detail.series[quiet]) + " events."),
        createEl("li", "", fmt(detail.sev.Critical + detail.sev.High) + " events were Critical or High (" + (detail.total ? Math.round((detail.sev.Critical + detail.sev.High) / detail.total * 100) : 0) + "%)."),
        createEl("li", "muted", state.mode === "live"
            ? "Real data from your MIRSA server. Type, source and minute breakdowns use the latest " + (detail.sampled === undefined ? "" : detail.sampled + " ") + "events received in this period (up to 600 per day)."
            : "Simulated data. Past periods are generated from a fixed seed; live events are added to the current hour."));

    root.append(kpis, sevSection, seriesSection, columns, notes);

    const actions = [];
    if (index > 0) actions.push({ label: "Earlier", handler: () => openBucketDetail(index - 1) });
    if (index < chartBuckets.length - 1) actions.push({ label: "Later", handler: () => openBucketDetail(index + 1) });
    actions.push({ label: "Download CSV", handler: () => downloadCsv("mirsa-" + chartRange + "-" + bucket.tick.replace(/[: ]/g, "") + ".csv",
        ["Section", "Item", "Count"],
        [].concat(SEV_ORDER.map((n) => ["Severity", n, detail.sev[n]]),
            topList(detail.types, 5).map(([k, v]) => ["Event type", k, v]),
            topList(detail.sources, 5).map(([k, v]) => ["Source", k, v]),
            topList(detail.targets, 5).map(([k, v]) => ["Target", k, v]),
            detail.series.map((v, i) => [bucket.unit === "hour" ? "Minute" : "Hour", detail.seriesLabels(i), v]))) });
    actions.push({ label: "Close", primary: true, handler: closeModal });

    openModal(bucket.label, (bucket.isCurrent ? "Current " : "") + (bucket.unit === "hour" ? "hour" : "day") + (state.mode === "live" ? " - activity detail" : " - simulated activity detail"), [], actions, { wide: true, node: root });
}

// -----------------------------------------------------
// F. OVERALL SYSTEM STATUS
// -----------------------------------------------------
function computeStatus() {
    const total = state.assets.length || 1;
    const weight = { Online: 1, Isolated: 1, Degraded: 0.5, Offline: 0 };
    const noAssets = state.mode === "live" && state.assets.length === 0;   // nothing registered yet: do not punish the score
    const assets = noAssets ? 100 : Math.round(sum(state.assets.map((a) => (weight[a.status] !== undefined ? weight[a.status] : 1))) / total * 100);
    const needAttention = state.assets.filter((a) => a.status === "Degraded" || a.status === "Offline").length;

    const live = state.feedTimer !== null || state.mode === "live";   // live mode: the server connection is the monitoring
    const detection = live ? 100 : 40;

    const open = unresolvedAlerts();
    const pen = { Critical: 10, High: 4, Medium: 1.5, Low: 0.5 };
    const penalty = sum(open.map((a) => pen[a.severity] || 0));
    const threats = Math.round(100 * (1 - penalty / (penalty + 80)));
    const threatsExact = open.length === 0 ? 100 : Math.min(threats, 99);

    const crit = open.filter((a) => a.severity === "Critical").length;
    const high = open.filter((a) => a.severity === "High").length;
    const response = Math.max(100 - crit * 15 - high * 5, 0);

    const parts = [
        { key: "assets", label: "Assets", value: assets, note: noAssets ? "No assets registered yet" : needAttention ? needAttention + " asset" + (needAttention > 1 ? "s" : "") + " degraded or offline" : "All assets reachable" },
        { key: "detection", label: "Detection", value: detection, note: live ? "Live monitoring running" : "Live feed is paused" },
        { key: "threats", label: "Threats", value: threatsExact, note: open.length ? open.length + " unresolved alert" + (open.length > 1 ? "s" : "") : "No unresolved alerts" },
        { key: "response", label: "Response", value: response, note: crit + high ? crit + " critical and " + high + " high alerts need action" : "Nothing waiting for action" }
    ];
    const overall = parts[0].value * 0.3 + parts[1].value * 0.2 + parts[2].value * 0.3 + parts[3].value * 0.2;
    // Never round up to 100: 100 means every component is exactly 100.
    const score = parts.every((p) => p.value === 100) ? 100 : Math.min(Math.floor(overall), 99);
    return { score, parts, openAlerts: open.length, needAttention, live, crit, high };
}

function statusWording(status) {
    const s = status.score;
    if (s === 100) return { tone: "ok", head: "All systems at 100%", detail: "Every asset is online, monitoring is live and there are no unresolved alerts." };
    const issues = [];
    if (status.crit) issues.push(status.crit + " critical alert" + (status.crit > 1 ? "s" : ""));
    if (status.openAlerts - status.crit) issues.push((status.openAlerts - status.crit) + " other open alert" + (status.openAlerts - status.crit > 1 ? "s" : ""));
    if (status.needAttention) issues.push(status.needAttention + " asset" + (status.needAttention > 1 ? "s" : "") + " need attention");
    if (!status.live) issues.push("live feed paused");
    const list = issues.join(", ");
    if (s >= 90) return { tone: "good", head: "Systems healthy - " + s + "%", detail: "Operating normally. To reach 100%: " + list + "." };
    if (s >= 70) return { tone: "warn", head: "Attention needed - " + s + "%", detail: "Some areas are below target: " + list + "." };
    return { tone: "crit", head: "Action required - " + s + "%", detail: "Security posture is degraded: " + list + "." };
}

function renderStatusBanner() {
    const banner = document.getElementById("status-banner");
    if (!banner) return;
    const status = computeStatus();
    const words = statusWording(status);
    banner.dataset.state = words.tone;
    setText("sb-percent", status.score + "%");
    setText("sb-headline", words.head);
    setText("sb-detail", words.detail);
    const ring = document.getElementById("sb-ring");
    if (ring) ring.style.strokeDashoffset = 263.9 * (1 - status.score / 100);

    const list = document.getElementById("sb-parts");
    if (list) {
        list.replaceChildren();
        status.parts.forEach((part) => {
            const item = createEl("li", "sb-part " + (part.value === 100 ? "ok" : part.value >= 80 ? "good" : part.value >= 60 ? "warn" : "crit"));
            item.append(createEl("span", "", part.label), createEl("strong", "", part.value + "%"));
            item.title = part.note;
            list.appendChild(item);
        });
    }
    state.status = status;
}

function openStatusBreakdown() {
    renderStatusBanner();
    const status = state.status;
    const words = statusWording(status);
    const rows = status.parts.map((part) => {
        const wrap = createEl("div", "bk-row");
        const bar = createEl("span", "top-bar");
        const fill = createEl("i");
        fill.style.width = part.value + "%";
        bar.appendChild(fill);
        wrap.append(createEl("strong", "", part.value + "%"), bar, createEl("small", "", part.note));
        return [part.label, wrap];
    });
    rows.push(["How it is calculated", "Assets 30%, Detection 20%, Threats 30%, Response 20%. The overall figure only shows 100% when every area is exactly 100%."]);
    rows.push(["Data", state.mode === "live" ? "Calculated from real alerts, assets and events on your MIRSA server." : "Simulated. Nothing here reflects a real network."]);
    openModal(words.head, "Overall system status", rows, [{ label: "Close", primary: true, handler: closeModal }]);
}

// Simulation only: one degraded or offline asset recovers every so often, so a 100% state is reachable.
function recoverAssetTick() {
    if (state.feedTimer === null) return;
    const broken = state.assets.filter((a) => a.status === "Degraded" || a.status === "Offline");
    if (!broken.length) return;
    broken[Math.floor(Math.random() * broken.length)].status = "Online";
    renderAssets();
    renderStats();
    renderStatusBanner();
}

// -----------------------------------------------------
// G. WIRING
// -----------------------------------------------------
function bindInsights() {
    document.querySelectorAll(".seg-btn[data-range]").forEach((b) => b.addEventListener("click", () => setChartRange(b.dataset.range)));

    const host = document.getElementById("activity-chart");
    if (host) {
        host.addEventListener("click", (event) => {
            const col = event.target.closest("[data-bucket]");
            if (col) openBucketDetail(Number(col.dataset.bucket));
        });
        host.addEventListener("keydown", (event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            const col = event.target.closest("[data-bucket]");
            if (col) { event.preventDefault(); openBucketDetail(Number(col.dataset.bucket)); }
        });
        host.addEventListener("mouseover", (event) => { chartPinned = true; showChartTooltip(event.target.closest("[data-bucket]")); });
        host.addEventListener("mouseleave", () => { chartPinned = false; hideChartTooltip(); });
        host.addEventListener("focusin", (event) => { chartPinned = true; showChartTooltip(event.target.closest("[data-bucket]")); });
        host.addEventListener("focusout", () => { chartPinned = false; hideChartTooltip(); });
    }

    const details = document.getElementById("sb-details-btn");
    if (details) details.addEventListener("click", openStatusBreakdown);
    setInterval(recoverAssetTick, 25000);
    setInterval(renderStatusBanner, 3000);
    renderStatusBanner();
}

// Soft ripple under the pointer on buttons (skipped for reduced motion)
document.addEventListener("pointerdown", (event) => {
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const button = event.target.closest && event.target.closest(".btn, .seg-btn");
    if (!button || button.disabled) return;
    const box = button.getBoundingClientRect();
    const ripple = createEl("span", "ripple");
    const size = Math.max(box.width, box.height) * 1.6;
    ripple.style.cssText = "width:" + size + "px;height:" + size + "px;left:" + (event.clientX - box.left - size / 2) + "px;top:" + (event.clientY - box.top - size / 2) + "px";
    button.appendChild(ripple);
    setTimeout(() => ripple.remove(), 650);
});

// dashboard.js calls bindInsights() at the end of its startup, so this file can load first.
