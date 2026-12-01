// =====================================================
// MIRSA - Exposure & hygiene and Threat intelligence pages (v1.12)
// Both are built only from the data MIRSA already holds (assets, events, alerts).
// Nothing here is a vulnerability scan and nothing comes from an outside feed - the pages say so.
// =====================================================
"use strict";

function vwEvents() {
    return state.mode === "live" && typeof LIVE !== "undefined" && LIVE.events24.length ? LIVE.events24 : state.events;
}
function vwIsOwn(value) {
    return Boolean(findAsset(value)) || USER_NAMES.includes(value) || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(value || "");
}
function vwTile(label, value, note) {
    const card = createEl("article", "stat-card");
    card.append(createEl("h3", "", label), createEl("div", "stat-value", String(value)), createEl("span", "stat-note", note || ""));
    return card;
}
function vwPanel(title, hint) {
    const panel = createEl("article", "panel");
    const head = createEl("div", "panel-header"); const t = createEl("div");
    t.append(createEl("h3", "", title), createEl("p", "", hint || "")); head.appendChild(t); panel.appendChild(head);
    return panel;
}
function vwTable(headers, rows, emptyText) {
    if (!rows.length) return createEl("p", "muted", emptyText);
    const wrap = createEl("div", "table-container"), table = createEl("table"), thead = createEl("thead"), hr = createEl("tr"), tbody = createEl("tbody");
    headers.forEach((h) => { const th = createEl("th", "", h); th.scope = "col"; hr.appendChild(th); });
    thead.appendChild(hr);
    rows.forEach((cells) => { const tr = createEl("tr"); cells.forEach((c) => { const td = createEl("td"); if (c instanceof Node) td.appendChild(c); else td.textContent = c; tr.appendChild(td); }); tbody.appendChild(tr); });
    table.append(thead, tbody); wrap.appendChild(table);
    return wrap;
}

// ----- Exposure and hygiene -----
function renderExposure() {
    const host = document.getElementById("view-vulnerabilities");
    if (!host) return;
    host.replaceChildren();
    const events = vwEvents(), now = Date.now(), day = 86400000;
    const rows = state.assets.map((asset) => {
        const flags = [];
        let risk = 0;
        if (asset.status === "Offline") { flags.push("Not responding"); risk += 3; }
        if (asset.status === "Degraded") { flags.push("Running badly"); risk += 2; }
        const idle = now - asset.lastSeen.getTime();
        if (state.mode === "live" && idle > day && asset.status !== "Isolated") { flags.push("Silent for over 24 hours"); risk += 2; }
        const hits = events.filter((e) => !e.blocked && (e.target === asset.name || e.target === asset.ip) && ["High", "Critical"].includes(e.severity)).length;
        if (hits >= 3) { flags.push(hits + " serious events aimed at it"); risk += hits >= 10 ? 3 : 2; }
        const attackers = new Set(events.filter((e) => (e.target === asset.name || e.target === asset.ip) && !vwIsOwn(e.source)).map((e) => e.source)).size;
        if (attackers >= 3) { flags.push(attackers + " different outside addresses probing it"); risk += 1; }
        return { asset, flags, risk, hits };
    });
    const attention = rows.filter((r) => r.risk > 0).sort((a, b) => b.risk - a.risk);
    const silent = rows.filter((r) => r.flags.some((f) => /^Silent/.test(f))).length;
    const tiles = createEl("div", "stat-grid");
    tiles.append(vwTile("Systems watched", state.assets.length, "In your inventory"), vwTile("Need a look", attention.length, "Something below applies"),
        vwTile("Silent", state.mode === "live" ? silent : "-", "No report for 24 hours"), vwTile("Under pressure", rows.filter((r) => r.hits >= 3).length, "3+ serious events aimed at them"));
    host.appendChild(tiles);

    const panel = vwPanel("Exposure and hygiene", "Signals MIRSA can see from your own systems, worst first.");
    panel.appendChild(vwTable(["System", "Type", "What we noticed", "Status"], attention.slice(0, 40).map((r) => {
        const st = createEl("span"); st.appendChild(statusPill(r.asset.status));
        return [r.asset.name + " (" + r.asset.ip + ")", r.asset.type, r.flags.join(". "), st];
    }), state.assets.length ? "Nothing stands out. Every system is responding and none is under heavy pressure." : "No systems yet. Connect a monitoring agent to see them here."));
    host.appendChild(panel);
    host.appendChild(createEl("p", "note", "This page does not scan software for known vulnerabilities (CVEs). It shows warning signs visible from monitoring: systems that are down or silent, and systems that are being targeted. A scanner can be added later."));
}

// ----- Threat intelligence (from your own events) -----
function renderIntel() {
    const host = document.getElementById("view-intelligence");
    if (!host) return;
    host.replaceChildren();
    const events = vwEvents().filter((e) => !e.blocked && !vwIsOwn(e.source));
    const byIp = new Map();
    events.forEach((e) => {
        const r = byIp.get(e.source) || { ip: e.source, count: 0, high: 0, cats: new Set(), targets: new Set(), last: 0 };
        r.count++; if (["High", "Critical"].includes(e.severity)) r.high++;
        r.cats.add(e.category || e.title); r.targets.add(e.target); r.last = Math.max(r.last, e.time.getTime());
        byIp.set(e.source, r);
    });
    const list = Array.from(byIp.values()).sort((a, b) => b.high - a.high || b.count - a.count);
    const repeat = list.filter((r) => r.count >= 3 || r.cats.size >= 2);
    const tiles = createEl("div", "stat-grid");
    tiles.append(vwTile("Outside addresses", list.length, "Seen acting on your systems"), vwTile("Repeat offenders", repeat.length, "3+ events or several tactics"),
        vwTile("Already blocked", list.filter((r) => isControlActive("block-ip", r.ip)).length, "Addresses on your block list"),
        vwTile("Events analysed", events.length, state.mode === "live" ? "Last 24 hours" : "This session (simulated)"));
    host.appendChild(tiles);

    const panel = vwPanel("Top outside addresses", "Ranked by serious events, then by volume. Built from your own events, not an outside feed.");
    const canBlock = state.mode !== "live" || (liveUser() && ["owner", "admin"].includes(liveUser().role));
    panel.appendChild(vwTable(["Address", "Events", "Serious", "Tactics", "Systems hit", "Last seen", ""], list.slice(0, 15).map((r) => {
        const cell = createEl("span");
        if (isControlActive("block-ip", r.ip)) cell.appendChild(createEl("span", "tag", "Blocked"));
        else if (canBlock) {
            const button = createEl("button", "btn", "Block"); button.type = "button";
            button.addEventListener("click", () => { applyControl("block-ip", r.ip, null); renderIntel(); if (typeof renderContainment === "function") renderContainment(); showToast((state.mode === "live" ? "Blocked: " : "Blocked (simulated): ") + r.ip); });
            cell.appendChild(button);
        }
        return [r.ip, r.count, r.high, Array.from(r.cats).slice(0, 3).join(", "), r.targets.size, formatTime(new Date(r.last)), cell];
    }), "No outside addresses have acted on your systems."));
    host.appendChild(panel);

    const cats = new Map();
    events.forEach((e) => { const k = e.category || e.title; cats.set(k, (cats.get(k) || 0) + 1); });
    const catPanel = vwPanel("What they are trying", "Tactics seen in the same events.");
    const barHost = createEl("div"); barHost.id = "intel-cats"; catPanel.appendChild(barHost); host.appendChild(catPanel);
    renderBars("intel-cats", Array.from(cats.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([label, value]) => ({ label, value, className: "sev-medium" })), "Nothing to show yet.");

    const users = new Map();
    vwEvents().filter((e) => e.category === "Authentication" && !e.blocked && USER_NAMES.concat(["root"]).includes(e.target)).forEach((e) => users.set(e.target, (users.get(e.target) || 0) + 1));
    if (users.size) {
        const up = vwPanel("Accounts being guessed", "Accounts with the most sign-in attempts against them.");
        up.appendChild(vwTable(["Account", "Attempts"], Array.from(users.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8), ""));
        host.appendChild(up);
    }
    host.appendChild(createEl("p", "note", "This is intelligence from your own systems. MIRSA does not yet match addresses against outside threat feeds, so an address that has not touched you will not appear here."));
}

// ---------------------------------------------------------------------------
// Attack drills: a lab attacker hits a fake company; this page scores what MIRSA caught.
// Demo mode shows a labelled sample. Real mode reads /api/v1/drills.
// ---------------------------------------------------------------------------
const DRILL_SAMPLE = {
    id: 0, run_at: "Sample", target: "Acme Lab (sample data)", launched: 4, caught: 3, seen_only: 1, missed: 0, score: 75,
    scenarios: [
        { label: "Password guessing", status: "caught", requests: 8, events_seen: 8, alerts: ["Possible brute force"], seconds_to_first_signal: 9, attacker_was_blocked: true },
        { label: "Web probing and injection strings", status: "caught", requests: 10, events_seen: 10, alerts: ["Web attack in progress", "Probing for hidden pages"], seconds_to_first_signal: 7, attacker_was_blocked: true },
        { label: "Stolen account and privilege change", status: "caught", requests: 5, events_seen: 5, alerts: ["Possible account takeover"], seconds_to_first_signal: 4, attacker_was_blocked: false },
        { label: "Slow scan under the thresholds", status: "seen", requests: 5, events_seen: 1, alerts: [], seconds_to_first_signal: 6, attacker_was_blocked: false }
    ]
};

function drillStatusLabel(status) {
    return status === "caught" ? "Caught" : status === "seen" ? "Seen, no alert" : "Missed";
}

async function downloadDrillText(id) {
    const response = await fetch(LIVE.api + "/api/v1/drills/" + id + "/report.txt", { headers: { Authorization: "Bearer " + liveToken() } });
    if (!response.ok) { showToast("Could not download the report."); return; }
    const url = URL.createObjectURL(new Blob([await response.text()], { type: "text/plain" }));
    const link = document.createElement("a");
    link.href = url; link.download = "mirsa-attack-drill-" + id + ".txt"; document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function drawDrill(host, drill, isSample) {
    const tiles = createEl("div", "stat-grid");
    tiles.append(vwTile("Attacks launched", drill.launched, isSample ? "Sample data" : "Run " + drill.run_at.slice(0, 16).replace("T", " ")),
        vwTile("Caught with an alert", drill.caught, "MIRSA raised an alert"),
        vwTile("Seen, no alert", drill.seen_only, "Logged but under the thresholds"),
        vwTile("Detection score", drill.score + "%", drill.missed ? drill.missed + " missed" : "Nothing missed"));
    host.appendChild(tiles);
    const panel = vwPanel("What happened", isSample ? "Sample scorecard. Run a real drill in Real mode." : "Target: " + drill.target + " (a lab site with fake data).");
    panel.appendChild(vwTable(["Attack", "Result", "Requests", "Events seen", "Seconds to first signal", "Alerts raised", "Attacker blocked after"],
        drill.scenarios.map((s) => [s.label, drillStatusLabel(s.status), s.requests, s.events_seen, s.seconds_to_first_signal === null ? "-" : s.seconds_to_first_signal, s.alerts.join(", ") || "none", s.attacker_was_blocked ? "Yes" : "No"]),
        "No attacks in this drill."));
    if (!isSample) {
        const button = createEl("button", "btn", "Download report"); button.type = "button";
        button.addEventListener("click", () => downloadDrillText(drill.id));
        panel.appendChild(button);
    }
    host.appendChild(panel);
}

async function renderDrills() {
    const host = document.getElementById("view-drills");
    if (!host) return;
    host.replaceChildren();
    if (state.mode !== "live") {
        host.appendChild(createEl("p", "note", "Demo mode shows a sample scorecard. In Real mode this page lists drills you ran against the Acme Lab site."));
        drawDrill(host, DRILL_SAMPLE, true);
        return;
    }
    let items = [];
    try { items = (await liveFetch("/drills")).items; } catch (error) { host.appendChild(createEl("p", "note", "Could not load drills: " + error.message)); return; }
    if (!items.length) {
        const panel = vwPanel("No drill yet", "A drill is a safe, scripted attack on the Acme Lab fake company, then a score of what MIRSA caught.");
        const steps = createEl("ol", "guide-steps");
        ["Start the Acme Lab site: cd lab/acme and run uvicorn app:app --port 9100.",
         "Create Acme Lab as a client and get its agent key: python lab/lab.py setup --url YOUR_MIRSA_URL.",
         "Start the agent on the Acme Lab logs with --app-only --block-file so approved blocks really stop the attacker.",
         "Run the drill: python lab/lab.py drill --url YOUR_MIRSA_URL. Come back here for the scorecard."].forEach((t) => steps.appendChild(createEl("li", "", t)));
        panel.appendChild(steps);
        host.appendChild(panel);
        return;
    }
    drawDrill(host, items[0], false);
    if (items.length > 1) {
        const panel = vwPanel("Earlier drills", "Your score over time.");
        panel.appendChild(vwTable(["Run", "Launched", "Caught", "Seen only", "Missed", "Score"], items.slice(1).map((d) => [d.run_at.slice(0, 16).replace("T", " "), d.launched, d.caught, d.seen_only, d.missed, d.score + "%"])));
        host.appendChild(panel);
    }
}

// dashboard.js builds the first page before this file has loaded, so a direct link to one of these pages needs one more pass.
if (["vulnerabilities", "intelligence", "drills"].includes(location.hash.slice(1)) && typeof applyNavigation === "function") applyNavigation();
