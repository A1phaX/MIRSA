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
