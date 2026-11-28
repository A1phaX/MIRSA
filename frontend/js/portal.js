// =====================================================
// MIRSA - Client portal (v1.9)
// A client sees only their own company's status. The server filters everything by the
// company on the signed-in account, so this page cannot be edited to see another company.
// =====================================================
"use strict";
(function () {
    const { el, api, ago, toast } = MIRSA;
    const me = MIRSA.guard(["client"]);
    if (!me) return;
    const app = MIRSA.$("#app");
    const slot = {};

    function build() {
        app.replaceChildren(MIRSA.header(me, [MIRSA.button("Refresh", "small", () => load(true))]));
        const page = el("main", "page");
        const head = el("div", "page-head"); const t = el("div");
        slot.title = el("h1", "", me.company || "Your company"); slot.sub = el("p", "", "Live status of your monitored systems.");
        t.append(slot.title, slot.sub); head.appendChild(t);
        slot.banner = el("div");
        slot.cards = el("div", "cards");
        const grid = el("div", "grid-2");
        const sys = el("section", "panel"); sys.append(el("h2", "", "Your systems"), el("p", "hint", "Every monitored system and whether it is reachable.")); slot.assets = el("div"); sys.appendChild(slot.assets);
        const side = el("div"); side.style.display = "grid"; side.style.gap = "22px";
        const al = el("section", "panel"); al.append(el("h2", "", "Recent alerts"), el("p", "hint", "Things MIRSA noticed. Your MIRSA team triages and responds.")); slot.alerts = el("div"); al.appendChild(slot.alerts);
        const ob = el("section", "panel"); ob.append(el("h2", "", "Setup progress")); slot.onboarding = el("div"); ob.appendChild(slot.onboarding);
        side.append(al, ob); grid.append(sys, side);
        const ev = el("section", "panel"); ev.append(el("h2", "", "Latest activity"), el("p", "hint", "The most recent security events from your systems.")); slot.events = el("div", "table-wrap"); ev.appendChild(slot.events);
        const note = el("p", "sim-note", "You can see only your own company's data. Account " + me.username + " is read-only.");
        page.append(head, slot.banner, slot.cards, grid, ev, note);
        app.appendChild(page);
    }

    function stat(label, value, cls) { const s = el("div", "stat " + (cls || "")); s.append(el("span", "", label), el("strong", "", value)); return s; }
    function list(items, empty, render) {
        if (!items.length) return el("p", "empty", empty);
        const ul = el("ul", "list"); items.forEach((i) => ul.appendChild(render(i))); return ul;
    }

    async function load(manual) {
        try {
            const [s, assets, alerts, events] = await Promise.all([api("/client/status"), api("/client/assets"), api("/client/alerts?limit=8"), api("/client/events?limit=10")]);
            const st = s.status;
            slot.title.textContent = s.company.name;
            slot.sub.textContent = s.company.plan + " plan - account " + s.company.status.toLowerCase();
            slot.banner.replaceChildren(MIRSA.statusBanner(st));
            slot.cards.replaceChildren(
                stat("Systems monitored", st.assets_total),
                stat("Online", st.assets.Online + st.assets.Isolated, "ok"),
                stat("Need attention", st.assets.Degraded + st.assets.Offline, st.assets.Degraded + st.assets.Offline ? "warn" : "ok"),
                stat("Open alerts", st.open_alerts, st.critical_alerts ? "crit" : st.open_alerts ? "warn" : "ok"));
            slot.assets.replaceChildren(list(assets, "No systems have reported yet. Your MIRSA team will connect them.", (a) => {
                const li = el("li"); const t = el("div"); t.append(el("span", "", a.name), el("small", "", a.type + " - " + a.ip + " - seen " + ago(a.last_seen)));
                li.append(t, el("span", "pill st-" + a.status.toLowerCase(), a.status)); return li; }));
            slot.alerts.replaceChildren(list(alerts, "No alerts. All quiet.", (a) => {
                const li = el("li"); const t = el("div"); t.append(el("span", "", a.title), el("small", "", ago(a.ts) + " - " + a.status));
                li.append(t, el("span", "pill sev-" + a.severity.toLowerCase(), a.severity)); return li; }));
            slot.onboarding.replaceChildren(MIRSA.checklist(s.onboarding));
            if (!events.length) slot.events.replaceChildren(el("p", "empty", "No events yet."));
            else {
                const table = el("table"); const th = el("thead"), hr = el("tr"); ["Time", "Event", "Severity", "Source", "Target"].forEach((h) => hr.appendChild(el("th", "", h))); th.appendChild(hr);
                const tb = el("tbody"); events.forEach((e) => { const tr = el("tr", "static"); const sv = el("td"); sv.appendChild(el("span", "pill sev-" + e.severity.toLowerCase(), e.severity));
                    tr.append(el("td", "", ago(e.ts)), el("td", "", e.title), sv, el("td", "mono", e.source), el("td", "mono", e.target)); tb.appendChild(tr); });
                table.append(th, tb); slot.events.replaceChildren(table);
            }
            if (manual) toast("Refreshed.");
        } catch (e) { toast(e.message, true); }
    }

    build(); load();
    setInterval(() => { if (!document.hidden) load(); }, 10000);
})();
