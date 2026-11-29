// =====================================================
// MIRSA - Owner console (v1.9)
// The owner onboards companies, issues logins and watches every client's system status.
// All permissions are enforced by the server; this page only displays what the API allows.
// =====================================================
"use strict";
(function () {
    const { el, api, button, field, input, openModal, closeModal, toast, ago } = MIRSA;
    const me = MIRSA.guard(["owner"]);
    if (!me) return;

    const app = MIRSA.$("#app");
    let companies = [], counts = {}, staff = [], filter = "all", query = "", timer = null;

    const slots = {};
    function build() {
        app.replaceChildren();
        app.appendChild(MIRSA.header(me));
        const page = el("main", "page");

        const head = el("div", "page-head");
        const title = el("div"); title.append(el("h1", "", "Client companies"), el("p", "", "Everyone you protect, and whether their systems are healthy right now."));
        const actions = el("div", "actions");
        actions.append(button("Add staff user", "", openStaffDialog), button("Onboard a company", "primary", openCompanyDialog));
        head.append(title, actions);

        slots.cards = el("div", "cards");
        const panel = el("section", "panel");
        const ph = el("div", "panel-head");
        const left = el("div"); left.append(el("h2", "", "Clients"), el("p", "hint", "Select a company to see its status, users, agents and alerts."));
        const tools = el("div", "toolbar");
        const search = el("input"); search.type = "search"; search.placeholder = "Search companies"; search.setAttribute("aria-label", "Search companies");
        search.addEventListener("input", () => { query = search.value.toLowerCase(); renderTable(); });
        const sel = el("select"); sel.setAttribute("aria-label", "Filter by account status");
        [["all", "All"], ["Active", "Active"], ["Onboarding", "Onboarding"], ["Suspended", "Suspended"], ["attention", "Needs attention"]].forEach(([v, l]) => { const o = el("option", "", l); o.value = v; sel.appendChild(o); });
        sel.addEventListener("change", () => { filter = sel.value; renderTable(); });
        tools.append(search, sel, button("Refresh", "small", () => load(true)));
        ph.append(left, tools);
        slots.table = el("div", "table-wrap");
        panel.append(ph, slots.table);

        const staffPanel = el("section", "panel");
        staffPanel.append(el("h2", "", "Team and accounts"), el("p", "hint", "Platform staff and every client login. Disable an account to cut its access at once."));
        slots.staff = el("div", "table-wrap"); staffPanel.appendChild(slots.staff);

        slots.leads = el("section", "panel");
        slots.ops = el("section", "panel");
        const mine = FEAT.channelsPanel({ kind: "owner", companyId: 0 });
        const secure = FEAT.securityPanel(me);
        const two = el("div", "grid-2"); two.style.marginTop = "22px"; two.append(secure, mine);
        page.append(head, slots.cards, panel, staffPanel, slots.leads, slots.ops, two);
        app.appendChild(page);
    }

    // ----- data -----
    async function load(manual) {
        try {
            const [c, u] = await Promise.all([api("/companies"), api("/users")]);
            companies = c.items; counts = c.counts; staff = u;
            renderCards(); renderTable(); renderStaff();
            if (manual) toast("Refreshed.");
        } catch (e) { toast(e.message, true); }
    }

    async function loadOps() {
        try {
            const leads = await api("/leads");
            slots.leads.replaceChildren(el("h2", "", "Enquiries from the website"), el("p", "hint", "People who used the contact form on the landing page."));
            if (!leads.length) slots.leads.appendChild(el("p", "empty", "No enquiries yet."));
            else {
                const ul = el("ul", "list");
                leads.slice(0, 20).forEach((l) => {
                    const li = el("li"); const t = el("div");
                    t.append(el("span", "", l.name + " - " + l.email + (l.company ? " (" + l.company + ")" : "")), el("small", "", l.message), el("small", "", ago(l.ts) + " - " + l.status));
                    li.append(t, button(l.status === "New" ? "Mark contacted" : "Reopen", "small", async () => { try { await api("/leads/" + l.id, { method: "PATCH", body: { status: l.status === "New" ? "Contacted" : "New" } }); loadOps(); } catch (e) { toast(e.message, true); } }));
                    ul.appendChild(li);
                });
                slots.leads.appendChild(ul);
            }
        } catch (e) { slots.leads.replaceChildren(el("p", "empty", e.message)); }
        try {
            const st = await api("/admin/status");
            slots.ops.replaceChildren(el("h2", "", "Platform health"), el("p", "hint", "Version " + st.version + (st.commit && st.commit !== "unknown" ? " (" + st.commit + ")" : "") + " - database " + (st.persistent_storage ? "is saved between restarts" : "is NOT persistent")));
            if (st.warnings && st.warnings.length) { const ul = el("ul", "list"); st.warnings.forEach((w) => { const li = el("li"); li.appendChild(el("span", "", w)); ul.appendChild(li); }); slots.ops.appendChild(ul); }
            const row = el("div", "toolbar"); row.style.marginTop = "12px";
row.append(button("Download a backup", "small", async () => { try { await MIRSA.download("/admin/backup", "mirsa-backup.db"); } catch (e) { toast(e.message, true); } }));
            slots.ops.appendChild(row);
        } catch (e) { slots.ops.replaceChildren(el("p", "empty", e.message)); }
    }

    function stat(label, value, cls) { const s = el("div", "stat " + (cls || "")); s.append(el("span", "", label), el("strong", "", value)); return s; }
    function renderCards() {
        slots.cards.replaceChildren(
            stat("Client companies", counts.total || 0),
            stat("Active", counts.active || 0, "ok"),
            stat("Onboarding", counts.onboarding || 0),
            stat("Need attention", counts.needing_attention || 0, counts.needing_attention ? "warn" : "ok"));
    }

    function visible() {
        return companies.filter((c) => (filter === "all" || (filter === "attention" ? ["warn", "crit"].includes(c.status_info.state) : c.status === filter))
            && (!query || c.name.toLowerCase().includes(query) || (c.contact || "").toLowerCase().includes(query)));
    }

    function renderTable() {
        const list = visible();
        if (!list.length) { slots.table.replaceChildren(el("p", "empty", companies.length ? "No companies match." : "No clients yet. Use \"Onboard a company\" to add the first one.")); return; }
        const table = el("table");
        const thead = el("thead"), hr = el("tr");
        ["Company", "System status", "Account", "Assets", "Open alerts", "Agents", "Onboarding", "Last event"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        const tbody = el("tbody");
        list.forEach((c) => {
            const s = c.status_info, tr = el("tr"); tr.tabIndex = 0; tr.setAttribute("role", "button"); tr.setAttribute("aria-label", "Open " + c.name);
            const name = el("td"); name.append(el("span", "cname", c.name), el("span", "csub", c.plan + (c.contact ? " - " + c.contact : "")));
            const stat = el("td"); stat.appendChild(MIRSA.statePill(s));
            const acct = el("td"); acct.appendChild(el("span", "pill st-" + c.status.toLowerCase(), c.status));
            const done = c.onboarding.filter((i) => i.done).length, total = c.onboarding.length;
            const ob = el("td"); ob.append(el("span", "", done + " of " + total)); const m = el("div", "meter"); const f = el("i"); f.style.width = done / total * 100 + "%"; m.appendChild(f); ob.appendChild(m);
            tr.append(name, stat, acct, el("td", "", s.assets_total), el("td", "", s.open_alerts ? s.open_alerts + (s.critical_alerts ? " (" + s.critical_alerts + " critical)" : "") : "0"),
                el("td", "", s.agents_live + " / " + s.agents_total), ob, el("td", "", ago(s.last_event)));
            const open = () => openCompany(c.id);
            tr.addEventListener("click", open); tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
            tbody.appendChild(tr);
        });
        table.append(thead, tbody);
        slots.table.replaceChildren(table);
    }

    function renderStaff() {
        const names = Object.fromEntries(companies.map((c) => [c.id, c.name]));
        const table = el("table"); const thead = el("thead"), hr = el("tr");
        ["Username", "Role", "Company", "Last sign-in", "Account"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr); const tbody = el("tbody");
        staff.forEach((u) => {
            const tr = el("tr", "static");
            const nm = el("td"); nm.append(el("span", "cname", u.username), el("span", "csub", u.display_name || ""));
            const acct = el("td");
            if (u.active) {
                acct.appendChild(el("span", "pill st-active", "Active"));
                if (u.username !== me.username) { acct.appendChild(document.createTextNode(" ")); acct.appendChild(button("Disable", "small danger", () => disableUser(u.username))); }
            } else acct.appendChild(el("span", "pill st-suspended", "Disabled"));
            tr.append(nm, el("td", "", u.role), el("td", "", u.company_id ? (names[u.company_id] || "Company " + u.company_id) : "MIRSA platform"), el("td", "", ago(u.last_login)), acct);
            tbody.appendChild(tr);
        });
        table.append(thead, tbody); slots.staff.replaceChildren(table);
    }

    async function disableUser(username) {
        if (!window.confirm("Disable " + username + "? They will be signed out and cannot sign in until an owner resets their password.")) return;
        try { await api("/users/" + encodeURIComponent(username), { method: "DELETE" }); toast(username + " disabled."); load(); } catch (e) { toast(e.message, true); }
    }

    // ----- onboard a company -----
    function openCompanyDialog() {
        openModal("Onboard a company", "Creates the company and its first login. MIRSA generates a strong password unless you set one.", (d) => {
            const form = el("form"); form.noValidate = true;
            const name = input("text", "name", "Acme Ltd"), contact = input("text", "contact", "it@acme.example");
            const plan = el("select"); ["Standard", "Professional", "Enterprise"].forEach((p) => plan.appendChild(el("option", "", p)));
            const username = input("text", "username", "Leave empty to generate"), password = input("text", "password", "Leave empty to generate");
            const err = el("p", "form-error"); err.setAttribute("role", "alert");
            form.append(field("Company name", name), field("Contact email", contact), field("Plan", plan),
                field("First login username (optional)", username, "Letters, numbers, dot, dash. Generated from the company name if empty."),
                field("First login password (optional)", password, "At least 10 characters. Generated if empty."), err);
            const actions = el("div", "dialog-actions"); const go = button("Create company", "primary"); go.type = "submit";
            actions.append(button("Cancel", "", closeModal), go); form.appendChild(actions);
            form.addEventListener("submit", async (ev) => {
                ev.preventDefault(); err.textContent = ""; go.disabled = true;
                try {
                    const body = { name: name.value.trim(), contact: contact.value.trim(), plan: plan.value };
                    if (username.value.trim()) body.username = username.value.trim();
                    if (password.value) body.password = password.value;
                    const r = await api("/companies", { method: "POST", body });
                    await load();
                    MIRSA.showCredentials(r.company.name + " is onboarded", "Give the client these login details. They will see only their own company's status.", r.login);
                } catch (e) { err.textContent = e.message; go.disabled = false; }
            });
            d.appendChild(form); name.focus();
        });
    }

    function openStaffDialog() {
        openModal("Add a staff user", "Staff work for MIRSA and can see every client's data. Choose the lowest role that does the job.", (d) => {
            const form = el("form"); form.noValidate = true;
            const username = input("text", "username", "jane.smith"), password = input("password", "password", "At least 10 characters");
            const role = el("select"); [["viewer", "Viewer - read only"], ["analyst", "Analyst - triage and respond"], ["admin", "Admin - manage rules, agents and containment"]].forEach(([v, l]) => { const o = el("option", "", l); o.value = v; role.appendChild(o); });
            const err = el("p", "form-error"); err.setAttribute("role", "alert");
            form.append(field("Username", username), field("Password", password), field("Role", role), err);
            const actions = el("div", "dialog-actions"); const go = button("Create user", "primary"); go.type = "submit";
            actions.append(button("Cancel", "", closeModal), go); form.appendChild(actions);
            form.addEventListener("submit", async (ev) => {
                ev.preventDefault(); err.textContent = ""; go.disabled = true;
                try {
                    await api("/users", { method: "POST", body: { username: username.value.trim(), password: password.value, role: role.value } });
                    await load(); MIRSA.showCredentials("Staff user created", "Share these details securely.", { username: username.value.trim(), password: password.value });
                } catch (e) { err.textContent = e.message; go.disabled = false; }
            });
            d.appendChild(form); username.focus();
        });
    }

    // ----- company detail -----
    async function openCompany(id) {
        let c;
        try { c = await api("/companies/" + id); } catch (e) { toast(e.message, true); return; }
        openModal(c.name, c.plan + " plan - account " + c.status + (c.contact ? " - " + c.contact : ""), (d) => {
            d.appendChild(MIRSA.statusBanner(c.status_info));
            d.appendChild(el("div")).style.height = "16px";

            const cols = el("div", "grid-2");
            const left = el("div"), right = el("div");
            right.style.display = left.style.display = "grid"; right.style.gap = left.style.gap = "18px";

            const ob = el("section"); ob.append(el("h2", "", "Onboarding"), MIRSA.checklist(c.onboarding)); ob.firstChild.style.marginBottom = "10px";

            const usersBox = el("section"); usersBox.appendChild(el("h2", "", "Client logins")); usersBox.firstChild.style.marginBottom = "10px";
            const ul = el("ul", "list");
            c.user_list.forEach((u) => {
                const li = el("li"); const t = el("div"); t.append(el("span", "", u.username), el("small", "", (u.active ? "" : "Disabled - ") + "last sign-in " + ago(u.last_login)));
                li.append(t, button("Reset password", "small", async () => {
                    try { const r = await api("/users/" + encodeURIComponent(u.username) + "/reset-password", { method: "POST" }); MIRSA.showCredentials("Password reset", "The old password no longer works.", r); load(); } catch (e) { toast(e.message, true); }
                }));
                ul.appendChild(li);
            });
            usersBox.append(ul, button("Add another login", "small", () => addUser(c)));
            usersBox.lastChild.style.marginTop = "10px";

            const agentsBox = el("section"); agentsBox.appendChild(el("h2", "", "Monitoring agents")); agentsBox.firstChild.style.marginBottom = "10px";
            const al = el("ul", "list");
            if (!c.agents.length) al.appendChild(el("li", "", "No agent yet. Generate a key and install it on a client system."));
            c.agents.forEach((a) => { const li = el("li"); const t = el("div"); t.append(el("span", "mono", a.name), el("small", "", a.last_seen ? "last report " + ago(a.last_seen) : "never reported")); li.append(t, el("span", "pill " + (a.last_seen ? "st-active" : "st-onboarding"), a.last_seen ? "Reporting" : "Waiting")); al.appendChild(li); });
            agentsBox.append(al, button("Generate agent key", "small", async () => {
                try { const r = await api("/companies/" + c.id + "/agents", { method: "POST" }); MIRSA.openModal("Agent key", "Use it with agent/mirsa_agent.py on the client's machine.", (dd) => {
                    const box = el("div", "cred"); const row = el("div"); const l = el("div"); l.style.display = "block"; l.append(el("span", "", r.name), el("br"), el("code", "", r.api_key));
                    row.append(l, button("Copy", "small", () => MIRSA.copy(r.api_key, "Key"))); box.appendChild(row);
                    const cmdBox = el("div", "cred"); const cmdRow = el("div"); const cl = el("div"); cl.style.display = "block"; cl.append(el("span", "", "One-line install (Linux)"), el("br"), el("code", "", "loading..."));
                    cmdRow.append(cl, button("Copy", "small", () => MIRSA.copy(cl.querySelector("code").textContent, "Command"))); cmdBox.appendChild(cmdRow);
                    api("/install-command").then((ic) => { cl.querySelector("code").textContent = ic.command.replace("<your key>", r.api_key); }).catch(() => { cmdBox.remove(); });
                    dd.append(box, cmdBox, el("p", "warn-box", "Shown once. Only a hash is stored."), (() => { const a = el("div", "dialog-actions"); a.appendChild(button("Done", "primary", closeModal)); return a; })()); }); load(); } catch (e) { toast(e.message, true); }
            }));
            agentsBox.lastChild.style.marginTop = "10px";
            left.append(ob, usersBox, agentsBox);

            const assetsBox = el("section"); assetsBox.appendChild(el("h2", "", "Systems")); assetsBox.firstChild.style.marginBottom = "10px";
            const asl = el("ul", "list");
            if (!c.assets.length) asl.appendChild(el("li", "", "No systems reported yet."));
            c.assets.forEach((a) => { const li = el("li"); const t = el("div"); t.append(el("span", "", a.name), el("small", "", a.type + " - " + a.ip)); li.append(t, el("span", "pill st-" + a.status.toLowerCase(), a.status)); asl.appendChild(li); });
            assetsBox.appendChild(asl);

            const alertsBox = el("section"); alertsBox.appendChild(el("h2", "", "Recent alerts")); alertsBox.firstChild.style.marginBottom = "10px";
            const all = el("ul", "list");
            if (!c.recent_alerts.length) all.appendChild(el("li", "", "No alerts."));
            c.recent_alerts.forEach((a) => { const li = el("li"); const t = el("div"); t.append(el("span", "", a.title), el("small", "", a.source + " to " + a.target + " - " + ago(a.ts) + " - " + a.status)); li.append(t, el("span", "pill sev-" + a.severity.toLowerCase(), a.severity)); all.appendChild(li); });
            alertsBox.appendChild(all);
            right.append(assetsBox, alertsBox, FEAT.reportCard({ kind: "owner", companyId: c.id }), FEAT.channelsPanel({ kind: "owner", companyId: c.id }));
            cols.append(left, right); d.appendChild(cols);

            const actions = el("div", "dialog-actions");
            const next = c.status === "Suspended" ? ["Reactivate access", "Active", ""] : c.status === "Onboarding" ? ["Mark as active", "Active", "primary"] : ["Suspend access", "Suspended", "danger"];
            actions.append(button(next[0], next[2], async () => {
                if (next[1] === "Suspended" && !window.confirm("Suspend " + c.name + "? Their users and agents are locked out until you reactivate.")) return;
                try { await api("/companies/" + c.id, { method: "PATCH", body: { status: next[1] } }); toast(c.name + " is now " + next[1] + "."); closeModal(); load(); } catch (e) { toast(e.message, true); }
            }), button("Close", "", closeModal));
            d.appendChild(actions);
        }, true);
    }

    function addUser(c) {
        openModal("Add a login for " + c.name, "This person will see only " + c.name + "'s own status.", (d) => {
            const form = el("form"); form.noValidate = true;
            const nm = input("text", "display", "Full name"), username = input("text", "username", "Leave empty to generate"), password = input("text", "password", "Leave empty to generate");
            const err = el("p", "form-error"); err.setAttribute("role", "alert");
            form.append(field("Name", nm), field("Username (optional)", username), field("Password (optional)", password, "At least 10 characters. Generated if empty."), err);
            const actions = el("div", "dialog-actions"); const go = button("Create login", "primary"); go.type = "submit"; actions.append(button("Cancel", "", closeModal), go); form.appendChild(actions);
            form.addEventListener("submit", async (ev) => {
                ev.preventDefault(); err.textContent = ""; go.disabled = true;
                try {
                    const body = { display_name: nm.value.trim() }; if (username.value.trim()) body.username = username.value.trim(); if (password.value) body.password = password.value;
                    const r = await api("/companies/" + c.id + "/users", { method: "POST", body }); load(); MIRSA.showCredentials("Login created", "For " + c.name + ".", r);
                } catch (e) { err.textContent = e.message; go.disabled = false; }
            });
            d.appendChild(form); nm.focus();
        });
    }

    build();
    load();
    loadOps();
    timer = setInterval(() => { if (!document.hidden && !document.querySelector(".modal")) load(); }, 15000);
})();
