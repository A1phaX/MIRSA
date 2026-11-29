// =====================================================
// MIRSA - shared feature panels (v1.12), used by the owner console, the client portal and the dashboard
//   * plain-language alert guidance (what happened / why it matters / what to do)
//   * weekly summary report with a share link
//   * alert delivery channels (email, webhook, Telegram, WhatsApp) with quiet hours
//   * account security: two-step sign-in, change password, sign out everywhere
// Everything is built with textContent (never innerHTML) and talks only to the MIRSA API.
// =====================================================
"use strict";
const FEAT = (function () {
    const M = (typeof MIRSA !== "undefined") ? MIRSA : null;
    const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = text; return n; };
    const tr = (s) => (window.UI ? window.UI.t(s) : s);
    const uiLang = () => (window.UI ? window.UI.lang : "en");
    const origin = () => (M && M.origin ? M.origin() : location.origin);

    // ---------- guidance ----------
    let guideData = null, guideLoading = null;
    function loadGuidance() {
        if (guideData) return Promise.resolve(guideData);
        if (!guideLoading) {
            guideLoading = fetch(origin() + "/api/v1/guidance").then((r) => r.json()).then((d) => { guideData = d; return d; }).catch(() => { guideLoading = null; return null; });
        }
        return guideLoading;
    }
    function guidanceFor(title, severity, category) {
        if (!guideData) return null;
        const text = ((title || "") + " " + (category || "")).toLowerCase();
        let kind = "generic";
        for (const name of Object.keys(guideData.kinds)) {
            if (guideData.kinds[name].match.some((w) => text.includes(w))) { kind = name; break; }
        }
        const lang = ["en", "ar", "es", "fr"].includes(uiLang()) ? uiLang() : "en";
        const k = guideData.kinds[kind], sev = guideData.severity[severity] || guideData.severity.Medium;
        return { kind, title: k.title[lang], what: k.what[lang], why: k.why[lang], steps: k.steps[lang], urgency: sev[lang] };
    }
    const guideBlocks = [];
    function paintGuide(host, alert) {
        const g = guidanceFor(alert.title, alert.severity, alert.category);
        host.replaceChildren();
        if (!g) return;
        const head = el("div", "guide-head");
        head.append(el("span", "guide-tag gsev-" + String(alert.severity || "").toLowerCase(), g.urgency), el("strong", "", g.title));
        const what = el("p", "guide-p"), why = el("p", "guide-p muted");
        what.append(el("b", "", tr("What happened") + ": "), document.createTextNode(g.what));
        why.append(el("b", "", tr("Why it matters") + ": "), document.createTextNode(g.why));
        const steps = el("ol", "guide-steps");
        g.steps.forEach((s) => steps.appendChild(el("li", "", s)));
        host.append(head, what, why, el("b", "guide-do", tr("What to do")), steps);
    }
    // Returns an element that fills itself once the texts are loaded and re-draws when the language changes.
    function guidanceBlock(alert) {
        const host = el("div", "guide");
        host.setAttribute("data-no-i18n", "");
        guideBlocks.push({ host, alert });
        loadGuidance().then(() => paintGuide(host, alert));
        return host;
    }
    document.addEventListener("mirsa:lang", () => {
        for (let i = guideBlocks.length - 1; i >= 0; i--) {
            if (!guideBlocks[i].host.isConnected) guideBlocks.splice(i, 1);
            else paintGuide(guideBlocks[i].host, guideBlocks[i].alert);
        }
    });

    // ---------- report ----------
    const ATTN = {
        critical_open: (n) => n + " critical alert(s) waiting",
        high_open: (n) => n + " high-priority alert(s) waiting",
        assets_unhealthy: (n) => n + " system(s) degraded or offline",
        agents_silent: (n) => n + " monitor(s) not reporting",
        not_connected: () => "No monitor connected yet"
    };
    function tile(label, value, note, tone) {
        const t = el("div", "stat " + (tone || ""));
        t.append(el("span", "", label), el("strong", "", String(value)));
        if (note) t.appendChild(el("small", "hint", note));
        return t;
    }
    function renderReport(host, r) {
        host.replaceChildren();
        const title = el("div", "rep-title");
        title.append(el("h2", "", r.company), el("p", "hint", "Weekly security summary"));
        host.append(title);
        host.appendChild(M.statusBanner(r.status));
        const ch = r.events.change_pct;
        const trend = ch === null || Math.abs(ch) < 5 ? "About the same as last week" : (ch > 0 ? "Up " + ch + "% on last week" : "Down " + Math.abs(ch) + "% on last week");
        const tiles = el("div", "cards");
        tiles.append(tile("Events seen", r.events.total, trend), tile("Alerts raised", r.alerts.raised), tile("Alerts resolved", r.alerts.resolved, null, "ok"),
            tile("Still open", r.alerts.open, null, r.alerts.open ? "warn" : "ok"));
        host.appendChild(tiles);
        const cols = el("div", "grid-2");
        const need = el("section", "panel");
        need.appendChild(el("h2", "", "Needs attention"));
        if (!r.attention.length) need.appendChild(el("p", "empty", "Nothing needs attention."));
        else { const ul = el("ul", "list"); r.attention.forEach((a) => { const li = el("li"); li.appendChild(el("span", "", ATTN[a.key] ? ATTN[a.key](a.n) : a.key)); ul.appendChild(li); }); need.appendChild(ul); }
        const next = el("section", "panel");
        next.appendChild(el("h2", "", "What to do next"));
        if (!r.next_actions.length) next.appendChild(el("p", "empty", "You are all caught up."));
        else r.next_actions.forEach((a) => next.appendChild(guidanceBlock({ title: a.title, severity: a.severity, category: "" })));
        cols.append(need, next);
        host.appendChild(cols);
        const foot = el("p", "sim-note", "Systems: " + r.assets.total + " monitored, " + r.assets.online + " online. Monitors reporting: " + r.agents.live + " of " + r.agents.total + ".");
        host.appendChild(foot);
    }

    function reportCard(scope) {   // scope: { kind: "client" } or { kind: "owner", companyId }
        const base = scope.kind === "client" ? "/client" : "/companies/" + scope.companyId;
        const card = el("section", "panel");
        card.append(el("h2", "", "Weekly summary"), el("p", "hint", "One page a manager can read in a minute. No addresses or personal details."));
        const row = el("div", "toolbar");
        row.append(
            M.button("View summary", "small", async () => {
                try {
                    const data = await M.api(base + "/report");
                    M.openModal("Weekly summary", data.company, (d) => { const host = el("div"); renderReport(host, data); d.appendChild(host); const a = el("div", "dialog-actions"); a.appendChild(M.button("Close", "primary", M.closeModal)); d.appendChild(a); }, true);
                } catch (e) { M.toast(e.message, true); }
            }),
            M.button("Share link", "small", async () => {
                try {
                    const r = await M.api(base + "/report-link", { method: "POST" });
                    const link = origin() + "/" + r.path;
                    M.openModal("Share link", "Anyone with this link can read the summary. Revoke it any time.", (d) => {
                        const box = el("div", "cred"); const line = el("div"); const l = el("div"); l.style.display = "block"; l.append(el("span", "", "Link"), el("br"), el("code", "", link));
                        line.append(l, M.button("Copy", "small", () => M.copy(link, "Link"))); box.appendChild(line);
                        const a = el("div", "dialog-actions");
                        a.append(M.button("Revoke link", "danger", async () => { try { await M.api(base + "/report-link", { method: "DELETE" }); M.toast("Link revoked."); M.closeModal(); } catch (e) { M.toast(e.message, true); } }), M.button("Done", "primary", M.closeModal));
                        d.append(box, a);
                    });
                } catch (e) { M.toast(e.message, true); }
            }),
            M.button("Send now", "small", async () => {
                try { const r = await M.api(base + "/report/send", { method: "POST" }); M.toast(r.sent ? "Summary sent to " + r.sent + " channel(s)." : "No channel received it. Add an alert channel first.", !r.sent); } catch (e) { M.toast(e.message, true); }
            }));
        card.appendChild(row);
        return card;
    }

    // ---------- channels ----------
    const KINDS = {
        email: { label: "Email", target: "Email address", ph: "boss@yourcompany.com", help: "Needs outgoing mail set up on the server (MIRSA_SMTP_HOST)." },
        whatsapp: { label: "WhatsApp (via Twilio)", target: "Phone number with country code", ph: "+97312345678", secret: "Twilio secret", sph: "AccountSID:AuthToken:SenderNumber", help: "Uses your own Twilio account (the WhatsApp sandbox works for testing)." },
        telegram: { label: "Telegram", target: "Chat number", ph: "123456789", secret: "Bot token", sph: "123456:ABC-DEF...", help: "Create a bot with @BotFather, send it a message, and use your chat number." },
        webhook: { label: "Webhook (Slack, Teams, Discord, your own)", target: "https:// address", ph: "https://hooks.example.com/...", secret: "Signing secret (optional)", sph: "Used to sign each message (X-MIRSA-Signature)", help: "Must start with https://. Private network addresses are refused." }
    };
    const hours = () => { const o = [["", "Not set"]]; for (let h = 0; h < 24; h++) o.push([String(h), String(h).padStart(2, "0") + ":00"]); return o; };
    function select(options, value) { const s = document.createElement("select"); options.forEach(([v, l]) => { const o = el("option", "", l); o.value = v; s.appendChild(o); }); s.value = value; return s; }

    function channelsPanel(scope) {   // { kind: "client" } or { kind: "owner", companyId } (companyId 0 = MIRSA team)
        const own = scope.kind === "client";
        const listPath = own ? "/client/channels" : "/channels?company_id=" + scope.companyId;
        const itemPath = (id, tail) => (own ? "/client/channels/" + id : "/channels/" + id) + (tail || "") + (own ? "" : (tail === "/test" || !tail ? "?company_id=" + scope.companyId : ""));
        const card = el("section", "panel");
        card.append(el("h2", "", own ? "Where we send your alerts" : (scope.companyId ? "Alert delivery for this company" : "Alert delivery for the MIRSA team")),
            el("p", "hint", own ? "Choose how you want to hear about problems, and when not to be disturbed. Critical alerts always get through." : "People who get alerts and weekly summaries."));
        const listHost = el("div");
        const add = M.button("Add a channel", "small", () => openAdd());
        card.append(listHost, add);
        add.style.marginTop = "12px";

        async function refresh() {
            try {
                const items = await M.api(listPath);
                listHost.replaceChildren();
                if (!items.length) { listHost.appendChild(el("p", "empty", "No channel yet. Add one so alerts reach you without opening MIRSA.")); return; }
                const ul = el("ul", "list");
                items.forEach((c) => {
                    const li = el("li");
                    const left = el("div");
                    const quiet = c.quiet_start !== null && c.quiet_end !== null ? " - quiet " + String(c.quiet_start).padStart(2, "0") + ":00-" + String(c.quiet_end).padStart(2, "0") + ":00" : "";
                    left.append(el("span", "", (KINDS[c.kind] ? KINDS[c.kind].label.split(" (")[0] : c.kind) + ": " + c.target_shown + (c.label ? " (" + c.label + ")" : "")),
                        el("small", "", c.min_severity + " and above" + quiet + " - " + c.lang.toUpperCase() + (c.active ? "" : " - paused")),
                        el("small", "", c.last_status ? "Last: " + c.last_status : "Not used yet"));
                    const right = el("div", "toolbar");
                    right.append(
                        M.button("Test", "small", async () => { try { const r = await M.api(itemPath(c.id, "/test"), { method: "POST" }); M.toast(r.ok ? "Test message sent." : "Could not send: " + r.status, !r.ok); refresh(); } catch (e) { M.toast(e.message, true); } }),
                        M.button(c.active ? "Pause" : "Resume", "small", async () => { try { await M.api(itemPath(c.id), { method: "PATCH", body: { active: !c.active } }); refresh(); } catch (e) { M.toast(e.message, true); } }),
                        M.button("Delete", "small danger", async () => { if (!window.confirm(tr("Delete this channel?"))) return; try { await M.api(itemPath(c.id), { method: "DELETE" }); refresh(); } catch (e) { M.toast(e.message, true); } }));
                    li.append(left, right); ul.appendChild(li);
                });
                listHost.appendChild(ul);
            } catch (e) { listHost.replaceChildren(el("p", "empty", e.message)); }
        }

        function openAdd() {
            M.openModal("Add a channel", "Alerts at or above the level you choose are sent here.", (d) => {
                const form = el("form"); form.noValidate = true;
                const kind = select(Object.keys(KINDS).map((k) => [k, KINDS[k].label]), "email");
                const target = M.input("text", "target", ""), secret = M.input("text", "secret", "");
                const help = el("p", "hint");
                const label = M.input("text", "label", "Optional name, for example Night phone");
                const sev = select([["Medium", "Medium and above"], ["High", "High and above"], ["Critical", "Critical only"], ["Low", "Everything"]], "High");
                const qs = select(hours(), ""), qe = select(hours(), "");
                const lang = select([["en", "English"], ["ar", "العربية"], ["es", "Español"], ["fr", "Français"]], uiLang());
                const weekly = document.createElement("input"); weekly.type = "checkbox"; weekly.checked = true;
                const err = el("p", "form-error"); err.setAttribute("role", "alert");
                const targetField = M.field("Email address", target), secretField = M.field("Secret", secret);
                function sync() {
                    const k = KINDS[kind.value];
                    targetField.querySelector("label").textContent = tr(k.target); target.placeholder = k.ph;
                    secretField.hidden = !k.secret; if (k.secret) { secretField.querySelector("label").textContent = tr(k.secret); secret.placeholder = k.sph; }
                    help.textContent = tr(k.help);
                }
                kind.addEventListener("change", sync); sync();
                const quietRow = el("div", "grid-2"); quietRow.append(M.field("Quiet from", qs), M.field("Quiet until", qe));
                const wk = el("label", "check"); wk.append(weekly, document.createTextNode(" " + tr("Also send the weekly summary here")));
                form.append(M.field("Type", kind), help, targetField, secretField, M.field("Name", label), M.field("Send", sev), quietRow,
                    el("p", "hint", "Quiet hours use your local time. Critical alerts ignore them."), M.field("Language of the messages", lang), wk, err);
                const actions = el("div", "dialog-actions"); const go = M.button("Add channel", "primary"); go.type = "submit"; actions.append(M.button("Cancel", "", M.closeModal), go); form.appendChild(actions);
                form.addEventListener("submit", async (ev) => {
                    ev.preventDefault(); err.textContent = ""; go.disabled = true;
                    const body = { kind: kind.value, target: target.value.trim(), secret: secret.value.trim(), label: label.value.trim(), min_severity: sev.value, lang: lang.value,
                        weekly_report: weekly.checked, tz_offset_min: -new Date().getTimezoneOffset() };
                    if (qs.value !== "" && qe.value !== "") { body.quiet_start = Number(qs.value); body.quiet_end = Number(qe.value); }
                    if (!own) body.company_id = scope.companyId;
                    try { await M.api(own ? "/client/channels" : "/channels", { method: "POST", body }); M.closeModal(); M.toast("Channel added. Press Test to check it."); refresh(); }
                    catch (e) { err.textContent = e.message; go.disabled = false; }
                });
                d.appendChild(form); target.focus();
            });
        }
        refresh();
        return card;
    }

    // ---------- account security ----------
    function securityPanel(me) {
        const card = el("section", "panel");
        card.append(el("h2", "", "Account security"), el("p", "hint", "Protect this account with a second step, and end sessions you no longer trust."));
        const status = el("p", "", ""); const row = el("div", "toolbar");
        card.append(status, row);
        function draw(on) {
            status.textContent = tr("Two-step sign-in:") + " " + tr(on ? "On" : "Off");
            row.replaceChildren(
                M.button(on ? "Turn off two-step sign-in" : "Turn on two-step sign-in", "small", on ? disable : setup),
                M.button("Change password", "small", changePassword),
                M.button("Sign out everywhere", "small danger", () => { if (window.confirm(tr("Sign out on every device?"))) M.signOut(); }));
        }
        async function setup() {
            try {
                const s = await M.api("/auth/2fa/setup", { method: "POST" });
                M.openModal("Two-step sign-in", "Add MIRSA to an authenticator app, then enter the 6-digit code.", (d) => {
                    d.appendChild(el("p", "hint", "In Google Authenticator, Microsoft Authenticator or Authy choose \"Enter a setup key\" and type this key:"));
                    const box = el("div", "cred"); const line = el("div"); const l = el("div"); l.style.display = "block"; l.append(el("span", "", "Setup key"), el("br"), el("code", "", s.secret));
                    line.append(l, M.button("Copy", "small", () => M.copy(s.secret, "Key"))); box.appendChild(line);
                    const code = M.input("text", "code", "123456"); code.inputMode = "numeric"; code.maxLength = 8;
                    const err = el("p", "form-error"); err.setAttribute("role", "alert");
                    const a = el("div", "dialog-actions"); const go = M.button("Turn on", "primary", async () => {
                        try { await M.api("/auth/2fa/enable", { method: "POST", body: { code: code.value.trim() } }); M.closeModal(); M.toast("Two-step sign-in is on."); draw(true); me.two_step = true; try { localStorage.setItem("mirsa.user", JSON.stringify(Object.assign({}, me))); } catch (e2) { /* ignore */ } }
                        catch (e) { err.textContent = e.message; }
                    }); a.append(M.button("Cancel", "", M.closeModal), go);
                    d.append(box, M.field("Code from the app", code), err, a); code.focus();
                });
            } catch (e) { M.toast(e.message, true); }
        }
        function disable() {
            M.openModal("Turn off two-step sign-in", "Confirm with your password and a current code.", (d) => {
                const pw = M.input("password", "pw", ""), code = M.input("text", "code", "123456");
                const err = el("p", "form-error"); err.setAttribute("role", "alert");
                const a = el("div", "dialog-actions"); a.append(M.button("Cancel", "", M.closeModal), M.button("Turn off", "danger", async () => {
                    try { await M.api("/auth/2fa/disable", { method: "POST", body: { password: pw.value, code: code.value.trim() } }); M.closeModal(); M.toast("Two-step sign-in is off."); draw(false); }
                    catch (e) { err.textContent = e.message; }
                }));
                d.append(M.field("Password", pw), M.field("Code", code), err, a);
            });
        }
        function changePassword() {
            M.openModal("Change password", "At least 10 characters. Other devices are signed out.", (d) => {
                const cur = M.input("password", "cur", ""), nw = M.input("password", "new", "");
                const err = el("p", "form-error"); err.setAttribute("role", "alert");
                const a = el("div", "dialog-actions"); a.append(M.button("Cancel", "", M.closeModal), M.button("Change password", "primary", async () => {
                    try { const r = await M.api("/auth/password", { method: "POST", body: { current_password: cur.value, new_password: nw.value } }); M.replaceToken(r.access_token); M.closeModal(); M.toast("Password changed."); }
                    catch (e) { err.textContent = e.message; }
                }));
                d.append(M.field("Current password", cur), M.field("New password", nw), err, a);
            });
        }
        draw(Boolean(me.two_step));
        M.api("/auth/me").then((u) => { me.two_step = u.two_step; draw(Boolean(u.two_step)); }).catch(() => {});
        return card;
    }

    // ---------- phishing report (client) ----------
    function phishingButton() {
        return M.button("Report a suspicious email", "small", () => {
            M.openModal("Report a suspicious email", "Your MIRSA team sees it straight away. Do not click anything in the email.", (d) => {
                const subject = M.input("text", "subject", "The subject line"), sender = M.input("text", "sender", "Who it claims to be from"), note = document.createElement("textarea"); note.rows = 3; note.maxLength = 400;
                const err = el("p", "form-error"); err.setAttribute("role", "alert");
                const a = el("div", "dialog-actions"); a.append(M.button("Cancel", "", M.closeModal), M.button("Send report", "primary", async () => {
                    try { await M.api("/client/report-phishing", { method: "POST", body: { subject: subject.value.trim(), sender: sender.value.trim(), note: note.value.trim() } }); M.closeModal(); M.toast("Thank you. Your MIRSA team has been alerted."); }
                    catch (e) { err.textContent = e.message; }
                }));
                d.append(M.field("Subject", subject), M.field("Sender", sender), M.field("Anything else we should know", note), err, a); subject.focus();
            });
        });
    }

    return { guidanceBlock, loadGuidance, guidanceFor, renderReport, reportCard, channelsPanel, securityPanel, phishingButton };
})();
