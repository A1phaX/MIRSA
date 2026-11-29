// =====================================================
// MIRSA - shared helpers for sign-in, owner console and client portal (v1.9)
// Everything is built with textContent (never innerHTML), so server data cannot inject markup.
// =====================================================
"use strict";

const MIRSA = (function () {
    // When the page is opened from the backend (http://localhost:8000) the API is on the same address.
    // When opened as a plain file, assume the backend runs on localhost:8000.
    const API = location.protocol.startsWith("http") ? "" : "http://localhost:8000";
    const TOKEN_KEY = "mirsa.token", USER_KEY = "mirsa.user";
    const store = {
        get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
        set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked: you will need to sign in again */ } },
        del(k) { try { localStorage.removeItem(k); } catch (e) { /* ignore */ } }
    };
    let memToken = null;

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }
    const $ = (s, r = document) => r.querySelector(s);
    const token = () => store.get(TOKEN_KEY) || memToken;
    const user = () => { try { return JSON.parse(store.get(USER_KEY) || "null"); } catch (e) { return null; } };
    function saveSession(t, u) { memToken = t; store.set(TOKEN_KEY, t); store.set(USER_KEY, JSON.stringify(u)); }
    function signOut() {
        // end the session on the server too (this also ends it on other devices), then forget it here
        const t = token();
        const finish = () => { memToken = null; store.del(TOKEN_KEY); store.del(USER_KEY); location.href = "login.html"; };
        if (!t) { finish(); return; }
        fetch(API + "/api/v1/auth/logout", { method: "POST", headers: { Authorization: "Bearer " + t } }).then(finish, finish);
    }
    // a password change returns a new token, because the old ones stop working
    function replaceToken(t) { memToken = t; store.set(TOKEN_KEY, t); }
    function origin() { return API || location.origin; }
    async function download(path, filename) {
        const response = await fetch(API + "/api/v1" + path, { headers: { Authorization: "Bearer " + token() } });
        if (!response.ok) throw new Error("Download failed (" + response.status + ").");
        const url = URL.createObjectURL(await response.blob());
        const a = document.createElement("a"); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
    }

    async function api(path, options = {}) {
        const headers = { "Content-Type": "application/json" };
        if (token()) headers.Authorization = "Bearer " + token();
        let response;
        try {
            response = await fetch(API + "/api/v1" + path, { method: options.method || "GET", headers, body: options.body ? JSON.stringify(options.body) : undefined });
        } catch (e) {
            throw new Error("Cannot reach the MIRSA server. Start the backend (see backend/README.md) and open http://localhost:8000.");
        }
        if (response.status === 401 && !options.noRedirect) { signOut(); throw new Error("Session ended. Sign in again."); }
        let data = null;
        try { data = await response.json(); } catch (e) { /* no body */ }
        if (!response.ok) {
            const detail = data && data.detail;
            throw new Error(typeof detail === "string" ? detail : Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : "Request failed (" + response.status + ").");
        }
        return data;
    }

    // Redirect away unless the signed-in person has one of these roles.
    function guard(roles) {
        const u = user();
        if (!token() || !u) { location.replace("login.html"); return null; }
        if (!roles.includes(u.role)) { location.replace(home(u)); return null; }
        return u;
    }
    function home(u) { return u.role === "owner" ? "console.html" : u.role === "client" ? "portal.html" : "app.html"; }

    function toast(message, isError) {
        let region = $("#toast-region");
        if (!region) { region = el("div", "toast-region"); region.id = "toast-region"; region.setAttribute("aria-live", "polite"); document.body.appendChild(region); }
        const t = el("div", "toast" + (isError ? " err" : ""), message);
        region.appendChild(t);
        setTimeout(() => { t.style.opacity = "0"; t.style.transition = "opacity .3s"; setTimeout(() => t.remove(), 320); }, isError ? 6000 : 3500);
    }

    // ----- dialogs -----
    let activeModal = null, lastFocus = null;
    function closeModal() {
        if (!activeModal) return;
        const m = activeModal; activeModal = null;
        m.classList.add("closing");
        setTimeout(() => { m.remove(); if (lastFocus && lastFocus.focus) lastFocus.focus(); }, 180);
    }
    // build(dialogElement) fills the dialog. Returns the dialog so callers can update it.
    function openModal(title, subtitle, build, wide) {
        if (activeModal) { activeModal.remove(); activeModal = null; }
        lastFocus = document.activeElement;
        const modal = el("div", "modal");
        modal.setAttribute("role", "dialog"); modal.setAttribute("aria-modal", "true");
        const backdrop = el("div", "backdrop"); backdrop.addEventListener("click", closeModal);
        const dialog = el("div", "dialog" + (wide ? " wide" : ""));
        const close = el("button", "close", "×"); close.type = "button"; close.setAttribute("aria-label", "Close"); close.addEventListener("click", closeModal);
        const h = el("h3", "", title); h.id = "dlg-title"; modal.setAttribute("aria-labelledby", "dlg-title");
        dialog.append(close, h, el("p", "dsub", subtitle || ""));
        build(dialog);
        modal.append(backdrop, dialog);
        document.body.appendChild(modal);
        activeModal = modal;
        close.focus();
        return dialog;
    }
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

    function button(label, cls, handler) {
        const b = el("button", "btn " + (cls || ""), label); b.type = "button";
        if (handler) b.addEventListener("click", handler);
        return b;
    }
    function field(label, input, hint) {
        const wrap = el("div", "field");
        const l = el("label", "", label); input.id = input.id || "f" + Math.random().toString(36).slice(2, 8); l.htmlFor = input.id;
        wrap.append(l, input);
        if (hint) wrap.appendChild(el("small", "", hint));
        return wrap;
    }
    function input(type, name, placeholder) {
        const i = el("input"); i.type = type; i.name = name; if (placeholder) i.placeholder = placeholder; i.autocomplete = "off"; return i;
    }
    function copy(text, label) {
        const done = () => toast((label || "Copied") + " copied.");
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, () => toast("Copy failed. Select the text and copy it.", true));
        else toast("Copy is not available here. Select the text and copy it.", true);
    }

    // Credentials are shown once: a clear box with copy buttons.
    function showCredentials(title, subtitle, creds, extraRows) {
        return openModal(title, subtitle, (d) => {
            const box = el("div", "cred");
            [["Username", creds.username], ["Password", creds.password]].forEach(([label, value]) => {
                const row = el("div"); const left = el("div"); left.style.display = "block";
                left.append(el("span", "", label), el("br"), el("code", "", value));
                row.append(left, button("Copy", "small", () => copy(value, label)));
                box.appendChild(row);
            });
            (extraRows || []).forEach(([label, value]) => {
                const row = el("div"); const left = el("div"); left.style.display = "block";
                left.append(el("span", "", label), el("br"), el("code", "", value));
                row.append(left, button("Copy", "small", () => copy(value, label)));
                box.appendChild(row);
            });
            d.append(box, el("p", "warn-box", "This password is shown once and is not stored anywhere readable. Copy it now and share it securely. If it is lost, reset it from the console."));
            const actions = el("div", "dialog-actions");
            actions.append(button("Copy both", "", () => copy("Username: " + creds.username + "\nPassword: " + creds.password, "Login details")), button("Done", "primary", closeModal));
            d.appendChild(actions);
        });
    }

    // ----- time -----
    function ago(iso) {
        if (!iso) return "never";
        const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
        if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + " min ago";
        if (s < 86400) return Math.floor(s / 3600) + " h ago"; return Math.floor(s / 86400) + " d ago";
    }

    // ----- status banner (used by the console detail and the client portal) -----
    function svgRing() {
        const ns = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", "0 0 100 100");
        ["t", "v"].forEach((c) => { const k = document.createElementNS(ns, "circle"); k.setAttribute("class", c); k.setAttribute("cx", 50); k.setAttribute("cy", 50); k.setAttribute("r", 42); svg.appendChild(k); });
        return svg;
    }
    function statusBanner(info) {
        const banner = el("section", "status-banner"); banner.dataset.state = info.state;
        const ring = el("div", "sb-ring"); const svg = svgRing(); ring.append(svg, el("strong", "", info.score === null ? "--" : info.score + "%"));
        const v = svg.querySelector(".v"); v.style.strokeDashoffset = 263.9;
        requestAnimationFrame(() => requestAnimationFrame(() => { v.style.strokeDashoffset = 263.9 * (1 - (info.score || 0) / 100); }));
        const text = el("div", "sb-text"); text.append(el("h2", "", info.headline), el("p", "", info.detail));
        const parts = el("ul", "parts");
        info.parts.forEach((p) => { const li = el("li", "part"); li.title = p.note; li.append(el("span", "", p.label), el("b", "", p.value + "%")); parts.appendChild(li); });
        banner.append(ring, text, parts);
        return banner;
    }
    function statePill(info) {
        const text = info.score === null ? "Not connected" : info.score + "% " + ({ ok: "All good", good: "Healthy", warn: "Attention", crit: "Action needed" }[info.state] || "");
        return el("span", "pill s-" + info.state, text);
    }
    function checklist(items) {
        const ul = el("ul", "checklist");
        items.forEach((i) => {
            const li = el("li", i.done ? "done" : ""); const tick = el("span", "tick");
            const ns = "http://www.w3.org/2000/svg"; const s = document.createElementNS(ns, "svg"); s.setAttribute("viewBox", "0 0 24 24");
            const p = document.createElementNS(ns, "path"); p.setAttribute("d", "m5 12 5 5 9-10"); s.appendChild(p); tick.appendChild(s);
            li.append(tick, el("span", "", i.step)); ul.appendChild(li);
        });
        return ul;
    }
    function header(u, extra) {
        const bar = el("header", "topbar");
        const brand = el("a", "brand"); brand.href = "index.html";
        const ns = "http://www.w3.org/2000/svg"; const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", "0 0 32 32"); svg.setAttribute("class", "logo-mark");
        ["M16 3l11 4v8c0 7-4.5 11.5-11 14C9.5 26.5 5 22 5 15V7l11-4z", "M11 20v-8l5 5 5-5v8"].forEach((d) => { const p = document.createElementNS(ns, "path"); p.setAttribute("d", d); svg.appendChild(p); });
        const bt = el("span", "brand-text"); bt.append(el("b", "", "MIRSA"), el("small", "cyber-tag", "Cyber Defense")); brand.append(svg, bt);
        const who = el("div", "who"); who.append(el("b", "", u.display_name || u.username), el("span", "", u.company || "MIRSA platform"));
        bar.append(brand, el("span", "role-tag", u.role), el("div", "spacer"), who);
        (extra || []).forEach((n) => bar.appendChild(n));
        bar.appendChild(button("Sign out", "small", signOut));
        return bar;
    }

    // ripple on buttons
    document.addEventListener("pointerdown", (e) => {
        if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
        const b = e.target.closest && e.target.closest(".btn"); if (!b || b.disabled) return;
        const r = b.getBoundingClientRect(), size = Math.max(r.width, r.height) * 1.6, rp = el("span", "ripple");
        rp.style.cssText = "width:" + size + "px;height:" + size + "px;left:" + (e.clientX - r.left - size / 2) + "px;top:" + (e.clientY - r.top - size / 2) + "px";
        b.appendChild(rp); setTimeout(() => rp.remove(), 600);
    });

    return { api, el, $, user, token, saveSession, signOut, replaceToken, origin, download, guard, home, toast, openModal, closeModal, button, field, input, copy, showCredentials, ago, statusBanner, statePill, checklist, header };
})();
