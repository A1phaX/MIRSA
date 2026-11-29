// =====================================================
// MIRSA - shared interface layer (v1.12)
//  * theme switch (dark / light with an ambient purple background)
//  * language switch: English, Arabic (right-to-left), Spanish, French
//  * quick-jump command palette (Ctrl/Cmd+K) and a mobile tab bar on the dashboard
// Translations live in i18n-data.js. Text that has no translation yet stays in English.
// =====================================================
"use strict";

(function () {
    const LANGS = [
        { code: "en", name: "English", short: "EN" },
        { code: "ar", name: "العربية", short: "AR" },
        { code: "es", name: "Español", short: "ES" },
        { code: "fr", name: "Français", short: "FR" }
    ];
    const root = document.documentElement;
    const store = {
        get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
        set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ }
        }
    };
    let lang = root.getAttribute("lang") || "en";
    let theme = root.getAttribute("data-theme") || "dark";

    // ---------- translation tables ----------
    const table = { ar: new Map(), es: new Map(), fr: new Map() };
    const patterns = [];
    const IDX = { ar: 1, es: 2, fr: 3 };
    const norm = (s) => s.replace(/\s+/g, " ").trim();
    (window.MIRSA_I18N_ROWS || []).forEach((row) => {
        const key = norm(row[0]);
        Object.keys(IDX).forEach((code) => { if (row[IDX[code]]) table[code].set(key, row[IDX[code]]); });
    });
    (window.MIRSA_I18N_PATTERNS || []).forEach((row) => {
        try { patterns.push({ re: new RegExp(row[0]), out: { ar: row[1], es: row[2], fr: row[3] } }); } catch (e) { /* bad pattern */ }
    });

    // Translate one English string (without the surrounding spaces). Returns null when there is no translation.
    function lookup(core, code) {
        const hit = table[code] && table[code].get(core);
        if (hit) return hit;
        for (let i = 0; i < patterns.length; i++) {
            const m = patterns[i].re.exec(core);
            if (m && patterns[i].out[code]) {
                return patterns[i].out[code].replace(/\$(\d)/g, (_, n) => {
                    const part = m[Number(n)] || "";
                    return table[code].get(part) || part;   // pieces can be translated words too (e.g. a severity)
                });
            }
        }
        return null;
    }

    function t(text) {
        if (lang === "en" || typeof text !== "string") return text;
        const core = norm(text);
        const out = core ? lookup(core, lang) : null;
        return out === null ? text : out;
    }

    // ---------- DOM translation ----------
    const textOrig = new WeakMap();   // text node -> { src, out }
    const attrOrig = new WeakMap();   // element -> { attr: { src, out } }
    const ATTRS = ["placeholder", "title", "aria-label", "alt"];
    const SKIP = { SCRIPT: 1, STYLE: 1, TEXTAREA: 1, CODE: 0, NOSCRIPT: 1 };

    function fit(src, code) {
        const lead = src.match(/^\s*/)[0], trail = src.match(/\s*$/)[0];
        const core = norm(src);
        if (!core) return src;
        const out = code === "en" ? null : lookup(core, code);
        return out === null ? src : lead + out + trail;
    }

    function doText(node) {
        const parent = node.parentNode;
        if (!parent || SKIP[parent.nodeName] || (parent.closest && parent.closest("[data-no-i18n]"))) return;
        let rec = textOrig.get(node);
        const cur = node.nodeValue;
        if (!rec || cur !== rec.out) rec = { src: cur, out: cur };   // new text from the app: treat as English source
        const out = fit(rec.src, lang);
        rec.out = out;
        textOrig.set(node, rec);
        if (out !== cur) node.nodeValue = out;
    }

    function doAttrs(el) {
        if (el.closest && el.closest("[data-no-i18n]")) return;
        let rec = attrOrig.get(el);
        ATTRS.forEach((a) => {
            if (!el.hasAttribute || !el.hasAttribute(a)) return;
            const cur = el.getAttribute(a);
            rec = rec || {};
            if (!rec[a] || cur !== rec[a].out) rec[a] = { src: cur, out: cur };
            const out = fit(rec[a].src, lang);
            rec[a].out = out;
            if (out !== cur) el.setAttribute(a, out);
        });
        if (rec) attrOrig.set(el, rec);
    }

    function walk(node) {
        if (node.nodeType === 3) { doText(node); return; }
        if (node.nodeType !== 1) return;
        if (SKIP[node.nodeName]) return;
        doAttrs(node);
        for (let c = node.firstChild; c; c = c.nextSibling) walk(c);
    }

    let queued = new Set(), scheduled = false;
    function flush() {
        scheduled = false;
        const batch = queued; queued = new Set();
        observer.disconnect();
        batch.forEach((n) => { if (n.isConnected !== false) walk(n); });
        observe();
    }
    function enqueue(n) { queued.add(n); if (!scheduled) { scheduled = true; requestAnimationFrame(flush); } }

    const observer = new MutationObserver((records) => {
        records.forEach((r) => {
            if (r.type === "childList") r.addedNodes.forEach((n) => enqueue(n));
            else if (r.type === "characterData") enqueue(r.target);
            else if (r.type === "attributes") enqueue(r.target);
        });
    });
    function observe() {
        observer.observe(root, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
    }

    function applyAll() {
        observer.disconnect();
        walk(root);
        observe();
    }

    // ---------- language + theme ----------
    function setLang(code) {
        if (!LANGS.some((l) => l.code === code)) return;
        lang = code;
        store.set("mirsa.lang", code);
        root.setAttribute("lang", code);
        root.setAttribute("dir", code === "ar" ? "rtl" : "ltr");
        if (code === "ar") loadArabicFont();
        applyAll();
        updateControls();
        document.dispatchEvent(new CustomEvent("mirsa:lang", { detail: code }));
    }

    function setTheme(name) {
        theme = name === "light" ? "light" : "dark";
        store.set("mirsa.theme", theme);
        root.setAttribute("data-theme", theme);
        const meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.setAttribute("content", theme === "light" ? "#F3EFFF" : "#030308");
        updateControls();
        document.dispatchEvent(new CustomEvent("mirsa:theme", { detail: theme }));
    }

    let fontLoaded = false;
    function loadArabicFont() {
        if (fontLoaded) return;
        fontLoaded = true;
        const link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = "https://fonts.googleapis.com/css2?family=Noto+Sans+Arabic:wght@400;500;600;700&display=swap";
        document.head.appendChild(link);
    }

    // ---------- controls ----------
    const SVG = {
        globe: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18"/></svg>',
        moon: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/></svg>',
        sun: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
    };
    let box = null, langBtn = null, themeBtn = null, menu = null;

    function buildControls() {
        box = document.createElement("div");
        box.className = "ui-controls";
        box.setAttribute("data-no-i18n", "");

        langBtn = document.createElement("button");
        langBtn.type = "button";
        langBtn.setAttribute("aria-haspopup", "true");
        langBtn.setAttribute("aria-expanded", "false");
        langBtn.addEventListener("click", (e) => { e.stopPropagation(); toggleMenu(); });

        themeBtn = document.createElement("button");
        themeBtn.type = "button";
        themeBtn.addEventListener("click", () => setTheme(theme === "light" ? "dark" : "light"));

        box.append(langBtn, themeBtn);
        updateControls();
    }

    function updateControls() {
        if (!box) return;
        const cur = LANGS.find((l) => l.code === lang) || LANGS[0];
        langBtn.innerHTML = SVG.globe + '<span class="lang-name">' + cur.short + "</span>";
        langBtn.setAttribute("aria-label", "Language: " + cur.name);
        langBtn.title = "Language";
        themeBtn.innerHTML = theme === "light" ? SVG.moon : SVG.sun;
        const label = theme === "light" ? "Switch to dark mode" : "Switch to light mode";
        themeBtn.setAttribute("aria-label", label);
        themeBtn.title = label;
        if (menu) closeMenu();
    }

    function toggleMenu() { if (menu) closeMenu(); else openMenu(); }
    function openMenu() {
        menu = document.createElement("div");
        menu.className = "ui-menu";
        menu.setAttribute("role", "menu");
        LANGS.forEach((l) => {
            const b = document.createElement("button");
            b.type = "button";
            b.setAttribute("role", "menuitemradio");
            b.setAttribute("aria-checked", String(l.code === lang));
            b.lang = l.code;
            const name = document.createElement("span");
            name.textContent = l.name;
            b.appendChild(name);
            b.addEventListener("click", () => { setLang(l.code); closeMenu(); });
            menu.appendChild(b);
        });
        box.appendChild(menu);
        langBtn.setAttribute("aria-expanded", "true");
        const first = menu.querySelector("button");
        if (first) first.focus();
    }
    function closeMenu() {
        if (menu) { menu.remove(); menu = null; }
        if (langBtn) langBtn.setAttribute("aria-expanded", "false");
    }
    document.addEventListener("click", (e) => { if (menu && box && !box.contains(e.target)) closeMenu(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && menu) { closeMenu(); langBtn.focus(); } });

    // Put the controls in the most natural place on each page.
    function mount() {
        if (!box) buildControls();
        if (box.isConnected) return true;
        const spots = [
            [".topbar-actions", "prepend"],
            [".header-actions", "prepend"],
            [".topbar .spacer", "after"],
            [".auth-card", "append"]
        ];
        for (let i = 0; i < spots.length; i++) {
            const el = document.querySelector(spots[i][0]);
            if (!el) continue;
            if (spots[i][1] === "prepend") el.prepend(box);
            else if (spots[i][1] === "after") el.after(box);
            else el.appendChild(box);
            return true;
        }
        return false;
    }

    // ---------- command palette (dashboard) ----------
    let palette = null;
    function paletteItems() {
        const items = [];
        document.querySelectorAll(".nav-item[data-view]").forEach((a) => {
            const label = a.firstChild && a.firstChild.nodeType === 3 ? a.firstChild.nodeValue.trim() : a.textContent.trim();
            items.push({ label: label.replace(/\d+$/, "").trim(), hint: "Go to", run: () => { location.hash = a.getAttribute("href"); } });
        });
        const refresh = document.getElementById("refresh-btn");
        if (refresh) items.push({ label: "Refresh data", hint: "Action", run: () => refresh.click() });
        items.push({ label: theme === "light" ? "Switch to dark mode" : "Switch to light mode", hint: "Action", run: () => setTheme(theme === "light" ? "dark" : "light") });
        LANGS.forEach((l) => items.push({ label: "Language: " + l.name, hint: "Action", run: () => setLang(l.code) }));
        items.push({ label: "Open the website", hint: "Go to", run: () => { location.href = "index.html"; } });
        return items;
    }
    function openPalette() {
        if (palette) return;
        const wrap = document.createElement("div");
        wrap.className = "cmdk-wrap";
        const dlg = document.createElement("div");
        dlg.className = "cmdk";
        dlg.setAttribute("role", "dialog");
        dlg.setAttribute("aria-label", t("Quick jump"));
        const input = document.createElement("input");
        input.type = "text";
        input.placeholder = t("Jump to a page or run an action...");
        input.setAttribute("aria-label", t("Quick jump"));
        const list = document.createElement("ul");
        const foot = document.createElement("div");
        foot.className = "cmdk-foot";
        foot.textContent = t("Enter to open") + " · " + t("Esc to close");
        dlg.append(input, list, foot);
        wrap.appendChild(dlg);
        document.body.appendChild(wrap);
        palette = wrap;
        const all = paletteItems();
        let shown = [], sel = 0;
        function draw() {
            const q = input.value.trim().toLowerCase();
            shown = all.filter((i) => !q || i.label.toLowerCase().includes(q) || t(i.label).toLowerCase().includes(q));
            sel = Math.min(sel, Math.max(shown.length - 1, 0));
            list.replaceChildren();
            if (!shown.length) { const p = document.createElement("li"); p.className = "cmdk-empty"; p.textContent = t("Nothing matches that."); list.appendChild(p); return; }
            shown.forEach((item, i) => {
                const li = document.createElement("li");
                const b = document.createElement("button");
                b.type = "button";
                b.setAttribute("aria-selected", String(i === sel));
                const a = document.createElement("span"); a.textContent = t(item.label);
                const h = document.createElement("small"); h.textContent = t(item.hint);
                b.append(a, h);
                b.addEventListener("click", () => run(item));
                li.appendChild(b);
                list.appendChild(li);
            });
        }
        function run(item) { closePalette(); item.run(); }
        input.addEventListener("input", () => { sel = 0; draw(); });
        input.addEventListener("keydown", (e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(sel + 1, shown.length - 1); draw(); }
            else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(sel - 1, 0); draw(); }
            else if (e.key === "Enter" && shown[sel]) { e.preventDefault(); run(shown[sel]); }
            else if (e.key === "Escape") { e.preventDefault(); closePalette(); }
        });
        wrap.addEventListener("mousedown", (e) => { if (e.target === wrap) closePalette(); });
        draw();
        input.focus();
    }
    function closePalette() { if (palette) { palette.remove(); palette = null; } }
    document.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && document.querySelector(".nav-item[data-view]")) {
            e.preventDefault();
            if (palette) closePalette(); else openPalette();
        }
    });

    // ---------- mobile tab bar (dashboard) ----------
    function buildTabbar() {
        if (!document.getElementById("sidebar") || document.getElementById("tabbar")) return;
        const bar = document.createElement("nav");
        bar.className = "tabbar";
        bar.id = "tabbar";
        bar.setAttribute("aria-label", "Main");
        const tabs = [
            ["#overview", "Overview", '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>'],
            ["#events", "Security Events", '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>'],
            ["#alerts", "Alerts", '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></svg>'],
            ["#incidents", "Incidents", '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16v14H4z"/><path d="M8 9h8M8 13h5"/></svg>']
        ];
        tabs.forEach(([href, label, icon]) => {
            const a = document.createElement("a");
            a.href = href;
            a.innerHTML = icon + "<span></span>";
            a.querySelector("span").textContent = label;
            bar.appendChild(a);
        });
        const more = document.createElement("button");
        more.type = "button";
        more.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg><span></span>';
        more.querySelector("span").textContent = "Menu";
        more.addEventListener("click", () => { const toggle = document.getElementById("menu-toggle"); if (toggle) toggle.click(); });
        bar.appendChild(more);
        document.body.appendChild(bar);
        document.body.classList.add("has-tabbar");
        const mark = () => bar.querySelectorAll("a").forEach((a) => { if (a.getAttribute("href") === (location.hash || "#overview")) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
        window.addEventListener("hashchange", mark);
        mark();
    }

    // ---------- start ----------
    function start() {
        if (lang === "ar") loadArabicFont();
        if (!mount()) {   // pages that build their header later (console, portal)
            setTimeout(() => { if (box && !box.isConnected) { box.classList.add("floating"); document.body.appendChild(box); } }, 4000);
        }
        // console and portal rebuild their header from time to time; put the controls back when that happens
        new MutationObserver(() => { if (box && !box.isConnected && !box.classList.contains("floating")) mount(); }).observe(document.body, { childList: true, subtree: true });
        buildTabbar();
        applyAll();
    }

    window.UI = { t, setLang, setTheme, get lang() { return lang; }, get theme() { return theme; }, langs: LANGS, translate: applyAll };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
    else start();
})();
