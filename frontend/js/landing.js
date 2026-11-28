// =====================================================
// MIRSA - Website script (v1.8)
// Scroll reveal, header state, count-up figures, mobile menu,
// the animated product preview (simulated), and page-exit transition.
// =====================================================
"use strict";

(function () {
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    document.documentElement.classList.add("js");
    const $ = (s, r = document) => r.querySelector(s);
    const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

    function init() {
        // Header gets a blurred background after scrolling
        const header = $("#site-header");
        const onScroll = () => header.classList.toggle("scrolled", window.scrollY > 24);
        onScroll();
        window.addEventListener("scroll", onScroll, { passive: true });

        // Mobile menu
        const menuBtn = $("#menu-btn"), nav = $("#site-nav");
        const setMenu = (open) => { nav.classList.toggle("open", open); menuBtn.setAttribute("aria-expanded", String(open)); };
        menuBtn.addEventListener("click", () => setMenu(menuBtn.getAttribute("aria-expanded") !== "true"));
        nav.addEventListener("click", (e) => { if (e.target.closest("a")) setMenu(false); });
        document.addEventListener("keydown", (e) => { if (e.key === "Escape") setMenu(false); });

        // Reveal on scroll, with a small stagger between siblings
        const items = $$(".reveal");
        items.forEach((el) => {
            const siblings = el.parentElement ? $$(":scope > .reveal", el.parentElement) : [];
            el.style.setProperty("--d", Math.max(siblings.indexOf(el), 0) * 0.08 + "s");
        });
        if (reduced || !("IntersectionObserver" in window)) items.forEach((el) => el.classList.add("in"));
        else {
            const io = new IntersectionObserver((entries) => entries.forEach((entry) => {
                if (entry.isIntersecting) { entry.target.classList.add("in"); io.unobserve(entry.target); }
            }), { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
            items.forEach((el) => io.observe(el));
        }

        // Highlight the nav link of the section in view
        const links = $$(".site-nav a");
        if ("IntersectionObserver" in window) {
            const spy = new IntersectionObserver((entries) => entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                links.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === "#" + entry.target.id));
            }), { rootMargin: "-45% 0px -50% 0px" });
            $$("main section[id]").forEach((s) => spy.observe(s));
        }

        // Count-up figures
        const counters = $$("[data-count]");
        const run = (el) => {
            const target = Number(el.dataset.count), suffix = el.dataset.suffix || "";
            if (reduced) { el.textContent = target + suffix; return; }
            const start = performance.now(), duration = 1200;
            const tick = (now) => {
                const t = Math.min((now - start) / duration, 1);
                el.textContent = Math.round(target * (1 - Math.pow(1 - t, 3))) + suffix;
                if (t < 1) requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
        };
        if ("IntersectionObserver" in window) {
            const co = new IntersectionObserver((entries) => entries.forEach((e) => { if (e.isIntersecting) { run(e.target); co.unobserve(e.target); } }), { threshold: 0.6 });
            counters.forEach((c) => co.observe(c));
        } else counters.forEach(run);

        // Button ripple
        document.addEventListener("pointerdown", (event) => {
            const button = event.target.closest(".btn");
            if (!button || reduced) return;
            const box = button.getBoundingClientRect(), size = Math.max(box.width, box.height) * 1.6;
            const ripple = document.createElement("span");
            ripple.className = "ripple";
            ripple.style.cssText = "width:" + size + "px;height:" + size + "px;left:" + (event.clientX - box.left - size / 2) + "px;top:" + (event.clientY - box.top - size / 2) + "px";
            button.appendChild(ripple);
            setTimeout(() => ripple.remove(), 650);
        });

        // Fade the page out before opening the dashboard, when the browser has no cross-page transitions
        $$("[data-app-link]").forEach((link) => link.addEventListener("click", (event) => {
            if (reduced || !document.documentElement.classList.contains("vt-fallback")) return;
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
            event.preventDefault();
            document.body.classList.add("leaving");
            setTimeout(() => { location.href = link.href; }, 240);
        }));
        window.addEventListener("pageshow", () => document.body.classList.remove("leaving"));

        scrollEffects();
        signedInLinks();
        startPreview(reduced);
    }

    // ----- If the visitor is already signed in, "Sign in" becomes a shortcut to their workspace -----
    function signedInLinks() {
        let user = null, token = null;
        try { user = JSON.parse(localStorage.getItem("mirsa.user") || "null"); token = localStorage.getItem("mirsa.token"); } catch (e) { return; }
        if (!user || !token) return;
        const dest = user.role === "owner" ? "console.html" : user.role === "client" ? "portal.html" : "app.html";
        const label = user.role === "owner" ? "Open console" : "My workspace";
        document.querySelectorAll('a[href="login.html"]').forEach((a) => { a.href = dest; a.textContent = label; });
    }

    // ----- Scroll effects: colour drift, progress bar, card spotlight, mobile action bar -----
    function scrollEffects() {
        const root = document.documentElement, cta = $("#mobile-cta");
        const bar = $("#progress");
        // colour stops the background moves through as you scroll (indigo, sky, violet, indigo)
        const stops = [[0, [99, 102, 241], [56, 189, 248], [192, 132, 252]], [0.35, [56, 150, 248], [129, 140, 248], [99, 102, 241]],
            [0.7, [168, 110, 250], [99, 102, 241], [56, 189, 248]], [1, [79, 70, 229], [192, 132, 252], [56, 189, 248]]];
        const mix = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t)).join(", ");
        let target = 0, shown = 0, ticking = false;
        const frame = () => {
            shown += (target - shown) * (reduced ? 1 : 0.08);          // easing: the colours glide instead of jumping
            if (Math.abs(target - shown) < 0.0005) shown = target;
            let i = 0; while (i < stops.length - 2 && shown > stops[i + 1][0]) i++;
            const a = stops[i], b = stops[i + 1], t = Math.min(Math.max((shown - a[0]) / (b[0] - a[0]), 0), 1);
            root.style.setProperty("--p", shown.toFixed(4));
            root.style.setProperty("--c1", mix(a[1], b[1], t));
            root.style.setProperty("--c2", mix(a[2], b[2], t));
            root.style.setProperty("--c3", mix(a[3], b[3], t));
            if (shown !== target) requestAnimationFrame(frame); else ticking = false;
        };
        const onScroll = () => {
            const max = document.documentElement.scrollHeight - innerHeight;
            target = max > 0 ? Math.min(Math.max(scrollY / max, 0), 1) : 0;
            if (cta) cta.classList.toggle("show", scrollY > innerHeight * 0.7);
            if (!ticking) { ticking = true; requestAnimationFrame(frame); }
        };
        window.addEventListener("scroll", onScroll, { passive: true });
        window.addEventListener("resize", onScroll);
        onScroll();
        if (bar) bar.style.display = "block";

        // Light follows the pointer across cards
        if (!reduced) document.addEventListener("pointermove", (e) => {
            const card = e.target.closest && e.target.closest(".card, .trust, .step, .quote");
            if (!card) return;
            const r = card.getBoundingClientRect();
            card.style.setProperty("--mx", (e.clientX - r.left) + "px");
            card.style.setProperty("--my", (e.clientY - r.top) + "px");
        }, { passive: true });
    }

    // ----- Animated product preview. All values are made up for display. -----
    function startPreview(still) {
        const chart = $("#pv-chart"), feed = $("#pv-feed");
        if (!chart || !feed) return;
        const bars = Array.from({ length: 24 }, () => document.createElement("i"));
        bars.forEach((b) => chart.appendChild(b));
        let values = Array.from({ length: 24 }, (_, i) => 38 + 26 * Math.sin(i / 3.4) + Math.random() * 20);
        const paint = () => {
            const max = Math.max(...values);
            bars.forEach((bar, i) => {
                bar.style.height = Math.max(values[i] / max * 100, 6) + "%";
                bar.className = values[i] / max > 0.82 ? "pk" : values[i] / max > 0.6 ? "hi" : "";
            });
        };
        paint();

        const events = [["Failed login attempt", "medium"], ["Firewall activity", "medium"], ["System monitoring active", "low"], ["Suspicious connection", "high"], ["Unauthorized access attempt", "critical"], ["Administrative change", "high"]];
        const addEvent = () => {
            const [title, sev] = events[Math.floor(Math.random() * events.length)];
            const li = document.createElement("li");
            const text = document.createElement("span"); text.textContent = title;
            const badge = document.createElement("b"); badge.textContent = sev.toUpperCase(); badge.className = "sv-" + sev;
            li.append(text, badge);
            feed.prepend(li);
            while (feed.children.length > 3) feed.lastChild.remove();
            return sev;
        };
        for (let i = 0; i < 3; i++) addEvent();

        const status = $(".pv-status"), ring = $("#pv-ring"), pct = $("#pv-pct"), head = $("#pv-head"), sub = $("#pv-sub");
        let score = 100;
        const setScore = (s) => {
            score = s;
            pct.textContent = s + "%";
            ring.style.strokeDashoffset = 263.9 * (1 - s / 100);
            status.classList.toggle("warn", s < 100);
            head.textContent = s === 100 ? "All systems at 100%" : "Attention needed - " + s + "%";
            sub.textContent = s === 100 ? "Monitoring live, no open alerts" : "1 alert waiting for review";
        };
        if (still) return;
        setInterval(() => {
            const sev = addEvent();
            values.shift(); values.push(values[values.length - 1] + (Math.random() - 0.5) * 22);
            values = values.map((v) => Math.max(14, Math.min(v, 100)));
            paint();
            if (sev === "critical" || sev === "high") setScore(sev === "critical" ? 88 : 94);
            else if (score < 100 && Math.random() < 0.4) setScore(100);
        }, 2600);
    }

    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
    else init();
})();
