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

        startPreview(reduced);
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
