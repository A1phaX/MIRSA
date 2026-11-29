// MIRSA - landing page contact form and footer version (no inline script, so it works with the strict CSP)
"use strict";
(function () {
    const base = location.protocol.startsWith("http") ? "" : "http://localhost:8000";
    const form = document.getElementById("contact-form"), msg = document.getElementById("contact-msg");
    const t = (s) => (window.UI ? window.UI.t(s) : s);
    fetch(base + "/api/v1/site").then((r) => r.json()).then((site) => {
        const v = document.getElementById("site-version"); if (v && site.version) v.textContent = "v" + site.version + (site.commit && site.commit !== "unknown" ? " (" + site.commit + ")" : "");
        const d = document.getElementById("contact-direct");
        if (d && site.contact_email) { d.hidden = false; d.textContent = ""; const a = document.createElement("a"); a.href = "mailto:" + site.contact_email; a.textContent = site.contact_email; d.append(document.createTextNode(t("Or write to us: ")), a); }
    }).catch(() => {});
    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const data = Object.fromEntries(new FormData(form).entries());
        msg.className = "form-msg";
        if (!data.name.trim() || !/^\S+@\S+\.\S+$/.test(data.email)) { msg.textContent = t("Please enter your name and a valid email."); msg.classList.add("err"); return; }
        const button = form.querySelector("button"); button.disabled = true;
        try {
            const response = await fetch(base + "/api/v1/public/contact", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
            if (!response.ok) throw new Error(response.status === 429 ? t("Too many messages. Please try again later.") : t("Could not send. Please try again."));
            form.reset(); msg.textContent = t("Thank you. We will reply by email."); msg.classList.add("ok");
        } catch (e) { msg.textContent = e.message; msg.classList.add("err"); }
        button.disabled = false;
    });
})();
