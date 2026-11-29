// MIRSA - public weekly summary page. Opened from a share link (report.html?t=...). No sign-in; the link is the key.
"use strict";
(function () {
    const root = document.getElementById("report-root");
    const token = new URLSearchParams(location.search).get("t") || "";
    const base = location.protocol.startsWith("http") ? "" : "http://localhost:8000";
    const el = MIRSA.el;
    function problem(text) { root.replaceChildren(el("p", "empty", text)); }
    if (!token) { problem("This link is incomplete."); return; }

    fetch(base + "/api/v1/public/report/" + encodeURIComponent(token)).then(async (response) => {
        if (!response.ok) { problem("This link is not valid any more. Ask the person who shared it for a new one."); return; }
        const data = await response.json();
        document.title = data.company + " - weekly security summary | MIRSA Cyber";
        FEAT.renderReport(root, data);
        root.appendChild(compliance());
        root.appendChild(el("p", "sim-note", "Prepared by MIRSA Cyber. Generated " + new Date(data.generated).toLocaleString() + ". This page shows counts and status only - no addresses, names or message contents."));
    }).catch(() => problem("The report could not be loaded. Try again in a moment."));

    // Evidence MIRSA monitoring can contribute to common security programmes. This is a map, not a certification.
    function compliance() {
        const panel = el("section", "panel");
        panel.append(el("h2", "", "How this monitoring supports your security programme"),
            el("p", "hint", "A map of what continuous monitoring can contribute as evidence. It is not a certificate, an audit or a legal opinion."));
        const rows = [
            ["Detect and log security events", "ISO/IEC 27001 Annex A (logging and monitoring), Bahrain PDPL security safeguards"],
            ["Respond to and record incidents", "ISO/IEC 27001 Annex A (incident management), Bahrain PDPL breach readiness"],
            ["Control and review access", "ISO/IEC 27001 Annex A (access control), sign-in monitoring and account lock-out records"],
            ["Show regular management reporting", "ISO/IEC 27001 clause 9 (performance evaluation) - this weekly summary"]
        ];
        const ul = el("ul", "list");
        rows.forEach(([what, map]) => { const li = el("li"); const d = el("div"); d.append(el("span", "", what), el("small", "", map)); li.appendChild(d); ul.appendChild(li); });
        panel.appendChild(ul);
        return panel;
    }
})();
