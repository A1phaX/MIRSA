// =====================================================
// MIRSA - live response sync (v1.12)
// In live mode the cases, playbook steps, containment lists and detection rules live on the SERVER.
// dashboard.js keeps drawing them from `state`; this file (1) loads them from the API into `state`
// and (2) writes every change back. In the simulated demo none of this runs.
// Loaded after live.js. Function declarations in dashboard.js are global, so wrapping them here works.
// =====================================================
"use strict";

const LR = { hydrating: false, rulesSnap: new Map(), sig: "", ready: false };

const lrLive = () => typeof state !== "undefined" && state.mode === "live";
async function lrCall(path, method, body) {
    try { return await liveFetch(path, { method: method || "GET", body: body }); }
    catch (error) {
        if (error.expired) { liveHandleError(error); return null; }
        showToast("Not saved: " + error.message);
        lrHydrate(true).catch(() => {});
        return null;
    }
}

// ----- mapping -----
function lrMapIncident(row) {
    const alerts = (row.alerts || []).map((a) => state.alerts.find((x) => x.id === a.id) || liveMapAlert(a));
    const incident = {
        id: row.id, serverId: row.id, title: row.title, source: row.source, severity: row.severity, status: row.status,
        assignee: row.assignee || "Unassigned", alerts: alerts, seenEvents: new Set(), created: new Date(row.created),
        timeline: (row.timeline || []).map((t) => ({ kind: t.kind, text: t.text, time: new Date(t.ts) })),
        playbook: (row.playbook || []).map((s) => ({ id: "s" + s.id, serverId: s.id, kind: s.kind, value: s.value, label: s.label, done: !!s.done, doneAt: s.done_at ? new Date(s.done_at) : null })),
        resolution: row.status === "Resolved" ? { outcome: row.outcome, notes: row.notes || "", time: new Date(row.resolved_at || row.created), by: row.resolved_by || "Administrator" } : null,
        synced: true
    };
    alerts.forEach((a) => { a.incidentId = incident.id; });
    return incident;
}

function lrMapRule(row) {
    return { id: row.id, name: row.name, eventTitle: row.event_title, threshold: row.threshold, windowSec: row.window_sec, group: row.group_by,
             severity: row.severity, enabled: !!row.enabled, builtin: !!row.builtin, triggered: row.triggered || 0 };
}

function lrMapControls(data) {
    const list = (type) => (data[type] || []).map((r) => ({ key: r.key, time: new Date(r.ts), incidentId: r.incident_id || null }));
    return { ips: list("block-ip"), hosts: list("isolate-host"), accounts: list("disable-account") };
}

// ----- loading -----
async function lrHydrate(force) {
    if (!lrLive()) return;
    LR.hydrating = true;
    try {
        const [rules, containment, incidents] = await Promise.all([liveFetch("/rules"), liveFetch("/containment"), liveFetch("/incidents")]);
        const detail = await Promise.all(incidents.slice(0, 40).map((i) => liveFetch("/incidents/" + i.id).catch(() => null)));
        const sig = JSON.stringify([rules, containment, detail.map((d) => d && [d.id, d.status, d.assignee, d.timeline.length, d.playbook.map((s) => s.done)])]);
        if (!force && sig === LR.sig) return;
        LR.sig = sig;
        state.rules = rules.map(lrMapRule);
        LR.rulesSnap = new Map(state.rules.map((r) => [r.id, r.enabled]));
        state.containment = lrMapControls(containment);
        const selected = state.selectedIncident;
        state.incidents = detail.filter(Boolean).map(lrMapIncident);
        state.selectedIncident = state.incidents.some((i) => i.id === selected) ? selected : (state.incidents[0] ? state.incidents[0].id : null);
        // isolated hosts show as Isolated in the asset list
        state.containment.hosts.forEach((e) => { const a = findAsset(e.key); if (a && a.status !== "Isolated") { a.previousStatus = a.status; a.status = "Isolated"; } });
        renderAll();
        if (typeof renderRules === "function") renderRules();
        if (typeof renderContainment === "function") renderContainment();
        if (typeof renderIncidentList === "function") renderIncidentList();
        if (typeof renderIncidentDetail === "function" && !document.activeElement.matches("#incident-note, input, select, textarea")) renderIncidentDetail(true);
    } finally { LR.hydrating = false; }
}

// ----- write-through wrappers -----
function lrInstall() {
    if (LR.ready) return;
    LR.ready = true;

    const origCreate = window.createIncident;
    window.createIncident = function (alert, customTitle) {
        const incident = origCreate(alert, customTitle);
        if (!lrLive()) return incident;
        incident.synced = false;
        const localId = incident.id;
        lrCall("/incidents", "POST", { alert_id: alert.id, title: customTitle || incident.title }).then(async (created) => {
            if (!created) { state.incidents = state.incidents.filter((i) => i !== incident); alert.incidentId = null; renderAll(); renderIncidentList(); return; }
            const full = await lrCall("/incidents/" + created.id);
            if (!full) return;
            const fresh = lrMapIncident(full);
            const index = state.incidents.indexOf(incident);
            if (index >= 0) state.incidents[index] = fresh;
            if (state.selectedIncident === localId) state.selectedIncident = fresh.id;
            renderAll(); renderIncidentList(); if (location.hash === "#incidents") renderIncidentDetail(true);
        });
        return incident;
    };

    const origAddTimeline = window.addTimeline;
    window.addTimeline = function (incident, kind, text, time) {
        origAddTimeline(incident, kind, text, time);
        if (!lrLive() || LR.hydrating || !incident.synced) return;
        if (kind === "note") lrCall("/incidents/" + incident.serverId + "/notes", "POST", { text: text.replace(/^Note: /, "").slice(0, 200) });
        else if (kind === "system" && /^Assigned to /.test(text)) lrCall("/incidents/" + incident.serverId, "PATCH", { assignee: text.replace("Assigned to ", "") });
        else if (kind === "system" && /^Status changed to |^Case reopened as /.test(text)) lrCall("/incidents/" + incident.serverId, "PATCH", { status: incident.status });
    };

    const origComplete = window.completePlaybookStep;
    window.completePlaybookStep = function (incident, step) {
        origComplete(incident, step);
        if (lrLive() && incident.synced && step.serverId) lrCall("/incidents/" + incident.serverId + "/steps/" + step.serverId + "/apply", "POST").then(() => lrHydrate(true));
    };

    const origToggle = window.toggleManualStep;
    window.toggleManualStep = function (incident, step) {
        origToggle(incident, step);
        if (lrLive() && incident.synced && step.serverId) lrCall("/incidents/" + incident.serverId + "/steps/" + step.serverId + (step.done ? "/apply" : "/undo"), "POST");
    };

    const origRemove = window.removeControl;
    window.removeControl = function (type, key) {
        origRemove(type, key);
        if (lrLive() && !LR.hydrating) lrCall("/containment/" + type + "/" + encodeURIComponent(key), "DELETE");
    };

    const origApply = window.applyControl;
    window.applyControl = function (type, key, incident) {
        const wasActive = isControlActive(type, key);
        origApply(type, key, incident);
        // a block typed in on the Containment page (steps from a case are applied through the case instead)
        if (lrLive() && !incident && type === "block-ip" && !wasActive) lrCall("/containment/block-ip", "POST", { ip: key });
    };

    const origResolve = window.resolveIncident;
    window.resolveIncident = function (incident, outcome, notes) {
        origResolve(incident, outcome, notes);
        if (lrLive() && incident.synced) lrCall("/incidents/" + incident.serverId, "PATCH", { status: "Resolved", outcome: outcome, notes: (notes || "").slice(0, 400) });
    };

    // rules: compare with what the server has after every save
    const origSave = window.saveRules;
    window.saveRules = function () {
        origSave();
        if (lrLive() && !LR.hydrating) lrSyncRules();
    };
}

async function lrSyncRules() {
    for (const rule of state.rules.slice()) {
        if (!LR.rulesSnap.has(rule.id)) {
            const made = await lrCall("/rules", "POST", { name: rule.name, event_title: rule.eventTitle, threshold: rule.threshold, window_sec: rule.windowSec, group_by: rule.group, severity: rule.severity, enabled: rule.enabled });
            if (made) { rule.id = made.id; LR.rulesSnap.set(rule.id, rule.enabled); }
        } else if (LR.rulesSnap.get(rule.id) !== rule.enabled) {
            if (await lrCall("/rules/" + rule.id, "PATCH", { enabled: rule.enabled })) LR.rulesSnap.set(rule.id, rule.enabled);
        }
    }
    const wanted = new Set(state.rules.map((r) => r.id));   // after the loop: new rules now carry their server ids
    for (const id of Array.from(LR.rulesSnap.keys())) {
        if (!wanted.has(id)) { if (await lrCall("/rules/" + id, "DELETE")) LR.rulesSnap.delete(id); }
    }
}

// ----- plain-English incident report from the server -----
async function lrServerReport(incident) {
    const response = await fetch(LIVE.api + "/api/v1/incidents/" + incident.serverId + "/report", { headers: { Authorization: "Bearer " + liveToken() } });
    if (!response.ok) throw new Error("Report failed (" + response.status + ").");
    return response.text();
}

function lrStart() {
    if (!lrLive()) return false;
    lrInstall();
    lrHydrate(true).catch((e) => console.warn("MIRSA response sync failed:", e));
    // follow other people's changes
    setInterval(() => { if (lrLive() && !document.hidden) lrHydrate(false).catch(() => {}); }, 20000);
    return true;
}
window.lrStart = lrStart;
