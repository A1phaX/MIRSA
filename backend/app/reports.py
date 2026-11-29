"""The plain-language report for a client: one page a manager can read in a minute.
No IP addresses or personal details, so it is safe to share by link or email."""
from datetime import datetime, timedelta, timezone

from .db import Conn, iso, now, rows
from .guidance import guidance
from .tenancy import company_status

SEV = ("Critical", "High", "Medium", "Low")


def build(conn: Conn, company_id: int, days: int = 7) -> dict:
    company = conn.execute("SELECT name FROM companies WHERE id = ?", (company_id,)).fetchone()
    end = datetime.now(timezone.utc)
    start, prev_start = end - timedelta(days=days), end - timedelta(days=days * 2)
    s, p = iso(start), iso(prev_start)

    def scalar(sql, *args):
        return conn.execute(sql, args).fetchone()[0]

    ev_now = scalar("SELECT COUNT(*) FROM events WHERE company_id = ? AND ts >= ?", company_id, s)
    ev_prev = scalar("SELECT COUNT(*) FROM events WHERE company_id = ? AND ts >= ? AND ts < ?", company_id, p, s)
    change = None if ev_prev == 0 else round((ev_now - ev_prev) / ev_prev * 100)
    by_sev = {r["severity"]: r["n"] for r in conn.execute("SELECT severity, COUNT(*) n FROM events WHERE company_id = ? AND ts >= ? GROUP BY severity", (company_id, s))}
    al_by = {r["severity"]: r["n"] for r in conn.execute("SELECT severity, COUNT(*) n FROM alerts WHERE company_id = ? AND ts >= ? GROUP BY severity", (company_id, s))}
    open_rows = rows(conn.execute("SELECT title, severity, category FROM alerts WHERE company_id = ? AND status != 'Resolved' ORDER BY id DESC LIMIT 200", (company_id,)))
    status = company_status(conn, company_id)
    attention = []
    for sev in ("Critical", "High"):
        n = sum(1 for a in open_rows if a["severity"] == sev)
        if n:
            attention.append({"key": sev.lower() + "_open", "n": n})
    if status["assets"]["Offline"] + status["assets"]["Degraded"]:
        attention.append({"key": "assets_unhealthy", "n": status["assets"]["Offline"] + status["assets"]["Degraded"]})
    if status["agents_total"] and status["agents_live"] < status["agents_total"]:
        attention.append({"key": "agents_silent", "n": status["agents_total"] - status["agents_live"]})
    if status["state"] == "pending":
        attention.append({"key": "not_connected", "n": 1})
    seen, top = set(), []
    for a in open_rows:   # one plain-language action per kind of alert, most urgent first
        g = guidance(a["title"], a["severity"], a["category"] or "")
        if g["kind"] in seen:
            continue
        seen.add(g["kind"])
        top.append({"title": a["title"], "severity": a["severity"], "kind": g["kind"]})
        if len(top) == 3:
            break
    return {
        "company": company["name"] if company else "MIRSA",
        "period_days": days, "generated": now(),
        "status": {k: status.get(k) for k in ("score", "state", "headline", "detail", "parts")},
        "events": {"total": ev_now, "previous": ev_prev, "change_pct": change, "by_severity": {k: by_sev.get(k, 0) for k in SEV}},
        "alerts": {"raised": sum(al_by.values()), "by_severity": {k: al_by.get(k, 0) for k in SEV},
                   "resolved": scalar("SELECT COUNT(*) FROM alerts WHERE company_id = ? AND resolved_at >= ?", company_id, s),
                   "open": len(open_rows)},
        "assets": {"total": status["assets_total"], **{k.lower(): v for k, v in status["assets"].items()}},
        "agents": {"total": status["agents_total"], "live": status["agents_live"]},
        "attention": attention, "next_actions": top,
        "top_events": rows(conn.execute("SELECT original_title AS title, COUNT(*) AS count FROM events WHERE company_id = ? AND ts >= ? GROUP BY original_title ORDER BY count DESC LIMIT 5", (company_id, s))),
    }


T = {
    "en": {"title": "Weekly security summary", "status": "Status", "events": "Events seen", "alerts": "Alerts raised", "resolved": "Alerts resolved",
           "open": "Still open", "attention": "Needs attention", "none": "Nothing needs attention.", "next": "What to do next", "foot": "Sent by MIRSA Cyber.",
           "critical_open": "{n} critical alert(s) waiting", "high_open": "{n} high-priority alert(s) waiting",
           "assets_unhealthy": "{n} system(s) degraded or offline", "agents_silent": "{n} monitor(s) not reporting", "not_connected": "No monitor connected yet",
           "up": "up {n}% on last week", "down": "down {n}% on last week", "flat": "about the same as last week", "days": "last {n} days"},
    "ar": {"title": "الملخص الأمني الأسبوعي", "status": "الحالة", "events": "الأحداث المرصودة", "alerts": "التنبيهات الصادرة", "resolved": "التنبيهات المعالجة",
           "open": "ما زالت مفتوحة", "attention": "يحتاج إلى اهتمام", "none": "لا شيء يحتاج إلى اهتمام.", "next": "ماذا تفعل الآن", "foot": "أُرسل من MIRSA Cyber.",
           "critical_open": "{n} تنبيه حرج بانتظار المعالجة", "high_open": "{n} تنبيه عالي الأولوية بانتظار المعالجة",
           "assets_unhealthy": "{n} نظام متدهور أو متوقف", "agents_silent": "{n} من أجهزة المراقبة لا ترسل بيانات", "not_connected": "لم يتصل أي جهاز مراقبة بعد",
           "up": "أعلى بنسبة {n}% من الأسبوع الماضي", "down": "أقل بنسبة {n}% من الأسبوع الماضي", "flat": "مماثل تقريبًا للأسبوع الماضي", "days": "آخر {n} أيام"},
    "es": {"title": "Resumen semanal de seguridad", "status": "Estado", "events": "Eventos vistos", "alerts": "Alertas generadas", "resolved": "Alertas resueltas",
           "open": "Aún abiertas", "attention": "Requiere atención", "none": "Nada requiere atención.", "next": "Qué hacer ahora", "foot": "Enviado por MIRSA Cyber.",
           "critical_open": "{n} alerta(s) crítica(s) esperando", "high_open": "{n} alerta(s) de prioridad alta esperando",
           "assets_unhealthy": "{n} sistema(s) degradado(s) o caído(s)", "agents_silent": "{n} monitor(es) sin reportar", "not_connected": "Aún no hay ningún monitor conectado",
           "up": "{n}% más que la semana pasada", "down": "{n}% menos que la semana pasada", "flat": "similar a la semana pasada", "days": "últimos {n} días"},
    "fr": {"title": "Résumé hebdomadaire de sécurité", "status": "État", "events": "Événements observés", "alerts": "Alertes émises", "resolved": "Alertes résolues",
           "open": "Encore ouvertes", "attention": "À surveiller", "none": "Rien ne demande d'attention.", "next": "Que faire maintenant", "foot": "Envoyé par MIRSA Cyber.",
           "critical_open": "{n} alerte(s) critique(s) en attente", "high_open": "{n} alerte(s) prioritaire(s) en attente",
           "assets_unhealthy": "{n} système(s) dégradé(s) ou hors ligne", "agents_silent": "{n} moniteur(s) ne répond(ent) pas", "not_connected": "Aucun moniteur connecté pour l'instant",
           "up": "en hausse de {n}% par rapport à la semaine dernière", "down": "en baisse de {n}% par rapport à la semaine dernière", "flat": "à peu près comme la semaine dernière", "days": "{n} derniers jours"},
}


def render_text(report: dict, lang: str = "en", url: str = "") -> tuple[str, str]:
    """(subject, body) in plain text, in the reader's language."""
    t = T.get(lang, T["en"])
    st = report["status"]
    score = "-" if st["score"] is None else str(st["score"]) + "%"
    ch = report["events"]["change_pct"]
    trend = t["flat"] if ch is None or abs(ch) < 5 else (t["up"] if ch > 0 else t["down"]).format(n=abs(ch))
    lines = [t["title"] + " - " + report["company"] + " (" + t["days"].format(n=report["period_days"]) + ")", "",
             t["status"] + ": " + score,
             t["events"] + ": " + str(report["events"]["total"]) + " (" + trend + ")",
             t["alerts"] + ": " + str(report["alerts"]["raised"]) + " | " + t["resolved"] + ": " + str(report["alerts"]["resolved"]) + " | " + t["open"] + ": " + str(report["alerts"]["open"]), ""]
    lines.append(t["attention"] + ":")
    if report["attention"]:
        lines += ["- " + t[a["key"]].format(n=a["n"]) for a in report["attention"]]
    else:
        lines.append("- " + t["none"])
    if report["next_actions"]:
        lines += ["", t["next"] + ":"]
        for action in report["next_actions"]:
            g = guidance(action["title"], action["severity"], "", lang)
            lines.append("* " + g["title"] + " - " + g["steps"][0])
    if url:
        lines += ["", url]
    lines += ["", t["foot"]]
    return t["title"] + " - " + report["company"] + " - " + score, "\n".join(lines)
