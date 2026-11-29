"""Plain-language help for every alert: what happened, why it matters, what to do next.
The texts live in guidance.json (English, Arabic, Spanish, French). The same file is served to the
dashboard at /api/v1/guidance, so the screen, the emails and the reports always say the same thing."""
import json
from pathlib import Path

_DATA = json.loads((Path(__file__).parent / "guidance.json").read_text(encoding="utf-8"))
LANGS = ("en", "ar", "es", "fr")


def kind_for(title: str, category: str = "") -> str:
    text = (title + " " + category).lower()
    for name, entry in _DATA["kinds"].items():
        if any(word in text for word in entry["match"]):
            return name
    return "generic"


def guidance(title: str, severity: str, category: str = "", lang: str = "en") -> dict:
    lang = lang if lang in LANGS else "en"
    kind = kind_for(title, category)
    entry = _DATA["kinds"][kind]
    return {"kind": kind, "title": entry["title"][lang], "what": entry["what"][lang], "why": entry["why"][lang],
            "steps": entry["steps"][lang], "urgency": _DATA["severity"].get(severity, _DATA["severity"]["Medium"])[lang]}


def everything() -> dict:
    return _DATA
