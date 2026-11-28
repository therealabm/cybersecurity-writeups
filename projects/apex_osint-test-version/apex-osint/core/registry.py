"""Command registry — /help renders translations from i18n catalog."""
from core import i18n

HELP = []


def reg(cmds, desc_key, cat_key):
    if isinstance(cmds, str):
        cmds = [cmds]
    HELP.append({"cmds": cmds, "desc": desc_key, "cat": cat_key})


def help_text(lang: str = "en") -> str:
    cats = {}
    for e in HELP:
        cats.setdefault(e["cat"], []).append(e)
    out = [i18n.t(lang, "help_title")]
    for cat in cats:
        out.append(f"<b>—— {i18n.t(lang, 'cat_' + cat)} ——</b>")
        for e in cats[cat]:
            cmds = " ".join(f"<code>/{c}</code>" for c in e["cmds"])
            out.append(f"• {cmds} — {i18n.t(lang, e['desc'])}")
        out.append("")
    out.append(i18n.t(lang, "help_tip"))
    return "\n".join(out)

