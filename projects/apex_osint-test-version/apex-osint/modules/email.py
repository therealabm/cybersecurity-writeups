"""Email OSINT — format, MX/SPF/DMARC, Gravatar, ochiq manbalar."""
import hashlib
import re

import dns.resolver
from aiogram import Router
from aiogram.filters import Command

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe
from modules.search_dork import ddg_search

router = Router(name="email")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")


async def email_lookup(addr: str, search: bool = True) -> str:
    addr = addr.strip().lower()
    if not EMAIL_RE.match(addr):
        raise ValueError(f"Email formati noto'g'ri: {addr}")
    domain = addr.split("@", 1)[1]
    lines = [f"📧 <b>EMAIL OSINT</b> <code>{esc(addr)}</code>", ""]

    lines.append("🖥 <b>Domen infrastruktura:</b>")
    mx = []
    try:
        for r in dns.resolver.resolve(domain, "MX"):
            mx.append(f"{r.preference} → {r.exchange}")
    except Exception as e:
        mx.append(f"MX yo'q ({type(e).__name__})")
    lines.append("  MX: " + esc("; ".join(mx)))
    spf, dmarc, a, nss = "topilmadi", "topilmadi", "topilmadi", "-"
    try:
        txts = [str(t).strip('"') for t in dns.resolver.resolve(domain, "TXT")]
        spf = next((t for t in txts if t.startswith("v=spf1")), "yo'q")
    except Exception:
        pass
    try:
        a = ",".join(str(r) for r in dns.resolver.resolve(domain, "A")[:3]) or "yo'q"
    except Exception:
        pass
    try:
        nss = ", ".join(str(r) for r in dns.resolver.resolve(domain, "NS")[:5])
    except Exception:
        pass
    try:
        for t in dns.resolver.resolve("_dmarc." + domain, "TXT"):
            dmarc = str(t)
    except Exception:
        pass
    lines.append("  A: " + esc(a))
    lines.append("  SPF: <code>" + esc(spf[:120]) + "</code>")
    lines.append("  DMARC: <code>" + esc(dmarc[:120]) + "</code>")
    lines.append("  NS: " + esc(nss))

    md5 = hashlib.md5(addr.encode()).hexdigest()
    g = await hc.get(f"https://www.gravatar.com/avatar/{md5}?d=404&s=80")
    gres = "mavjud 🎯" if g and g.status_code < 400 else "topilmadi"
    lines.append("")
    lines.append(f"👻 Gravatar profil: <b>{gres}</b>")
    if g and g.status_code < 400:
        lines.append(f"   <a href='https://gravatar.com/{md5}'>gravatar.com</a>")

    if search:
        lines.append("")
        lines.append("🔎 <b>Ochiq manbalarda qidiruv:</b>")
        res = await ddg_search(f'"{addr}"', 8)
        if not res:
            lines.append("  — hech narsa topilmadi —")
        for r in res[:8]:
            lines.append(f"  • <a href='{esc(r['url'])}'>{esc(r['title'][:60])}</a>")
            if r["snippet"]:
                lines.append(f"    <i>{esc(r['snippet'][:140])}</i>")
        lines.append("")
        lines.append("<i>Barcha dorklar:</i> /dork email " + esc(addr))
    return "\n".join(lines)


@router.message(Command("email"))
@safe
async def email_cmd(m):
    addr = cmd_text(m)
    if not addr:
        await reply(m, "📧 <b>Email OSINT:</b>\n<code>/email pochta@misol.com</code>")
        return
    await m.answer("⏳ Tekshirilmoqda...")
    try:
        txt = await email_lookup(addr)
    except Exception as e:
        await reply(m, f"❌ Xatolik: <i>{esc(str(e))}</i>")
        return
    record_search(m, "email", addr, "MX+SPF+DMARC+qidiruv", {})
    await reply(m, txt)


registry.reg(["email"], "Email tahlil: MX, SPF, DMARC, Gravatar, qidiruv", "OSINT")
