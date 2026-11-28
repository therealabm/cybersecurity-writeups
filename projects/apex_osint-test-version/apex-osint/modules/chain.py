"""CHAIN — yagona buyruq bilan to'liq OSINT profili:
telefon, email, IP, domen yoki username avtomatik aniqlanadi, barcha modullar ketma-ket ishga tushadi
va natija chatda + fayl (markdown) ko'rinishida beriladi.
"""
import asyncio
import json
import re
import socket
import time
from datetime import datetime

from aiogram import Router
from aiogram.filters import Command

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe, send_file
from modules.email import email_lookup
from modules.ip_osint import scan_ports, whois_cli
from modules.phone import phone_lookup
from modules.telegram_osint import scrape_tme
from modules.username import check_user

router = Router(name="chain")

PHONE_RE = re.compile(r"^\+[1-9][0-9]{6,14}$")
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")


def detect_type(q: str) -> str:
    q = q.strip()
    if PHONE_RE.match(q):
        return "phone"
    if EMAIL_RE.match(q):
        return "email"
    if IP_RE.match(q):
        return "ip"
    if DOMAIN_RE.match(q):
        return "domain"
    return "username"


def md_escape(s: str) -> str:
    # usernameni kod blokiga aylantirish (markdown xavfsizligi)
    return s


def chain_report(typ: str, query: str, sections: list) -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = ["# 🕵️ APEX OSINT CHAIN — " + query, ""]
    out.append(f"**Turi:** `{typ}`  |  **Vaqt:** {ts}  |  **Bot:** APEX OSINT (Abdullajanov)", "")
    for title, body in sections:
        out.append(f"## {title}")
        out.append("")
        out.append(body if body else "_ma'lumot yo'q_")
        out.append("")
    out.append("---")
    out.append("_Ushbu hisobot APEX OSINT tomonidan ochiq manbalardan avtomatik yig'ilgan. "
               "Ma'lumotlar shaxsiy emas va qonuniy OSINT manbalaridan olingan._")
    return "\n".join(out)


async def run_chain(q: str, typ: str) -> list:
    """Har bir bo'lim: (sarlavha, matn)."""
    sections = []
    if typ == "phone":
        try:
            txt, meta = phone_lookup(q)
            sections.append(("☎️ Telefon", txt))
        except Exception as e:
            sections.append(("☎️ Telefon", "Xatolik: " + str(e)))
        res = await _search(f'"{q}"', 6)
        sections.append(("🔎 Ochiq qidiruv", res))
        sections.append(("🕳 Dorklar", "Barcha dorklarni ko'rish: `/dork phone " + q + "`"))
    elif typ == "email":
        try:
            txt = await email_lookup(q, search=False)
            sections.append(("📧 Email", txt))
        except Exception as e:
            sections.append(("📧 Email", "Xatolik: " + str(e)))
        res = await _search(f'"{q}"', 6)
        sections.append(("🔎 Ochiq qidiruv", res))
        sections.append(("🕳 Dorklar", "Barcha dorklarni ko'rish: `/dork email " + q + "`"))
    elif typ == "ip":
        domain = ""
        try:
            try:
                rev = socket.gethostbyaddr(q)
                domain = rev[0]
            except Exception:
                pass
            geo = await hc.json(f"http://ip-api.com/json/{q}?fields=status,country,regionName,city,lat,lon,isp,org,as,timezone")
            if geo and geo.get("status") == "success":
                lines = [f"📍 **Geo:** {geo.get('country')} / {geo.get('regionName')} / {geo.get('city')}", ""]
                if geo.get("lat"):
                    lines.append(f"🛰 {geo['lat']:.4f}, {geo['lon']:.4f}")
                    lines.append(f"🗺 [Xarita](https://www.openstreetmap.org/?mlat={geo['lat']}&mlon={geo['lon']}#map=13/{geo['lat']}/{geo['lon']})")
                if geo.get("isp"):
                    lines.append(f"🏢 **ISP:** {geo.get('isp')}")
                if geo.get("as"):
                    lines.append(f"**AS:** {geo.get('as')}")
                if geo.get("timezone"):
                    lines.append(f"🕒 {geo.get('timezone')}")
                if domain:
                    lines.append(f"🏷 **PTR:** `{domain}`")
                sections.append(("🌐 IP / Geo", "\n".join(lines)))
            else:
                sections.append(("🌐 IP / Geo", "Geolokatsiya aniqlanmadi."))
        except Exception as e:
            sections.append(("🌐 IP / Geo", "Xatolik: " + str(e)))
        try:
            ports = await scan_ports(q)
            if ports:
                section = "\n".join(f"• `{p}` " + (f"→ `{b[:60]}`" if b else "") for p, b in ports)
                sections.append(("🔓 Portlar", section))
            else:
                sections.append(("🔓 Portlar", "Top-25 portlarda ochiq yo'q."))
        except Exception as e:
            sections.append(("🔓 Portlar", "Xatolik: " + str(e)))
        w = whois_cli(q)
        if w and ("NetRange" in w or "OrgName" in w):
            keep = []
            for line in w.splitlines():
                for k in ("NetRange", "CIDR", "NetName", "OrgName", "OrgId", "Country", "OrgAbuseEmail"):
                    if line.lower().startswith(k.lower()):
                        keep.append(line.strip()[:160])
                        break
            sections.append(("🗂 WHOIS", "\n".join(keep[:10] or ["—"])))
        res = await _search(f'"{q}"', 5)
        sections.append(("🔎 Ochiq qidiruv", res))
    elif typ == "domain":
        try:
            import dns.resolver
            lines = []
            for rt in ("A", "AAAA", "MX", "NS", "TXT", "SOA"):
                vals = []
                try:
                    for rr in dns.resolver.resolve(q, rt):
                        vals.append(str(rr))
                        if len(vals) >= 4:
                            break
                except Exception:
                    pass
                if vals:
                    lines.append(f"**{rt}:** `" + "`, `".join(vals) + "`")
            sections.append(("📡 DNS", "\n".join(lines) or "— DNS yo'q —"))
        except Exception as e:
            sections.append(("📡 DNS", "Xatolik: " + str(e)))
        try:
            subs = set()
            r = await hc.get(f"https://crt.sh/?q=%25.{q}&output=json", timeout=40)
            if r and r.status_code == 200:
                for e in r.json():
                    for n in (e.get("name_value", "") or "").split("\n"):
                        n = n.strip().lower()
                        if n.endswith("." + q) or n == q:
                            subs.add(n)
            if subs:
                sections.append(("🧩 Subdomenlar", "".join(f"• `{s}`\n" for s in sorted(subs)[:20]) + (f"\n_+{len(subs)-20} ta_ " if len(subs) > 20 else "")))
            else:
                sections.append(("🧩 Subdomenlar", "— topilmadi —"))
        except Exception as e:
            sections.append(("🧩 Subdomenlar", "Xatolik: " + str(e)))
        res = await _search(f'"{q}"', 5)
        sections.append(("🔎 Ochiq qidiruv", res))
    else:  # username
        uname = q.strip().lstrip("@")
        if not re.match(r"^[A-Za-z0-9_]{4,64}$", uname):
            sections.append(("👤 Username", "❌ Yaroqsiz username."))
            return sections
        try:
            sc = await scrape_tme(uname)
            if sc["exists"]:
                tg_lines = [f"🏷 Tur: `{sc['kind']}`", f"👤 Nom: **{sc['title']}**", ""]
                if sc["extra"]:
                    tg_lines.append(sc["extra"])
                if sc["desc"]:
                    tg_lines.append("_ " + sc["desc"][:400] + " _")
                sections.append(("📲 Telegram", "\n".join(tg_lines)))
            else:
                sections.append(("📲 Telegram", "❌ Telefonda band/bo'sh ko'rinmayapti (t.me orqali)."))
        except Exception as e:
            sections.append(("📲 Telegram", "Xatolik: " + str(e)))
        try:
            results = await check_user(uname, limit=40)
            ok = [r for r in results if r[0] == "✅"]
            unk = [r for r in results if r[0] == "⚠️"]
            if ok:
                lines = "\n".join(f"• **{n}** — [profil]({u})" for _, n, u, _ in ok)
                sections.append(("👥 Ijtimoiy tarmoqlar", lines + (f"\n\n_+{len(unk)} aniqlanmadi (blok): " + ", ".join(n for _, n, _, _ in unk) + "_" if unk else "")))
            else:
                sections.append(("👥 Ijtimoiy tarmoqlar", "Topilmadi yoki bloklangan (" + ", ".join(n for _, n, _, _ in unk or []) + ")"))
        except Exception as e:
            sections.append(("👥 Ijtimoiy tarmoqlar", "Xatolik: " + str(e)))
        res = await _search(f'"{uname}"', 6)
        sections.append(("🔎 Ochiq qidiruv", res))
    return sections


async def _search(q: str, n: int) -> str:
    from modules.search_dork import ddg_search
    try:
        res = await ddg_search(q, n)
    except Exception:
        res = []
    if not res:
        return "— natija yo'q yoki qidiruv tizimi javob bermadi —"
    return "\n".join(f"• [{r['title'][:60]}]({r['url']})" + (f" — _{r['snippet'][:80]}_" if r.get("snippet") else "") for r in res[:n])


@router.message(Command("chain"))
@safe
async def chain_cmd(m):
    q = cmd_text(m).strip()
    if not q:
        await reply(m, "🕵️ <b>CHAIN — to'liq OSINT profili:</b>\n<code>/chain +998901234567</code>\n<code>/chain email@site.com</code>\n<code>/chain 1.2.3.4</code>\n<code>/chain example.com</code>\n<code>/chain username</code>\n\nTuri avtomatik aniqlanadi, barcha modullar ketma-ket ishlaydi, natija chatda + fayl sifatida beriladi.")
        return
    typ = detect_type(q)
    status = await m.answer(f"🕵️ <b>CHAIN</b> boshlanmoqda — tur: <code>{esc(typ)}</code>, nishon: <code>{esc(q)}</code>\nBarcha modullar ishga tushirilmoqda... (30-90 soniya)")
    t0 = time.time()
    sections = await run_chain(q, typ)
    elapsed = int(time.time() - t0)
    try:
        await status.edit_text(f"✅ <b>CHAIN yakunlandi:</b> <code>{esc(q)}</code> ({len(sections)} bo'lim, {elapsed}s)\n📄 Fayl tayyorlanmoqda...")
    except Exception:
        pass
    md = chain_report(typ, q, sections)
    db.ensure_user((m.from_user or m.chat).id, (m.from_user.username if m.from_user else "") or "", (m.from_user.first_name if m.from_user else "") or "")
    record_search(m, "chain:" + typ, q, f"{len(sections)} bo'lim", {"type": typ})
    fname = "OSINT_Chain_" + re.sub(r"[^0-9A-Za-z_.@+-]", "_", q)[:30] + ".md"
    await send_file(m, fname, md.encode("utf-8"), caption=f"🕵️ <b>OSINT Chain:</b> <code>{esc(q)}</code> | tur: {esc(typ)} | {elapsed}s")

    # Chatda ham qisqa natija
    short = []
    for title, body in sections[:8]:
        first_line = body.splitlines()[0][:120] if body else "-"
        short.append(f"<b>{esc(title)}</b>\n{esc(first_line)}")
    await reply(m, "📋 <b>Xulosa:</b>\n\n" + "\n\n".join(short))


registry.reg(["chain"], "Yagona buyruq — to'liq OSINT profil (chat + fayl)", "Super")
