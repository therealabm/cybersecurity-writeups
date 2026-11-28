"""Domen OSINT — whois, DNS yozuvlari, subdomenlar (crt.sh), tarix (Wayback)."""
import asyncio
import re
import subprocess
from urllib.parse import urlparse

import dns.resolver
from aiogram import Router
from aiogram.filters import Command

from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="domain")

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)

TLS_SERVICES = {443, 465, 993, 995, 8443, 9443}
WEB_SERVICES = {80, 443, 8080, 8888, 3000, 8000}


def clean_domain(raw: str) -> str:
    raw = raw.strip().lower()
    if "://" in raw:
        raw = urlparse(raw).netloc
    raw = raw.split("/")[0].split(":")[0]
    return raw


def whois_cli(q: str) -> str:
    try:
        out = subprocess.run(["whois", q], capture_output=True, text=True, timeout=15)
        return out.stdout or ""
    except Exception:
        return ""


@router.message(Command("domain"))
@safe
async def domain_cmd(m):
    d = clean_domain(cmd_text(m))
    if not d:
        await reply(m, "🌐 <b>Domen OSINT:</b>\n<code>/domain example.com</code>")
        return
    if not DOMAIN_RE.match(d):
        await reply(m, f"❌ <code>{esc(d)}</code> noto'g'ri domen.")
        return
    await m.answer(f"⏳ <code>{esc(d)}</code> tahlil qilinmoqda...")
    lines = [f"🌐 <b>DOMEN OSINT</b> <code>{esc(d)}</code>", ""]

    lines.append("🗂 <b>WHOIS:</b>")
    w = whois_cli(d)
    if not w:
        lines.append("   — whois javob bermadi —")
    else:
        keys = [("Registrar:", "Registrar"), ("Creation Date:", "Yaratilgan"),
                ("Registry Expiry Date:", "Amal qilish muddati"), ("Updated Date:", "Yangilangan"),
                ("Name Server", "NS (whois)"), ("Registrant Organization", "Tashkilot"),
                ("Registrant Country", "Davlat"), ("Status", "Status"),
                ("Registrant Email", "Email"), ("admin", "Admin")]
        shown = 0
        for needle, label in keys:
            for line in w.splitlines():
                if line.lower().startswith(needle.lower()):
                    v = line.split(":", 1)[-1].strip()
                    if v:
                        lines.append(f"   {label}: <code>{esc(v[:100])}</code>")
                        shown += 1
                    break
            if shown >= 8:
                break
        if shown == 0:
            lines.append("   <i>muhim ma'lumot topilmadi (whois maxfiyligi yoki yangi domen).</i>")

    lines.append("")
    lines.append("📡 <b>DNS yozuvlari:</b>")
    rtypes = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
    for rt in rtypes:
        vals = []
        try:
            for rr in dns.resolver.resolve(d, rt):
                vals.append(str(rr))
                if len(vals) >= 4:
                    break
        except Exception:
            pass
        if vals:
            lines.append(f"   <b>{rt}:</b> " + esc("; ".join(vals)))

    lines.append("")
    lines.append("🧩 <b>Subdomenlar (crt.sh):</b>")
    subs = set()
    try:
        r = await hc.get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=40)
        if r and r.status_code == 200:
            import json as _json
            try:
                data = _json.loads(r.text)
            except Exception:
                data = []
            for e in data:
                name = e.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lower()
                    if n.endswith("." + d) or n == d:
                        subs.add(n)
        if r is None:
            lines.append("   ⚠️ crt.sh yetib bormadi (Internet cheklangan bo'lsa, qayta urining).")
    except Exception as e:
        lines.append(f"   ⚠️ crt.sh xatosi: {esc(str(e)[:80])}")
    if subs:
        sorted_subs = sorted(subs)[:30]
        lines.append(f"   <b>{len(subs)} ta subdomen topildi</b> — birinchi 30 ta:")
        lines.append("   " + esc(" ".join(sorted_subs)))
        if len(subs) > 30:
            lines.append(f"   <i>va yana {len(subs) - 30} ta...</i>")
    else:
        lines.append("   — subdomen topilmadi —")

    lines.append("")
    lines.append("🕰 <b>Sayt tarixi (Wayback):</b>")
    try:
        cdx = await hc.get("http://web.archive.org/cdx/search/cdx",
                           params={"url": f"{d}/*", "output": "json", "limit": "15", "fl": "timestamp,original,statuscode", "collapse": "urlkey"},
                           timeout=30)
        if cdx and cdx.status_code == 200:
            import json as _json
            try:
                rows = _json.loads(cdx.text)
            except Exception:
                rows = []
            if len(rows) > 1:
                for row in rows[1:9]:
                    ts, orig, st = (row + ["", ""])[:3]
                    lines.append(f"   • <code>{ts[:10]}</code> <a href='https://web.archive.org/web/{ts}/{orig}'>{esc(orig[:60])}</a> ({esc(st)})")
            else:
                lines.append("   — arxivda yo'q —")
        else:
            lines.append("   — olish imkoni bo'lmadi —")
    except Exception:
        lines.append("   — xato —")

    lines.append("")
    links = [f"🔗 <a href='https://{d}'>https://{d}</a>", f"🧾 <a href='https://www.virustotal.com/gui/domain/{d}/relations'>VirusTotal</a>",
             f"🏛 <a href='https://crt.sh/?q=%25.{d}'>crt.sh</a>", f"🗂 <a href='https://securitytrails.com/domain/{d}/dns'>SecurityTrails</a>"]
    lines.append(" ".join(links))
    lines.append("<i>Keyingi bosqich: /web " + d + " — veb-server tahlili; /sub " + d + " — tirik subdomenlar.</i>")
    record_search(m, "domain", d, f"{len(subs)} subdomen", {"subs": sorted(subs)})
    await reply(m, "\n".join(lines))


@router.message(Command("sub"))
@safe
async def sub_cmd(m):
    d = clean_domain(cmd_text(m))
    if not d:
        await reply(m, "🧩 <b>Subdomenlar:</b>\n<code>/sub example.com</code>\n− crt.sh orqali topiladi, so'ng tiriqlari HTTP orqali tekshiriladi.")
        return
    if not DOMAIN_RE.match(d):
        await reply(m, f"❌ <code>{esc(d)}</code> noto'g'ri domen.")
        return
    subs = set()
    try:
        r = await hc.get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=50)
        if r and r.status_code == 200:
            import json as _json
            try:
                data = _json.loads(r.text)
            except Exception:
                data = []
            for e in data:
                for n in (e.get("name_value", "") or "").split("\n"):
                    n = n.strip().lower()
                    if n.endswith("." + d) or n == d:
                        subs.add(n)
    except Exception:
        pass
    if not subs:
        await reply(m, f"🧩 <code>{esc(d)}</code> uchun subdomen topilmadi.")
        return
    await m.answer(f"⏳ {len(subs)} ta subdomen to'liq tekshirilmoqda (~{min(len(subs), 25) * 3} soniya)...")

    sem = asyncio.Semaphore(8)

    async def alive(s):
        async with sem:
            for proto in ("https://", "http://"):
                r = await hc.get(proto + s, timeout=8, follow=False)
                if r is not None and r.status_code < 500:
                    return (s, r.status_code, proto + s, r.headers.get("server", "") or r.headers.get("powered-by", ""))
            return (s, None, "", "")

    lst = sorted(subs)[:25]
    res = await asyncio.gather(*(alive(s) for s in lst))
    alive_l = [r for r in res if r[1]]
    out = [f"🧩 <b>Subdomen ({len(subs)} ta topildi, {len(alive_l)} jonli):</b>", ""]
    if alive_l:
        for s, code, url, srv in sorted(alive_l, key=lambda x: x[1]):
            out.append(f"   • <a href='{esc(url)}'>{esc(s)}</a> — <code>{code}</code>{'  ' + esc(srv) if srv else ''}")
    out.append("")
    out.append("❌ Jonli emas: " + ", ".join(s for s, c, _, _ in res if not c) if len(res) - len(alive_l) else "— barchasi jonli —")
    out.append(f"<i>Jami: {len(subs)}/{len(lst)} tekshirildi. To'liq (barchasi) uchun: nmap/httpx ishlating.</i>")
    record_search(m, "sub", d, f"{len(alive_l)} jonli / {len(subs)}", {"alive": [a[0] for a in alive_l]})
    await reply(m, "\n".join(out))


@router.message(Command("hist"))
@safe
async def hist_cmd(m):
    d = clean_domain(cmd_text(m))
    if not d:
        await reply(m, "🕰 <b>Sayt tarixi:</b>\n<code>/hist example.com</code>\n− Wayback mashinasi orqali sahifa tarixi.")
        return
    cdx = await hc.get("http://web.archive.org/cdx/search/cdx",
                       params={"url": f"{d}/*", "output": "json", "limit": "40",
                               "fl": "timestamp,original,statuscode", "collapse": "urlkey"},
                       timeout=40)
    if not cdx or cdx.status_code != 200:
        await reply(m, "❌ Wayback/CDX javob bermadi.")
        return
    import json as _json
    try:
        rows = _json.loads(cdx.text)
    except Exception:
        rows = []
    if len(rows) < 2:
        await reply(m, f"🕰 <code>{esc(d)}</code> — arxivda sahifa topilmadi.")
        return
    out = [f"🕰 <b>Wayback tarixi:</b> <code>{esc(d)}</code> ({len(rows) - 1} yozuv)", ""]
    for row in rows[1:25]:
        ts, orig, st = (row + ["", ""])[:3]
        out.append(f"• <code>{ts[:10]}</code> <a href='https://web.archive.org/web/{ts}/{orig}'>{esc(orig[:70])}</a> ({st or '?'})")
    record_search(m, "hist", d, f"{len(rows) - 1} yozuv", {"rows": rows[1:30]})
    await reply(m, "\n".join(out))


registry.reg(["domain"], "Domen WHOIS + DNS + subdomen + tarix", "Tarmoq")
registry.reg(["sub"], "Subdomenlarni topish va tiriqlarni tekshirish", "Tarmoq")
registry.reg(["hist"], "Wayback orqali sayt tarixi", "Tarmoq")
