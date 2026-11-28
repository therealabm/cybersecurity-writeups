"""Qidiruv (DuckDuckGo) va Google Dork generatori — kalitsiz."""
from urllib.parse import parse_qs, urlparse

from aiogram import Router
from aiogram.filters import Command
from bs4 import BeautifulSoup

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="search")


def _ddg_url(href: str) -> str:
    if "uddg=" in href:
        q = parse_qs(urlparse(href).query)
        if q.get("uddg"):
            return q["uddg"][0]
    return href


async def ddg_search(q: str, n: int = 8) -> list:
    r = await hc.get("https://html.duckduckgo.com/html/", params={"q": q}, timeout=30)
    if r is None:
        return []
    s = BeautifulSoup(r.text, "lxml")
    out = []
    for a in s.select("a.result__a"):
        if len(out) >= n:
            break
        parent = a.find_parent("div")
        sn = parent.select_one(".result__snippet") if parent else None
        out.append({
            "title": a.get_text(" ", strip=True),
            "url": _ddg_url(a.get("href", "")),
            "snippet": sn.get_text(" ", strip=True) if sn else "",
        })
    return out


def dorks_for(kind: str, value: str) -> list:
    v = value
    maps = {
        "email": [
            f'"{v}"', f'"{v}" site:linkedin.com', f'"{v}" site:github.com',
            f'"{v}" site:facebook.com', f'"{v}" site:instagram.com',
            f'"{v}" site:pastebin.com', f'"{v}" site:telegram.org',
            f'"{v}" filetype:pdf', f'"{v}" filetype:txt',
            f'"{v}" inurl:contact', f'"{v}" "password"', f'"{v}" breach',
            f'"{v}" leak', f'"{v}" forum', f'"{v}" skype',
        ],
        "name": [
            f'"{v}"', f'"{v}" site:instagram.com', f'"{v}" site:facebook.com',
            f'"{v}" site:linkedin.com', f'"{v}" site:twitter.com',
            f'"{v}" site:vk.com', f'"{v}" site:t.me', f'"{v}" site:telegram.org',
            f'"{v}" inurl:profile', f'"{v}" filetype:pdf', f'"{v}" "email"',
            f'"{v}" "phone"', f'"{v}" "address"', f'"{v}" "birth"', f'"{v}" court',
        ],
        "phone": [
            f'"{v}"', f'"{v}" site:telegram.org', f'"{v}" site:t.me',
            f'"{v}" site:facebook.com', f'"{v}" site:vk.com', f'"{v}" site:avito.ru',
            f'"{v}" site:olx.uz', f'"{v}" filetype:txt', f'"{v}" filetype:pdf',
            f'"{v}" "whatsapp"', f'"{v}" "telegram"', f'"{v}" "operator"',
            f'"{v}" inurl:contact', f'"{v}" "reklama"', f'"{v}" "afisha"',
        ],
        "username": [
            f'"{v}"', f'@{v}', f'"{v}" site:instagram.com', f'"{v}" site:twitter.com',
            f'"{v}" site:github.com', f'"{v}" site:t.me', f'"{v}" site:telegram.org',
            f'@{v} site:t.me', f'"{v}" site:pastebin.com', f'"{v}" filetype:pdf',
            f'"{v}" "email"', f'"{v}" "phone"', f'"{v}" forum', f'""{v}"" breach',
        ],
    }
    return maps.get(kind, [])


@router.message(Command("search"))
@safe
async def search_cmd(m):
    q = cmd_text(m)
    if not q:
        await reply(m, "🔎 <b>Qidiruv:</b> <code>/search so'rov</code>\nMasalan: <code>/search +998901234567</code>")
        return
    res = await ddg_search(q, 10)
    if not res:
        await reply(m, "Hech narsa topilmadi yoki qidiruv tizimi javob bermadi. Keyinroq qayta urinib ko'ring.")
        return
    lines = [f"🔎 <b>Qidiruv natijalari:</b> <i>{esc(q)}</i>", ""]
    for i, r in enumerate(res, 1):
        lines.append(f"{i}. <b>{esc(r['title'])}</b>\n   <a href='{esc(r['url'])}'>{esc(r['url'][:80])}</a>")
        if r["snippet"]:
            lines.append(f"   <i>{esc(r['snippet'][:200])}</i>")
    record_search(m, "search", q, f"{len(res)} natija", {"q": q, "results": res[:10]})
    await reply(m, "\n".join(lines))


@router.message(Command("dork"))
@safe
async def dork_cmd(m):
    raw = cmd_text(m)
    if not raw:
        await reply(m, "🕳 <b>Dork generator:</b>\n<code>/dork email pochta@misol.com</code>\n<code>/dork name Ism Familiya</code>\n<code>/dork phone +998901234567</code>\n<code>/dork username nick</code>")
        return
    kind, _, value = raw.partition(" ")
    kind = kind.strip().lower()
    value = value.strip()
    if kind not in ("email", "name", "phone", "username"):
        await reply(m, "Turi noto'g'ri. Mumkin: <code>email | name | phone | username</code>")
        return
    dks = dorks_for(kind, value)
    out = [f"🕳 <b>Dorklar ({kind})</b> — <i>{esc(value)}</i>", "", "1) Ko'chirib oling:", ""]
    for i, d in enumerate(dks, 1):
        out.append(f"<code>{esc(d)}</code>")
    out += ["", "2) Avtomatik qidirish:", ""]
    auto_q = dks[0]
    res = await ddg_search(auto_q, 5)
    if res:
        for r in res[:5]:
            out.append(f"• <a href='{esc(r['url'])}'>{esc(r['title'][:70])}</a>")
    else:
        out.append("— natija yo'q —")
    record_search(m, "dork", f"{kind}:{value}", f"{len(dks)} dork", {"dorks": dks})
    await reply(m, "\n".join(out))


registry.reg(["search"], "DuckDuckGo qidiruv (kalitsiz)", "Qidiruv")
registry.reg(["dork"], "Google/DuckDuckGo dork generatori", "Qidiruv")
