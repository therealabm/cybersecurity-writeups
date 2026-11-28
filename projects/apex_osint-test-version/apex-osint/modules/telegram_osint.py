"""Telegram OSINT — profil/kanal tahlili, username bandlik, chat ichida qidiruv."""
import asyncio
import re

from aiogram import Router
from aiogram.filters import Command

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe
from modules.search_dork import ddg_search

router = Router(name="telegram")

NAME_RE = re.compile(r"^[A-Za-z0-9_]{4,64}$")
HREF_TME_RE = re.compile(r"t\.me/(?:s/)?([A-Za-z0-9_]{4,64})")


async def scrape_tme(uname: str) -> dict:
    d = {"uname": uname, "exists": False, "title": "", "extra": "", "desc": "", "kind": ""}
    try:
        pg = await hc.soup(f"https://t.me/{uname}", timeout=20)
    except Exception:
        return d
    if pg is None:
        return d
    title_el = pg.select_one(".tgme_page_title_text")
    extra_el = pg.select_one(".tgme_page_extra")
    desc_el = pg.select_one(".tgme_page_description")
    meta_t = pg.select_one("meta[property='og:title']")
    meta_d = pg.select_one("meta[property='og:description']")
    if title_el:
        d["exists"] = True
        d["title"] = title_el.get_text(" ", strip=True)
    elif meta_t and meta_t.get("content", "").strip() and "telegram" not in meta_t["content"].lower()[:20]:
        d["exists"] = True
        d["title"] = meta_t["content"].strip()
    if d["exists"]:
        if extra_el:
            d["extra"] = extra_el.get_text(" ", strip=True)
        if desc_el:
            d["desc"] = desc_el.get_text(" ", strip=True).strip()
        elif meta_d and meta_d.get("content"):
            d["desc"] = meta_d["content"].strip()
        ex = d["extra"].lower()
        if "subscriber" in ex:
            d["kind"] = "kanal"
        elif "member" in ex:
            d["kind"] = "guruh"
        else:
            d["kind"] = "foydalanuvchi"
    return d


@router.message(Command("tg"))
@safe
async def tg_cmd(m):
    u = cmd_text(m).strip().lstrip("@")
    if not u:
        await reply(m, "📲 <b>Telegram OSINT:</b>\n<code>/tg username</code> — profil/kanal tahlili\n<code>/tg @username</code>")
        return
    await m.answer("⏳ Tahlil qilinmoqda...")
    lines = [f"📲 <b>TELEGRAM OSINT</b> <code>@{esc(u)}</code>", ""]
    api = None
    try:
        api = await m.bot.get_chat("@" + u)
    except Exception:
        api = None
    sc = await scrape_tme(u)
    if api is not None:
        try:
            t = getattr(api, "title", None) or getattr(api, "full_name", "") or "?"
            lines.append(f"👤 Nom: <b>{esc(t)}</b>")
            lines.append(f"🏷 Tur: <code>{esc(api.type)}</code>")
            desc = getattr(api, "description", None)
            if desc:
                lines.append(f"📝 Tavsif: {esc(str(desc)[:400])}")
            mc = getattr(api, "member_count", None)
            if mc:
                lines.append(f"👥 A'zolar soni: <b>{esc(mc)}</b>")
            il = getattr(api, "invite_link", None)
            if il:
                lines.append(f"🔗 Taklif havolasi: <code>{esc(il)}</code>")
        except Exception:
            pass
    elif sc["exists"]:
        lines.append(f"👤 Nom: <b>{esc(sc['title'])}</b>")
        if sc["kind"]:
            lines.append(f"🏷 Tur: <code>{esc(sc['kind'])}</code>")
        if sc["extra"]:
            lines.append(f"👥 {esc(sc['extra'])}")
        if sc["desc"]:
            lines.append(f"📝 {esc(sc['desc'][:400])}")
    else:
        lines.append("❌ Profil/kanal topilmadi — username bo'sh yoki o'chirilgan bo'lishi mumkin.")
    lines += ["", f"🔗 Profil: <a href='https://t.me/{esc(u)}'>t.me/{esc(u)}</a>"]
    if sc["kind"] == "kanal":
        lines.append("📚 Postlar tarixi: <a href='https://t.me/s/" + esc(u) + "'>t.me/s/" + esc(u) + "</a>")
    lines.append("")
    lines.append("<i>Keyingi qadamlar:</i>")
    lines.append("• /tgfree — username band/bo'shligini tekshirish")
    lines.append("• /tgsearch <b>username</b> — qaysi kanallarda uchraydi")
    lines.append("• /socials <b>username</b> — boshqa platformalarda")
    record_search(m, "tg", u, sc.get("kind", ""), {"exists": sc["exists"], "title": sc["title"]})
    await reply(m, "\n".join(lines))


@router.message(Command("tgfree"))
@safe
async def tgfree_cmd(m):
    u = cmd_text(m).strip().lstrip("@")
    if not u:
        await reply(m, "🆓 <b>Username bandlik:</b> <code>/tgfree username</code>")
        return
    if not NAME_RE.match(u):
        await reply(m, f"❌ <code>{esc(u)}</code> yaroqsiz username (4-64 belgi, a-z0-9_).")
        return
    sc = await scrape_tme(u)
    if sc["exists"]:
        await reply(m, f"❌ <b>BAND</b> — <code>@{esc(u)}</code> band.\n\n👤 <b>{esc(sc['title'])}</b>\n{esc(sc['extra'])}\n🔗 <a href='https://t.me/{esc(u)}'>t.me/{esc(u)}</a>")
    else:
        await reply(m, f"✅ <b>BO'SH yoki o'chirilgan</b> — <code>@{esc(u)}</code> hozir ochiq ko'rinadi.\n<i>Eslatma: haqiqiy bandlikni faqat Telegram ichida ro'yxatdan o'tishda bilish mumkin.</i>")
    record_search(m, "tgfree", u, "band" if sc["exists"] else "bosh", {})


async def _channel_mentions(ch: str, u: str) -> dict:
    try:
        pg = await hc.soup(f"https://t.me/s/{ch}?q={u}", timeout=25)
    except Exception:
        return {"ch": ch, "hits": 0, "links": [], "ok": False}
    msgs = pg.select(".tgme_widget_message")
    hits, links = 0, []
    for msg in msgs:
        body = " ".join(x.get_text(" ", strip=True) for x in msg.select(".tgme_widget_message_text"))
        if u.lower() in body.lower():
            hits += 1
            if len(links) < 3:
                post = msg.get("data-post") or ""
                if post:
                    links.append(f"https://t.me/{post}")
    return {"ch": ch, "hits": hits, "links": links, "ok": bool(msgs)}


@router.message(Command("tgsearch"))
@safe
async def tgsearch_cmd(m):
    u = cmd_text(m).strip().lstrip("@")
    if not u:
        await reply(m, "🔍 <b>Chat ichida qidiruv:</b>\n<code>/tgsearch username</code>\n\nUsername qaysi ochiq Telegram kanal/guruh xabarlarida uchraydi — aniqlaydi.\n<i>Faollar doirasi: ochiq kanallar va t.me qidiruv indeksi. Xususiy chatlar ko'rinmaydi. To'liq kuzatuv: botni guruhga admin qiling va /watch yoqing.</i>")
        return
    if not NAME_RE.match(u):
        await reply(m, f"❌ <code>{esc(u)}</code> yaroqsiz username.")
        return
    await m.answer(f"⏳ <code>@{esc(u)}</code> uchun ochiq kanallar qidirilmoqda... (15-40 soniya)")
    channels = []
    seen = set()
    for dq in (f'"{u}" site:t.me', f"@{u} site:t.me"):
        try:
            res = await ddg_search(dq, 8)
        except Exception:
            res = []
        for r in res:
            for mm in HREF_TME_RE.findall(r.get("url", "")):
                low = mm.lower()
                if low != u.lower() and low not in seen:
                    seen.add(low)
                    channels.append(mm)
                if len(channels) >= 12:
                    break
            if len(channels) >= 12:
                break
    out = [f"🔍 <b>TELESearch</b> — <code>@{esc(u)}</code>", ""]
    if not channels:
        out.append("❌ Ochiladigan kanal topilmadi (qidiruv indeksi cheklangan).")
        out.append("")
        out.append("🗣 <b>To'liq kuzatuv:</b> botni guruhga admin qilib <code>/watch on</code> bosing.")
        record_search(m, "tgsearch", u, "0 kanal", {})
        await reply(m, "\n".join(out))
        return
    sem = asyncio.Semaphore(4)
    results = []
    async def one(ch):
        async with sem:
            r = await _channel_mentions(ch, u)
        results.append(r)
    await asyncio.gather(*(one(ch) for ch in channels))
    results.sort(key=lambda r: r["hits"], reverse=True)
    found = [r for r in results if r["hits"] > 0]
    if found:
        out.append(f"✅ <b>{len(found)} ta kanalda uchraydi:</b>")
        for r in found[:10]:
            out.append(f"  • <a href='https://t.me/{esc(r['ch'])}'>@{esc(r['ch'])}</a> — <b>{r['hits']} post</b>")
            for lk in r["links"]:
                out.append(f"      🔗 <a href='{esc(lk)}'>post havolasi</a>")
    else:
        out.append("⚠️ Topilgan kanallarda aniq moslik yo'q.")
        out.append("")
        lows = ", ".join(f"@{esc(r['ch'])}" for r in results if r["ok"])
        if lows:
            out.append(f"Tekshirilgan ochiq kanallar: {lows}")
    out += ["", "<i>Cheklovlar: t.me/s faqat ochiq va indekslangan kanallarni ko'rsatadi; xususiy chat kuzatuvi uchun /watch.</i>"]
    record_search(m, "tgsearch", u, f"{len(found)} kanalda", {})
    await reply(m, "\n".join(out))


registry.reg(["tg"], "Telegram profil/kanal tahlili", "Telegram")
registry.reg(["tgfree"], "Username band/bo'shligini aniqlash", "Telegram")
registry.reg(["tgsearch"], "Username qaysi ochiq kanallarda uchraydi", "Telegram")
