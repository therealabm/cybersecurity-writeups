"""Ism/Familiya OSINT — username variantlari generatsiyasi va har birini tekshirish."""
import asyncio
import re

from aiogram import Router
from aiogram.filters import Command

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="name")


def name_variants(first: str, last: str = "") -> list:
    f = first.strip().lower()
    l = last.strip().lower()
    f2 = re.sub(r"[^a-z]", "", f)
    l2 = re.sub(r"[^a-z]", "", l)
    variants = {f2, l2}
    if f2 and l2:
        variants.update([f2 + l2, l2 + f2, f2 + "." + l2, f2 + "_" + l2,
                         f2[0] + l2, l2[0] + f2, f2 + l2[:3], l2 + f2[:3],
                         f2.replace("a", "0"), f2 + "0", f2 + "99", f2 + "1",
                         f2 + "_" + l2, f2 + "01", l2 + "_" + f2])
    elif f2:
        variants.update([f2, f2 + "0", f2 + "1", f2 + "99", f2 + "_official", "mr_" + f2, f2 + "_real"])
    variants = {v for v in variants if 3 <= len(v) <= 20}
    return sorted(list(variants))[:18]


async def check_tg(username: str) -> bool:
    try:
        r = await hc.get(f"https://t.me/{username}", timeout=12)
        if r is None:
            return False
        return 200 <= r.status_code < 400 and "tgme_page_title" in (r.text or "")
    except Exception:
        return False


async def check_ig(username: str) -> bool:
    r = await hc.get(f"https://www.instagram.com/{username}/", timeout=12)
    if r is None:
        return False
    return r.status_code < 400 and ("graphql" in (r.text or "") or "og:title" in (r.text or ""))

async def check_gh(username: str) -> bool:
    r = await hc.get(f"https://github.com/{username}", timeout=12)
    if r is None:
        return False
    return r.status_code < 400 and "github.com" in str(r.url)


@router.message(Command("name"))
@safe
async def name_cmd(m):
    raw = cmd_text(m).strip()
    if not raw:
        await reply(m, "👤 <b>Ism qidiruv:</b>\n<code>/name Ism</code> yoki <code>/name Ism Familiya</code>\n\nIsm asosida username variantlari generatsiya qilinadi va Telegram/Instagram/GitHub'da tekshiriladi.")
        return
    parts = raw.split()
    first = parts[0]
    last = " ".join(parts[1:]) if len(parts) > 1 else ""
    variants = name_variants(first, last)
    if not variants:
        await reply(m, "❌ Ism harflaridan username yasab bo'lmadi (lotin harflari kerak).")
        return
    status = await m.answer(f"⏳ {len(variants)} variant tekshirilmoqda...")
    sem = asyncio.Semaphore(5)

    async def one(v):
        async with sem:
            tg = await check_tg(v)
            ig = await check_ig(v)
            gh = await check_gh(v)
        return (v, tg, ig, gh)

    results = await asyncio.gather(*(one(v) for v in variants))
    try:
        await status.delete()
    except Exception:
        pass
    hits = [r for r in results if r[1] or r[2] or r[3]]
    lines = [f"👤 <b>Ism OSINT:</b> <code>{esc(first)} {esc(last)}</code>".rstrip(), ""]
    lines.append(f"Variantlar: <b>{len(variants)}</b>, topilgan profillar: <b>{len(hits)}</b>")
    lines.append("")
    if hits:
        for v, tg, ig, gh in hits[:15]:
            marks = []
            if tg:
                marks.append("📲 <a href='https://t.me/" + esc(v) + "'>tg</a>")
            if ig:
                marks.append("📸 <a href='https://www.instagram.com/" + esc(v) + "/'>ig</a>")
            if gh:
                marks.append("🐙 <a href='https://github.com/" + esc(v) + "'>gh</a>")
            lines.append("• <code>@%s</code> — %s" % (esc(v), " ".join(marks)))
    else:
        lines.append("Topilgan profil yo'q (yoki tarmoq blokladi).")
    lines += ["", "<i>Har bir variant haqida chuqurroq: /tg, /insta, /socials</i>"]
    record_search(m, "name", raw, f"{len(hits)} profil", {"variants": [v for v, *_ in results]})
    await reply(m, "\n".join(lines))


registry.reg(["name"], "Ism/Familiya bo'yicha profil topish", "Ijtimoiy tarmoqlar")
