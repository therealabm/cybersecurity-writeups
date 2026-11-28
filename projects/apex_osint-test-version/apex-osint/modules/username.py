"""Username tekshiruv: 50+ platformada profil bor/yo'qligini aniqlash (kalitsiz)."""
import asyncio

from aiogram import Router
from aiogram.filters import Command

from core import db, hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="username")

PLATFORMS = [
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("Twitter/X", "https://twitter.com/{u}"),
    ("GitHub", "https://github.com/{u}"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("Telegram", "https://t.me/{u}"),
    ("VK", "https://vk.com/{u}"),
    ("Facebook", "https://www.facebook.com/{u}"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("Pinterest", "https://www.pinterest.com/{u}"),
    ("Tumblr", "https://{u}.tumblr.com/"),
    ("SoundCloud", "https://soundcloud.com/{u}"),
    ("Steam", "https://steamcommunity.com/id/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("Pastebin", "https://pastebin.com/u/{u}"),
    ("Medium", "https://medium.com/@{u}"),
    ("Blogger", "https://{u}.blogspot.com"),
    ("WordPress", "https://{u}.wordpress.com"),
    ("Gravatar", "https://gravatar.com/{u}"),
    ("Roblox", "https://www.roblox.com/user.aspx?username={u}"),
    ("Vimeo", "https://vimeo.com/{u}"),
    ("Dribbble", "https://dribbble.com/{u}"),
    ("Behance", "https://www.behance.net/{u}"),
    ("DeviantArt", "https://www.deviantart.com/{u}"),
    ("500px", "https://500px.com/p/{u}"),
    ("Imgur", "https://imgur.com/user/{u}"),
    ("Disqus", "https://disqus.com/by/{u}/"),
    ("Keybase", "https://keybase.io/{u}"),
    ("Kick", "https://kick.com/{u}"),
    ("Badoo", "https://badoo.com/en/{u}"),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}"),
    ("LeetCode", "https://leetcode.com/{u}/"),
    ("HackerRank", "https://www.hackerrank.com/{u}"),
    ("Codeforces", "https://codeforces.com/profile/{u}"),
    ("Replit", "https://replit.com/@{u}"),
    ("Pexels", "https://www.pexels.com/@{u}/"),
    ("Flickr", "https://www.flickr.com/people/{u}"),
    ("Mixcloud", "https://www.mixcloud.com/{u}/"),
    ("Bandcamp", "https://bandcamp.com/{u}"),
    ("Last.fm", "https://www.last.fm/user/{u}"),
    ("MyAnimeList", "https://myanimelist.net/profile/{u}"),
    ("Chess.com", "https://www.chess.com/member/{u}"),
    ("Docker Hub", "https://hub.docker.com/u/{u}"),
    ("NPM", "https://www.npmjs.com/~{u}"),
    ("PyPI", "https://pypi.org/user/{u}/"),
    ("Crates.io", "https://crates.io/users/{u}"),
    ("NuGet", "https://www.nuget.org/profiles/{u}"),
    ("Fiverr", "https://www.fiverr.com/{u}"),
    ("Snapchat", "https://www.snapchat.com/add/{u}"),
    ("Trello", "https://trello.com/{u}"),
    ("Product Hunt", "https://www.producthunt.com/@{u}"),
    ("Wellfound", "https://wellfound.com/u/{u}"),
    ("Foursquare", "https://foursquare.com/{u}"),
    ("Ask.fm", "https://ask.fm/{u}"),
]

BAD_CODES = {404, 410}


async def platform_status(url: str, timeout: float = 15.0):
    r = await hc.get(url, timeout=timeout)
    if r is None:
        return "⚠️", "ulanish yo'q"
    code = r.status_code
    if code in BAD_CODES:
        return "❌", "topilmadi"
    if code in (401, 403, 429):
        return "⚠️", f"bloklandi ({code})"
    if code < 400:
        return "✅", f"mavjud ({code})"
    return "❌", f"HTTP {code}"


async def check_user(username: str, limit: int = 0) -> list:
    """Barcha platformalarni tekshiradi; (status, platforma, URL, izoh) ro'yxati."""
    targets = [p for p in PLATFORMS if p[0] != "Telegram"]  # Telegram alohida (Bot API)
    if limit and limit < len(targets):
        targets = targets[:limit]
    sem = asyncio.Semaphore(10)
    out = []

    async def one(name, tpl):
        url = tpl.format(u=username)
        async with sem:
            st, note = await platform_status(url)
        out.append((st, name, url, note))

    await asyncio.gather(*(one(n, t) for n, t in targets))
    return out


def format_check(username: str, results: list, tg_result: str = "") -> str:
    lines = [f"👤 <b>Username:</b> <code>{esc(username)}</code>", ""]
    if tg_result:
        lines.append(f"📲 Telegram: {tg_result}")
    ok = [r for r in results if r[0] == "✅"]
    no = [r for r in results if r[0] == "❌"]
    unk = [r for r in results if r[0] == "⚠️"]
    if ok:
        lines.append("", f"✅ <b>Mavjud ({len(ok)}):</b>")
        for st, name, url, note in ok:
            lines.append(f"   • {name} — <a href='{esc(url)}'>ochish</a>")
    if unk:
        lines.append("", f"⚠️ <b>Aniqlab bo'lmadi ({len(unk)}):</b>")
        for st, name, url, note in unk:
            lines.append(f"   • {name} <i>({note})</i>")
    if no:
        lines.append("", f"❌ <b>Topilmadi ({len(no)}):</b> " + ", ".join(n for _, n, _, _ in no))
    lines.append("", f"<i>Jami tekshirildi: {len(results)} platforma</i>")
    return "\n".join(lines)


@router.message(Command("socials"))
@safe
async def socials_cmd(m):
    u = cmd_text(m).strip().lstrip("@")
    if not u:
        await reply(m, "👤 <b>Username tekshiruvi:</b> <code>/socials username</code>\n50+ platformada profil borligini aniqlaydi.")
        return
    await m.answer("⏳ Tekshirilmoqda... bu 10-30 soniya olishi mumkin.")
    results = await check_user(u)
    # Telegram tekshiruvi (Bot API)
    tg = "topilmadi"
    try:
        chat = await m.bot.get_chat("@" + u)
        tg = f"mavjud — <code>{esc(chat.type)}</code>"
    except Exception:
        pass
    txt = format_check(u, results, tg_result=tg)
    record_search(m, "socials", u, f"{len([r for r in results if r[0]=='✅'])} platformada bor", {"results": results})
    await reply(m, txt)


registry.reg(["socials"], "Username-ni 50+ platformada tekshirish", "OSINT")
