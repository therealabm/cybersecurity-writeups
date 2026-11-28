"""Instagram OSINT — kalitsiz ochiq API'lar ketma-ketligi.

1-bosqich: i.instagram.com/web_profile_info (x-ig-app-id)  -> JSON (biography, bizuser_info...)
2-bosqich: {username}/?__a=1&__d=dis  -> JSON (full_name, id, is_private, media_count)
3-bosqich: instagram.com/{u}/embed/captioned/  -> og:title  (anonim profil)
Ixtiyoriy IG_SESSION (cookie) config orqali berilsa qo'shiladi.
"""
import json
import re

from aiogram import Router
from aiogram.filters import Command

from config import IG_SESSION
from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="instagram")

IG_APP_ID = "936619743392459"
USERPROFILE_FIELDS = ("username,full_name,external_url,edge_followed_by,"
                      "edge_follow,is_private,is_verified,bio,id,profile_pic_url_hd,"
                      "edge_owner_to_timeline_media")


def _hdr(extra=None):
    h = {
        "x-ig-app-id": IG_APP_ID,
        "Accept": "application/json,text/plain,*/*",
    }
    if IG_SESSION:
        h["Cookie"] = IG_SESSION
    if extra:
        h.update(extra)
    return h


def _clean_json(j) -> dict:
    """Persistent cache header yoki embed script ichidagi JSON ni ajratadi."""
    if isinstance(j, dict):
        return j
    if isinstance(j, str):
        m = re.search(r"window\._sharedData\s*=\s*(\{.*?\});", j, re.S)
        if m:
            return json.loads(m.group(1))
        if j.strip().startswith("{"):
            try:
                return json.loads(j)
            except Exception:
                pass
    return {}


async def lookup_ig(username: str) -> list:
    """(qatlam, natija_dict yoki matn) ro'yxati — har bir qatlam bo'yicha."""
    out = []
    # 1-qatlam: web_profile_info
    try:
        r = await hc.get(f"https://i.instagram.com/api/v1/users/web_profile_info/?username={username}",
                         headers=_hdr(), timeout=25)
        if r and r.status_code == 200:
            try:
                d = r.json()
            except Exception:
                d = {}
            u = (d.get("data") or {}).get("user") or {}
            if u:
                bio = u.get("biography") or ""
                er = (u.get("edge_followed_by") or {}).get("count") or 0
                eg = (u.get("edge_follow") or {}).get("count") or 0
                media = (u.get("edge_owner_to_timeline_media") or {}).get("count") or 0
                bus = u.get("business_category_name")
                acc = u.get("account_type")
                out.append(("v1", {
                    "id": u.get("id"), "full_name": u.get("full_name"),
                    "bio": bio, "followers": er, "following": eg, "media": media,
                    "private": bool(u.get("is_private")), "verified": bool(u.get("is_verified")),
                    "biz": bus, "acc_type": acc, "external": u.get("external_url"),
                }))
    except Exception:
        pass
    # 2-qatlam: __a=1
    try:
        r = await hc.get(f"https://www.instagram.com/{username}/?__a=1&__d=dis",
                         headers=_hdr(), timeout=25)
        if r and (r.status_code == 200 or r.status_code == 404):
            d = _clean_json(r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text)
            u = ((d.get("graphql") or {}).get("user")) or ((d.get("data") or {}).get("user"))
            if u:
                bio_media = (u.get("edge_owner_to_timeline_media") or {})
                out.append(("v2", {
                    "id": u.get("id"), "full_name": u.get("full_name"),
                    "bio": u.get("biography"), "followers": (u.get("edge_followed_by") or {}).get("count", 0),
                    "following": (u.get("edge_follow") or {}).get("count", 0),
                    "media": bio_media.get("count", 0),
                    "private": bool(u.get("is_private")), "verified": bool(u.get("is_verified")),
                    "external": u.get("external_url"),
                    "account_type": (u.get("account_type") or "").lower(),
                }))
    except Exception:
        pass
    return out


async def scrape_embed(username: str) -> dict:
    """3-qatlam: embed orqali og:title (eng an'anaviy usul)."""
    try:
        pg = await hc.soup(f"https://www.instagram.com/{username}/embed/captioned/", timeout=25)
    except Exception:
        return {"exists": None, "title": "", "desc": "", "count": 0}
    ogt = pg.select_one("meta[property='og:title']")
    ogd = pg.select_one("meta[property='og:description']")
    title = ogt.get("content", "") if ogt else ""
    desc = ogd.get("content", "") if ogd else ""
    if not title:
        return {"exists": None, "title": "", "desc": desc, "count": 0}
    exists = "user" in pg.select_one("html").get("class", []) or True
    m = re.search(r"([\d.,]+)\s+(Followers|Posts)", desc)
    count = 0
    if m:
        try:
            count = int(re.sub(r"[^\d]", "", m.group(1)))
        except Exception:
            count = 0
    return {"exists": exists, "title": title, "desc": desc[:300], "count": count}


def fmt_ig(username: str, layers: list, embed: dict) -> str:
    lines = [f"📸 <b>INSTAGRAM OSINT</b> <code>@{esc(username)}</code>", ""]
    merged = {
        "followers": None, "following": None, "media": None, "private": None,
        "verified": None, "full_name": "", "bio": "", "external": "", "id": "",
        "biz": "", "acc_type": "",
    }
    for name, u in layers:
        for k in ("full_name", "bio", "id", "biz", "acc_type", "external"):
            v = u.get(k)
            if v and not merged[k]:
                merged[k] = v
        for k in ("followers", "following", "media"):
            if u.get(k) is not None and merged[k] is None:
                merged[k] = u[k]
        if u.get("private") is not None and merged["private"] is None:
            merged["private"] = u["private"]
        if u.get("verified") is not None and merged["verified"] is None:
            merged["verified"] = u["verified"]
    if merged["full_name"]:
        lines.append(f"👤 Ism: <b>{esc(merged['full_name'])}</b>")
    if merged["id"]:
        lines.append(f"🆔 ID: <code>{esc(merged['id'])}</code>")
    acc = []
    if merged["private"] is not None:
        acc.append("🔒 yopiq" if merged["private"] else "🔓 ochiq")
    if merged["verified"] is not None:
        acc.append("✅ tasdiqlangan" if merged["verified"] else "oddiy")
    if merged["biz"]:
        acc.append(f"🏢 {esc(merged['biz'])}")
    if acc:
        lines.append("Status: " + ", ".join(acc))
    if merged["followers"] is not None or merged["following"] is not None or merged["media"] is not None:
        lines.append("📊 Follower: <b>{}</b> | Obuna: <b>{}</b> | Post: <b>{}</b>".format(
            merged["followers"] if merged["followers"] is not None else "?",
            merged["following"] if merged["following"] is not None else "?",
            merged["media"] if merged["media"] is not None else "?"))
    if merged["bio"]:
        lines.append(f"📝 Bio: <i>{esc(str(merged['bio'])[:300])}</i>")
    if merged["external"]:
        lines.append(f"🔗 Havola: <a href='{esc(merged['external'])}'>{esc(str(merged['external'])[:60])}</a>")
    if embed["exists"] and not layers:
        lines.append(f"<i>{esc(embed['title'][:200])}</i>")
    if not layers and embed["exists"] is None:
        lines.append("❌ Profil topilmadi yoki Instagram so'rovni blokladi (login talab).")
    lines += ["", f"🔗 <a href='https://www.instagram.com/{esc(username)}/'>instagram.com/{esc(username)}</a>"]
    lines.append("<i>To'liq natija (bio, post soni...): /chain " + esc(username) + "</i>")
    if not IG_SESSION:
        lines.append("<i>Maslahat: config.py dagi IG_SESSION ga sessionid kuki qo'shilsa yopiq profillar ochiladi.</i>")
    return "\n".join(lines)


@router.message(Command("insta"))
@safe
async def insta_cmd(m):
    u = cmd_text(m).strip().lstrip("@").split("?")[0]
    if not u:
        await reply(m, "📸 <b>Instagram OSINT:</b>\n<code>/insta username</code>")
        return
    await m.answer(f"⏳ <code>@{esc(u)}</code> tekshirilmoqda...")
    layers = await lookup_ig(u)
    embed = await scrape_embed(u)
    txt = fmt_ig(u, layers, embed)
    record_search(m, "insta", u, layers[0][1].get("full_name") if layers else "", {"layers": [l[1] for l in layers]})
    await reply(m, txt)


registry.reg(["insta"], "Instagram profil OSINT (kalitsiz, 3 qatlam)", "Ijtimoiy tarmoqlar")
