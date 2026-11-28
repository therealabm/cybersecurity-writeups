"""IP OSINT — geolokatsiya, operator, port skaner (kalitsiz, API kalitsiz)."""
import asyncio
import ipaddress
import re
import subprocess

from aiogram import Router
from aiogram.filters import Command

from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="ip")

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,}$")
PORT_LIST = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995,
             1080, 1433, 1521, 2082, 2083, 2200, 3000, 3306, 3389, 4444, 5000, 5432,
             5900, 6379, 7001, 8000, 8080, 8443, 8888, 9000, 9090, 9443, 10000, 27017]
PORT_TIMEOUT = 1.2
MAX_PORTS = 25


async def scan_ports(ip: str) -> list:
    """Top portlardan ochiqlarini topadi (asyncio, banner bilan)."""
    open_ports = []

    async def check(port):
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), PORT_TIMEOUT)
            banner = ""
            try:
                banner = (await asyncio.wait_for(r.read(256), 3)).decode(errors="ignore").strip()
            except Exception:
                pass
            open_ports.append((port, banner))
        except Exception:
            pass

    targets = PORT_LIST[:MAX_PORTS]
    await asyncio.gather(*(check(p) for p in targets))
    return sorted(open_ports)


def whois_cli(q: str) -> str:
    try:
        out = subprocess.run(["whois", q], capture_output=True, text=True, timeout=12)
        return out.stdout or ""
    except Exception:
        return ""


def _grep_whois(text: str, keys: list):
    found = {}
    for line in text.splitlines():
        for k in keys:
            if line.lower().startswith(k.lower()):
                v = line.split(":", 1)[-1].strip()
                if v and k not in found:
                    found[k] = v
    return found


@router.message(Command("ip"))
@safe
async def ip_cmd(m):
    q = cmd_text(m).strip()
    if not q:
        q = (m.reply_to_message and (m.reply_to_message.sender_chat or {}).username) or ""
        q = q or (m.reply_to_message.forward_from.username if m.reply_to_message and m.reply_to_message.forward_from else "")
    if not q:
        await reply(m, "🌐 <b>IP OSINT:</b>\n<code>/ip 1.2.3.4</code>\n<code>/ip domain.com</code>\n\nDoimiy (default) IP — <code>/ip</code> va qidirilayotgan shaxs IP sini kiriting.")
        return
    try:
        ip = str(ipaddress.ip_address(q))
    except ValueError:
        try:
            import socket
            ip = socket.gethostbyname(q)
        except Exception:
            await reply(m, f"❌ <code>{esc(q)}</code> IP yoki domen emas.")
            return
        header = f"🌐 <b>IP OSINT</b> <code>{esc(q)}</code> → <code>{ip}</code>"
    else:
        header = f"🌐 <b>IP OSINT</b> <code>{ip}</code>"
    await m.answer("⏳ IP tahlil qilinmoqda...")
    lines = [header, ""]

    geo = await hc.json(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query")
    if geo and geo.get("status") == "success":
        lines.append("📍 <b>Geolokatsiya:</b>")
        lines.append(f"   Davlat: <b>{esc(geo.get('country'))}</b> ({esc(geo.get('countryCode'))})")
        if geo.get("regionName"):
            lines.append(f"   Hudud: {esc(geo.get('regionName'))}")
        if geo.get("city"):
            lines.append(f"   Shahar: <b>{esc(geo.get('city'))}</b>")
        if geo.get("zip"):
            lines.append(f"   PO indeks: {esc(geo.get('zip'))}")
        if geo.get("lat") and geo.get("lon"):
            lines.append(f"   🛰 Koordinata: <code>{geo['lat']:.4f}, {geo['lon']:.4f}</code>")
            lines.append(f"   🗺 Xarita: <a href='https://www.openstreetmap.org/?mlat={geo['lat']}&mlon={geo['lon']}#map=13/{geo['lat']}/{geo['lon']}'>OpenStreetMap</a>")
        if geo.get("timezone"):
            lines.append(f"   🕒 Vaqt mintaqasi: {esc(geo.get('timezone'))}")
        lines.append("")
        lines.append("🏢 <b>Operator:</b>")
        lines.append(f"   ISP: {esc(geo.get('isp'))}")
        if geo.get("org"):
            lines.append(f"   Org: {esc(geo.get('org'))}")
        if geo.get("as"):
            lines.append(f"   AS: {esc(geo.get('as'))}")
    else:
        lines.append("❌ Geolokatsiya aniqlanmadi (maxfiy IP yoki xizmat yetib bormadi).")

    w = whois_cli(ip)
    if w:
        net = _grep_whois(w, ["NetRange", "CIDR", "netname", "descr", "country", "OrgName"])
        if net:
            lines.append("")
            lines.append("🗂 <b>WHOIS:</b>")
            for k, v in net.items():
                lines.append(f"   {k}: {esc(v)}")

    lines.append("")
    lines.append("🛰 <b>Meteo (shahar bo'yicha, u yerda ob-havo):</b>")
    try:
        mt = await hc.json("https://api.open-meteo.com/v1/forecast",
                           params={"latitude": geo.get("lat"), "longitude": geo.get("lon"),
                                   "current_weather": "true"}, timeout=15)
        cw = (mt or {}).get("current_weather") or {}
        if cw:
            wh = {0: "☀️ ochiq", 1: "🌤 asosan ochiq", 2: "⛅ yarim bulut", 3: "☁️ bulut",
                  45: "🌫 tuman", 48: "🌫 qirovli tuman", 51: "🌦 yomg'ir", 61: "🌧 yomg'ir",
                  71: "🌨 qor", 80: "🌦 yomg'ir", 95: "⛈ momaqaldiroq"}.get(int(cw.get("weathercode", 0)) % 100, "🌡")
            lines.append(f"   {wh} {cw.get('temperature', '?')}°C, shamol {cw.get('windspeed', '?')} km/s")
        else:
            lines.append("   — aniqlanmadi —")
    except Exception:
        lines.append("   — aniqlanmadi —")

    lines.append("")
    open_ports = await scan_ports(ip)
    if open_ports:
        lines.append(f"🔓 <b>Ochiq portlar ({len(open_ports)}):</b>")
        for p, b in open_ports:
            bn = " — " + esc(b[:80]) if b else ""
            lines.append(f"   • <code>{p}</code>{bn}")
    else:
        lines.append("🔒 Ochiq portlar topilmadi (top-25 tekshirildi).")
    lines.append("<i>To'liq skan (65535 port) uchun Kali'da: nmap -p- " + esc(ip) + "</i>")
    record_search(m, "ip", q, ip, {"ip": ip, "geo": geo, "ports": open_ports})
    await reply(m, "\n".join(lines))


@router.message(Command("scan"))
@safe
async def scan_cmd(m):
    q = cmd_text(m).strip()
    if not q:
        await reply(m, "🔓 <b>Port scan:</b> <code>/scan 1.2.3.4</code>\nTop-25 xavfli port tekshiriladi (banner bilan).")
        return
    try:
        ip = str(ipaddress.ip_address(q))
    except ValueError:
        await reply(m, f"❌ <code>{esc(q)}</code> noto'g'ri IPv4/IPv6.")
        return
    await m.answer(f"⏳ <code>{ip}</code> portlari skanlanmoqda...")
    open_ports = await scan_ports(ip)
    if open_ports:
        out = [f"🔓 <b>Ochiq portlar:</b> <code>{esc(ip)}</code>", ""]
        for p, b in open_ports:
            bn = " — <code>" + esc(b[:80]) + "</code>" if b else ""
            out.append(f"   • <b>{p}</b>{bn}")
    else:
        out = [f"🔒 <code>{esc(ip)}</code> — top-25 portlar orasida ochiqlari yo'q."]
    record_search(m, "scan", ip, f"{len(open_ports)} ochiq port", {"ports": open_ports})
    await reply(m, "\n".join(out))


registry.reg(["ip"], "IP geolokatsiya / operator / port / ob-havo", "Tarmoq")
registry.reg(["scan"], "Top-25 port skaneri (banner bilan)", "Tarmoq")
