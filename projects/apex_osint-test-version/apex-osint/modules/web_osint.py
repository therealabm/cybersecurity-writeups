"""Web OSINT — veb-server tahlili, TLS sertifikat, texnologiyalar, robots.txt."""
import asyncio
import re
import ssl
from urllib.parse import urlparse

from aiogram import Router
from aiogram.filters import Command

from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="web")

ALIVE = {"http": None, "https": None, "final": None, "redirects": []}
CDN = ["cloudflare", "sucuri", "incapsula", "akamai", "fastly", "stackpath", "imperva", "ddos-guard"]

TECH_SIGS = [
    (re.compile(r"WordPress", re.I), "WordPress CMS"),
    (re.compile(r"wp-content", re.I), "WordPress CMS"),
    (re.compile(r"Joomla", re.I), "Joomla CMS"),
    (re.compile(r"Magento", re.I), "Magento"),
    (re.compile(r"Bitrix", re.I), "1C-Bitrix"),
    (re.compile(r"drupal", re.I), "Drupal"),
    (re.compile(r"ghost", re.I), "Ghost"),
    (re.compile(r"Wix", re.I), "Wix"),
    (re.compile(r"Shopify", re.I), "Shopify"),
    (re.compile(r"Tilda", re.I), "Tilda"),
    (re.compile(r"nginx", re.I), "Nginx"),
    (re.compile(r"Apache", re.I), "Apache"),
    (re.compile(r"openresty", re.I), "OpenResty"),
    (re.compile(r"LiteSpeed", re.I), "LiteSpeed"),
    (re.compile(r"caddy", re.I), "Caddy"),
    (re.compile(r"Rails", re.I), "Ruby on Rails"),
    (re.compile(r"Django", re.I), "Django (Python)"),
    (re.compile(r"Flask", re.I), "Flask"),
    (re.compile(r"Laravel", re.I), "Laravel (PHP)"),
    (re.compile(r"Symphony", re.I), "Symfony (PHP)"),
    (re.compile(r"ASP\.NET|IIS", re.I), "ASP.NET / IIS"),
    (re.compile(r"express", re.I), "Express (Node.js)"),
    (re.compile(r"Node\.js", re.I), "Node.js"),
    (re.compile(r"gunicorn", re.I), "Gunicorn (Python)"),
    (re.compile(r"Phusion Passenger", re.I), "Passenger"),
    (re.compile(r"PHP", re.I), "PHP"),
    (re.compile(r"jQuery", re.I), "jQuery"),
    (re.compile(r"Bootstrap", re.I), "Bootstrap"),
    (re.compile(r"React", re.I), "React"),
    (re.compile(r"vue", re.I), "Vue.js"),
    (re.compile(r"angular", re.I), "Angular"),
    (re.compile(r"Cloudflare", re.I), "Cloudflare CDN"),
    (re.compile(r"openresty", re.I), "OpenResty"),
]

HDR_NOTICE = {
    "strict-transport-security": "🛡 HSTS yoqilgan",
    "content-security-policy": "🛡 CSP yoqilgan",
    "x-frame-options": "🛡 X-Frame-Options yoqilgan",
    "x-content-type-options": "🛡 X-Content-Type-Options yoqilgan",
    "referrer-policy": "🛡 Referrer-Policy yoqilgan",
    "permissions-policy": "🛡 Permissions-Policy yoqilgan",
}


def serv_is_cdn(server: str) -> bool:
    return bool(server and any(x in server.lower() for x in CDN))


async def fetch_with_redirects(url: str, timeout: float = 15.0):
    """Yakuniy natija va redirect zanjirini qaytaradi."""
    resp = await hc.get(url, timeout=timeout, follow=True)
    if resp is None:
        return None, []
    chain = []
    hr = resp.history
    if hr:
        for h in hr:
            chain.append(f"{h.status_code} → {h.url}")
    return resp, chain


async def ssl_info(host: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), 8)
        cert = r.get_extra_info("peercert") or {}
        subj = dict(x[0] for x in cert.get("subject", ()))
        iss = dict(x[0] for x in cert.get("issuer", ()))
        not_after = cert.get("notAfter", "")
        return {"subject": subj.get("commonName", ""), "alt": cert.get("subjectAltName", []),
                "issuer": iss.get("organizationName", ""), "not_after": not_after,
                "valid": True}
    except Exception as e:
        return {"subject": "", "alt": [], "issuer": "", "not_after": "", "valid": False, "error": str(e)[:80]}


@router.message(Command("web"))
@safe
async def web_cmd(m):
    raw = cmd_text(m).strip()
    if not raw:
        await reply(m, "🌐 <b>Web OSINT:</b>\n<code>/web example.com</code> — veb-server, sarlavhalar, TLS, texnologiyalar, robots.txt.")
        return
    if "://" not in raw:
        raw = "https://" + raw
    u = urlparse(raw)
    if not u.netloc:
        await reply(m, f"❌ <code>{esc(raw)}</code> noto'g'ri URL.")
        return
    host = u.netloc.split(":")[0]
    await m.answer(f"⏳ <code>{esc(host)}</code> tekshirilmoqda...")
    lines = [f"🌐 <b>WEB OSINT</b> <code>{esc(host)}</code>", ""]

    # HTTPS
    resp, chain = await fetch_with_redirects("https://" + u.netloc + (u.path or "/"))
    proto = "https"
    if resp is None:
        resp, chain = await fetch_with_redirects("http://" + u.netloc + (u.path or "/"))
        proto = "http"
    if resp is not None:
        final = str(resp.url)
        lines.append(f"🔁 <b>Zanjir:</b> {proto.upper()} {resp.status_code} → <code>{esc(final[:130])}</code>")
        if chain:
            for c in chain[:5]:
                lines.append(f"   ↳ <i>{esc(c)}</i>")
        hdrs = resp.headers or {}
        server = hdrs.get("server", "") or ""
        lines.append(f"🏷 Server: <b>{esc(server) if server else 'yashiringan'}</b>")
        if serv_is_cdn(server):
            lines.append("🛡 CDN orqasida (Cloudflare/kabi) — haqiqiy IP oqish uchun pastdagi bosqichlardan foydalaning.")
        powered = hdrs.get("x-powered-by", "")
        if powered:
            lines.append(f"⚙️ X-Powered-By: <code>{esc(powered)}</code>")
        ct = hdrs.get("content-type", "")
        if ct:
            lines.append(f"📄 Content-Type: <code>{esc(ct[:80])}</code>")
        if hdrs.get("location"):
            pass
        sec = [v for k, v in HDR_NOTICE.items() if k in hdrs]
        if sec:
            lines.append("")
            lines.append(" | ".join(sec))
        else:
            lines.append("")
            lines.append("⚠️ Xavfsizlik sarlavhalari umuman topilmadi (HSTS/CSP/etc yo'q).")

        # Texnologiyalar
        body = ""
        try:
            body = resp.text[:200000]
        except Exception:
            pass
        blob = (server + " " + powered + " " + ct + " " + body[:50000]).lower()
        found = []
        for pat, name in TECH_SIGS:
            if pat.search(blob):
                found.append(name)
        if found:
            lines.append("")
            lines.append("🧰 <b>Texnologiyalar:</b> " + " ".join(f"<code>{esc(t)}</code>" for t in dict.fromkeys(found)[:12]))
        else:
            lines.append("")
            lines.append("🧰 <i>Texnologiya aniq aniqlanmadi (JS-heavy sayt bo'lishi mumkin).</i>")
    else:
        lines.append("❌ Saytga ulanish imkoni bo'lmadi.")

    # TLS
    tls = await ssl_info(host)
    lines.append("")
    lines.append("🔐 <b>TLS sertifikat:</b>")
    if tls["valid"]:
        lines.append(f"   Ega: <b>{esc(tls['subject'])}</b>")
        alt = tls["alt"]
        if alt:
            altn = [a[1] for a in alt if a[0] == "DNS"][:6]
            if altn:
                lines.append(f"   DNS: {esc(', '.join(altn))}")
        lines.append(f"   Beruvchi: <code>{esc(tls['issuer']) if tls['issuer'] else 'noma\'lum'}</code>")
        lines.append(f"   Amal qilish (notAfter): <code>{esc(tls['not_after'])}</code>")
    else:
        lines.append(f"   — TLS olib bo'lmadi ({esc(tls.get('error', '?'))}) —")

    # robots.txt / sitemap
    lines.append("")
    lines.append("🤖 <b>robots.txt:</b>")
    try:
        rr = await hc.get(f"https://{host}/robots.txt", timeout=12)
        if rr and rr.status_code < 400:
            rt = (rr.text or "")[:600]
            entries = [l for l in rt.splitlines() if l.strip() and not l.startswith("#")][:12]
            lines.append("   " + "\n   ".join("<code>" + esc(e) + "</code>" for e in entries) if entries else "   — bo'sh —")
        else:
            lines.append("   — yo'q/taqiqlangan —")
    except Exception:
        lines.append("   — xato —")

    lines.append("")
    lines.append("🎯 <b>Keyingi bosqichlar:</b>")
    lines.append("• Haqiqiy IP topish: /search \"" + esc(host) + "\" qaytarish, /ip, Certificate Transparency (/sub)")
    lines.append("• /hist — Wayback tarixidagi sahifalar")
    lines.append("• /domain — DNS + WHOIS")
    record_search(m, "web", host, f"HTTP {resp.status_code if resp else 'yo\'q'}", {"server": server, "tls": tls})
    await reply(m, "\n".join(lines))


registry.reg(["web"], "Veb-server tahlili + TLS + texnologiyalar", "Tarmoq")
