"""Parol OSINT — xesh turini aniqlash, HIBP (kalitsiz), parol generator."""
import hashlib
import random
import re
import secrets
import string

from aiogram import Router
from aiogram.filters import Command

from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="passwords")

HASH_SIGS = [
    (re.compile(r"^[a-fA-F0-9]{32}$"), "MD5", "md5"),
    (re.compile(r"^[a-fA-F0-9]{40}$"), "SHA1 / MySQL5 / SHA-1", "sha1"),
    (re.compile(r"^[a-fA-F0-9]{56}$"), "SHA224", "sha224"),
    (re.compile(r"^[a-fA-F0-9]{64}$"), "SHA256 (zamonaviy)", "sha256"),
    (re.compile(r"^[a-fA-F0-9]{96}$"), "SHA384", "sha384"),
    (re.compile(r"^[a-fA-F0-9]{128}$"), "SHA512", "sha512"),
    (re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"), "bcrypt", "bcrypt"),
    (re.compile(r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"), "sha512crypt", "crypt"),
    (re.compile(r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$"), "sha256crypt", "crypt"),
    (re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"), "MD5-crypt", "crypt"),
    (re.compile(r"^\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"), "Apache MD5", "aprmd5"),
    (re.compile(r"^[a-fA-F0-9]{16}$"), "MySQL 3.x / DES?", "mysql"),
    (re.compile(r"^\*[A-F0-9]{40}$"), "MySQL 4.1+ SHA1", "mysql-sha1"),
    (re.compile(r"^[a-fA-F0-9]{34}$"), "NTLM? (32?) / MD5-ish", "ntlm?"),
    (re.compile(r"^0x[a-fA-F0-9]{64}$"), "Ethereum xesh", "eth"),
]


def identify_hash(h: str) -> list:
    h = h.strip()
    found = [name for pat, name, _ in HASH_SIGS if pat.match(h)]
    if h.startswith("$2") and not found:
        found.append("bcrypt ($2*)")
    return found



async def hibp_async(s: str):
    """HIBP k-anonim: sha1 prefix + suffix taqqoslash. (count, range_count)"""
    h = hashlib.sha1(s.encode()).hexdigest().upper()
    first5 = h[:5]
    r = await hc.get(f"https://api.pwnedpasswords.com/range/{first5}", timeout=15)
    if r is None or r.status_code != 200:
        return None, r.status_code if r else -1
    for line in r.text.splitlines():
        suf, cnt = line.split(":", 1)
        if suf == h[5:]:
            return int(cnt), 1
    return 0, 1


CHECK_WORDS = ["password", "123456", "qwerty", "admin", "letmein", "111111", "iloveyou", "abc123"]


async def check_password(s: str) -> str:
    s = s.strip()
    if not s:
        raise ValueError("bo'sh parol")
    low = s.lower()
    lines = [f"🔑 <b>PAROL TAHLILI</b>", ""]
    if low in CHECK_WORDS:
        lines.append("❌ <b>JUDA ZAIF</b> — top-100 eng keng tarqalgan parollar ichida!")
    n, st = await hibp_async(s)
    if n is None:
        lines.append("⚠️ HIBP serveriga ulanishda xato (cheklangan tarmoq?) — o'chirib yuborish holatini bilish imkoni yo'q.")
    elif n > 0:
        lines.append(f"🚨 <b>BU PAROL OCHIQ BAZADA {n} marta topilgan!</b> (Have I Been Pwned)")
        lines.append("⚠️ Darhol o'zgartiring — brute-force/xash-dict hujumlariga ochiq.")
    else:
        lines.append("✅ HIBP bazasida topilmadi (k-anonim tekshiruv).")
    lines.append("")
    lines.append("📊 <b>Baholash:</b>")
    strength = 0
    if len(s) >= 8:
        strength += 1
    if len(s) >= 14:
        strength += 1
    if re.search(r"[a-z]", s):
        strength += 1
    if re.search(r"[A-Z]", s):
        strength += 1
    if re.search(r"\d", s):
        strength += 1
    if re.search(r"[^A-Za-z0-9]", s):
        strength += 1
    bar = "█" * strength + "░" * (6 - strength)
    labels = {0: "noma'lum", 1: "zaif", 2: "zaif", 3: "o'rta", 4: "yaxshi", 5: "kuchli", 6: "juda kuchli 🔒"}
    lines.append(f"{bar} {labels[strength]} ({strength}/6)")
    lines.append(f"   Uzunlik: {len(s)} belgi")
    entropy = len(set(s)) and (len(s) * __import__("math").log2(max(1, len(set(s)))))
    lines.append(f"   Taxminiy entropy: ~{entropy:.0f} bit (shuncha yanglishish necha marta urinish)")
    lines.append("")
    lines.append("🧰 <b>Keyingi qadam:</b> /genpw — kuchli parol; /hash <b>xesh</b> — xesh turini aniqlash.")
    return "\n".join(lines)


@router.message(Command("pw"))
@safe
async def pw_cmd(m):
    s = cmd_text(m)
    if not s:
        await reply(m, "🔑 <b>Parol tekshiruvi:</b>\n<code>/pw parol</code>\n− HIBP bazasida (ochiq o'chirilishlar) tekshiriladi va kuchi baholanadi.")
        return
    if len(s) > 60:
        await reply(m, "❌ Judayam uzun — 60 belgidan oshmaydigan parol kiriting.")
        return
    await m.answer("⏳ HIBP tekshirilmoqda...")
    try:
        txt = await check_password(s)
    except Exception as e:
        await reply(m, f"❌ Xatolik: <i>{esc(str(e))}</i>")
        return
    record_search(m, "pw", "***", "HIBP tekshiruvi", {"len": len(s)})
    await reply(m, txt)


@router.message(Command("hash"))
@safe
async def hash_cmd(m):
    h = cmd_text(m).strip()
    if not h:
        await reply(m, "🧮 <b>Xesh tahlili:</b>\n<code>/hash 5f4dcc3b5aa765d61d8327deb882cf99</code>\n− xesh turi aniqlanadi va tekshiriladi.")
        return
    names = identify_hash(h)
    out = [f"🧮 <b>XESH TAHLILI</b> <code>{esc(h[:60])}</code>", ""]
    if names:
        out.append("Turi: " + " / ".join(f"<b>{esc(n)}</b>" for n in names))
    else:
        out.append("❌ Turi standart shablonlarga mos kelmadi. (bash ma'lumot: uzunligi " + str(len(h.strip())) + ")")
    out.append("")
    out.append("<i>Xeshni ochish (offline):</i>")
    out.append("1) <code>echo -n 'parol' | md5sum</code> — sinash")
    out.append("2) <code>john --format=raw-md5 xesh.txt</code>")
    out.append("3) <code>hashcat -m 0 xesh.txt /path/to/rockyou.txt</code>")
    out.append("")
    out.append("<code>hashcat</code> va <code>john</code> Kali'da oldindan o'rnatilgan.")
    record_search(m, "hash", h[:40], ", ".join(names) if names else "noma'lum", {"hash": h})
    await reply(m, "\n".join(out))


@router.message(Command("genpw"))
@safe
async def genpw_cmd(m):
    raw = cmd_text(m).strip()
    try:
        n = int(raw) if raw else 16
    except ValueError:
        await reply(m, "❌ <code>/genpw [uzunlik]</code> — masalan <code>/genpw 20</code>")
        return
    n = max(8, min(n, 64))
    pool = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    pw = ""
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(n))
        if (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw)
                and re.search(r"\d", pw) and re.search(r"[^A-Za-z0-9]", pw)):
            break
    await reply(m, f"🔐 <b>Kuchli parol ({n} belgi):</b>\n<pre>{esc(pw)}</pre>\n"
                   "<i>Katta-kichik harflar, raqam va maxsus belgi kiritilgan. Hech qaerga saqlanmadi.</i>")


registry.reg(["pw"], "Parolni HIBP bazasida tekshirish + kuch baholash", "Parollar")
registry.reg(["hash"], "Xesh turini aniqlash (yaqinlashtirilgan)", "Parollar")
registry.reg(["genpw"], "Kuchli parol generator", "Parollar")
