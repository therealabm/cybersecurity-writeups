"""Telefon raqam OSINT — davlat, hudud, operator, format (kalitsiz, offline)."""
import re

from aiogram import Router
from aiogram.filters import Command
import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, number_type, timezone as pntz

from core import db, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="phone")

TYPE_NAMES = {
    PhoneNumberType.MOBILE: "📱 Mobil",
    PhoneNumberType.FIXED_LINE: "🏠 Statsionar",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "🏠/📱 Aralash",
    PhoneNumberType.TOLL_FREE: "🆓 Bepul (toll-free)",
    PhoneNumberType.PREMIUM_RATE: "💠 Premium",
    PhoneNumberType.SHARED_COST: "🔁 Umumiy xarajat",
    PhoneNumberType.VOIP: "💬 VoIP",
    PhoneNumberType.PAGER: "📟 Peyjer",
    PhoneNumberType.UAN: "🌀 UAN",
    PhoneNumberType.UNKNOWN: "❓ Noma'lum",
}


def clean_phone(raw: str) -> str:
    return re.sub(r"[\s\-()]", "", raw)


def phone_lookup(raw: str) -> str:
    raw = clean_phone(raw)
    num = phonenumbers.parse(raw, None)
    valid = phonenumbers.is_valid_number(num)
    possible = phonenumbers.is_possible_number(num)
    lines = [
        "☎️ <b>TELEFON RAQAM OSINT</b>",
        f"<pre>{esc(phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164))}</pre>",
        "",
        f"🌍 Davlat: <b>{esc(geocoder.description_for_number(num, 'ru') or 'noma\'lum')}</b> ({num.country_code} ...)",
    ]
    region = geocoder.description_for_number(num, "ru")
    lines.append(f"📍 Davlat (EN): <code>{esc(num.country_code)}</code>")
    lines.append(f"🏙 Hudud/operator: <code>{esc(geocoder.description_for_number(num, 'en'))}</code>")
    op = carrier.name_for_number(num, "en")
    lines.append(f"📡 Operator: <code>{esc(op) if op else 'aniqlanmadi'}</code>")
    tz = pntz.time_zones_for_number(num)
    lines.append(f"🕒 Vaqt mintaqasi: <code>{esc(', '.join(tz) if tz else '-')}</code>")
    lines.append(f"📊 Turi: <code>{esc(TYPE_NAMES.get(number_type(num), '?'))}</code>")
    lines.append("")
    lines.append(f"✅ Yaroqli raqam: <b>{'HA' if valid else 'YO\'Q'}</b>   """
                 f"🔧 Mumkin raqam: <b>{'HA' if possible else 'YO\'Q'}</b>")
    lines.append("")
    lines.append("📞 Xalqaro: <code>" + esc(phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)) + "</code>")
    lines.append("🔢 Milliy: <code>" + esc(phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)) + "</code>")
    lines.append("🧾 Raqam: <code>" + esc(str(num.national_number)) + "</code>")
    lines.append("")
    lines.append("<i>Keyingi qadamlar:</i>")
    lines.append("• /search — raqam bo'yicha ochiq manbalarda qidirish")
    lines.append("• /dork phone <b>raqam</b> — dorklar generatsiyasi")
    lines.append("• /chain <b>raqam</b> — to'liq OSINT profili")
    meta = {
        "e164": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164),
        "country": num.country_code, "valid": valid, "possible": possible,
        "carrier": op, "timezone": list(tz),
    }
    return "\n".join(lines), meta


@router.message(Command("phone"))
@safe
async def phone_cmd(m):
    raw = cmd_text(m)
    if not raw:
        await reply(m, "☎️ <b>Telefon OSINT:</b>\n<code>/phone +998901234567</code>\n\nRaqam formatiga e'tibor bering: <code>+</code> va davlat kodi bilan.")
        return
    try:
        txt, meta = phone_lookup(raw)
    except Exception as e:
        await reply(m, f"❌ Raqamni tahlil qilib bo'lmadi: <i>{esc(str(e))}</i>\nFormat: <code>/phone +998901234567</code>")
        return
    record_search(m, "phone", raw, meta.get("e164", ""), meta)
    await reply(m, txt)


registry.reg(["phone"], "Telefon raqam tahlili (davlat/hudud/operator)", "OSINT")
