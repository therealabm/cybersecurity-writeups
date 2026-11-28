"""System control: /start, /help, /stats, /log, inline menu (i18n)."""
from aiogram import F, Router
from aiogram.filters import Command, CommandStart
from aiogram.types import CallbackQuery, InlineKeyboardBuilder, InlineKeyboardMarkup

from config import BOT_BY, BOT_NAME, LOG_FILE
from core import db, i18n, registry
from core.base import esc, lang_for, reply, safe, tr

router = Router(name="system")

CATS = [
    ("manage", "⚙️"),
    ("osint", "👤"),
    ("telegram", "📲"),
    ("net", "🌐"),
    ("social", "📸"),
    ("search", "🔎"),
    ("passwords", "🔑"),
    ("files", "🖼"),
    ("crypto", "₿"),
    ("watchdog", "📋"),
    ("super", "🕵️"),
]


def menu_kb() -> InlineKeyboardMarkup:
    b = InlineKeyboardBuilder()
    for key, emo in CATS:
        label = i18n.t("en", "cat_" + key)
        b.button(text=f"{emo} {label}", callback_data=f"menu:{key}")
    b.adjust(2)
    return b.as_markup()


@router.message(CommandStart())
@safe
async def start_cmd(m):
    uid = m.from_user.id if m.from_user else 0
    un = m.from_user.username if m.from_user else ""
    fn = m.from_user.first_name if m.from_user else ""
    db.ensure_user(uid, un or "", fn or "")
    if db.owner_id() == 0:
        db.set_owner_if_empty(uid, un or "", fn or "")
    owner_note = tr(m, "owner_note") if db.is_owner(uid) else ""
    await m.answer(
        tr(m, "start_title", name=BOT_NAME, ver="v3.0", by=BOT_BY)
        + tr(m, "start_intro") + "\n"
        + tr(m, "start_person") + "\n"
        + tr(m, "start_telegram") + "\n"
        + tr(m, "start_net") + "\n"
        + tr(m, "start_search") + "\n"
        + tr(m, "start_passwords") + "\n"
        + tr(m, "start_crypto") + "\n"
        + tr(m, "start_files") + "\n"
        + tr(m, "start_super") + "\n\n"
        + tr(m, "start_more") + owner_note)
    await m.answer(tr(m, "start_pick"), reply_markup=menu_kb())


@router.message(Command("help"))
@safe
async def help_cmd(m):
    await m.answer(registry.help_text(lang_for(m)), disable_web_page_preview=True)


@router.message(Command("stats"))
@safe
async def stats_cmd(m):
    st = db.stats()
    await m.answer(
        tr(m, "stats_title") + "\n\n"
        + tr(m, "stats_users", n=st["users"]) + "\n"
        + tr(m, "stats_searches", n=st["searches"]) + "\n"
        + tr(m, "stats_groups", n=st["groups"]) + "\n"
        + tr(m, "stats_messages", n=st["messages"]))


@router.message(Command("log"))
@safe
async def log_cmd(m):
    if not db.is_owner(m.from_user.id if m.from_user else 0):
        await reply(m, tr(m, "log_no_rights"))
        return
    try:
        data = LOG_FILE.read_bytes()[-200000:]
    except Exception:
        await reply(m, tr(m, "log_missing"))
        return
    from aiogram.types import BufferedInputFile
    await m.answer_document(BufferedInputFile(data, filename="apex.log"),
                            caption=tr(m, "log_caption"))


@router.callback_query(F.data.startswith("menu:"))
@safe
async def menu_cb(cb: CallbackQuery):
    key = cb.data.split(":", 1)[1]
    lang = lang_for(cb.message) if cb.message else "en"
    lines = [i18n.t(lang, "menu_section_fmt", cat=i18n.t(lang, "cat_" + key)), ""]
    for e in registry.HELP:
        if e["cat"] == key:
            cmds = " ".join(f"<code>/{c}</code>" for c in e["cmds"])
            lines.append(f"• {cmds} — {esc(i18n.t(lang, e['desc']))}")
    lines.append("")
    lines.append(i18n.t(lang, "menu_sections_lbl"))
    b = InlineKeyboardBuilder()
    for k, emo in CATS:
        b.button(text=f"{emo} {i18n.t(lang, 'cat_' + k)}", callback_data=f"menu:{k}")
    b.adjust(2)
    try:
        await cb.message.edit_text("\n".join(lines), reply_markup=b.as_markup(),
                                   disable_web_page_preview=True)
    except Exception:
        await cb.answer()


registry.reg(["start"], "desc_start", "manage")
registry.reg(["help"], "desc_help", "manage")
registry.reg(["lang"], "desc_lang", "manage")
registry.reg(["stats"], "desc_stats", "manage")
registry.reg(["log"], "desc_log", "manage")

