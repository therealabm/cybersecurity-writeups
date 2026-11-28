"""Language switcher — /lang with inline keyboard (10 languages)."""
from aiogram import F, Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message
from aiogram.utils.keyboard import InlineKeyboardBuilder

from core import db, i18n, registry
from core.base import lang_for, safe, tr

router = Router(name="lang")


def lang_kb(current: str):
    b = InlineKeyboardBuilder()
    for code in i18n.supported():
        name = i18n.lang_name(code)
        mark = "✅ " if code == current else ""
        b.button(text=f"{mark}{name}", callback_data=f"lang:{code}")
    b.adjust(2)
    return b.as_markup()


@router.message(Command("lang"))
@safe
async def lang_cmd(m: Message):
    cur = lang_for(m)
    await m.answer(
        tr(m, "lang_prompt") + "\n\n" + tr(m, "lang_current", lang=i18n.lang_name(cur)),
        reply_markup=lang_kb(cur))


@router.callback_query(F.data.startswith("lang:"))
@safe
async def lang_cb(cb: CallbackQuery):
    code = cb.data.split(":", 1)[1]
    if code not in i18n.supported():
        code = i18n.DEFAULT_LANG
    uid = cb.from_user.id
    db.set_lang(uid, code)
    if cb.message:
        try:
            await cb.message.edit_text(
                i18n.t(code, "lang_set", lang=i18n.lang_name(code)) + "\n" + i18n.t(code, "lang_done"),
                reply_markup=lang_kb(code))
        except Exception:
            pass
    try:
        await cb.answer(i18n.t(code, "lang_ok", lang=i18n.lang_name(code)))
    except Exception:
        pass




