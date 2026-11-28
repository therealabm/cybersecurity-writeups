#!/usr/bin/env python3
"""APEX OSINT v3.0 — keyless Telegram OSINT bot (aiogram 3), 10 languages."""
import asyncio
import logging
import sys
from logging.handlers import RotatingFileHandler

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramAPIError
from aiogram.types import BotCommand

from config import BOT_BY, BOT_NAME, LOG_DIR, LOG_FILE, OWNER_ID, TOKEN

# ---------- logging ----------
LOG_DIR.mkdir(parents=True, exist_ok=True)
for p in (LOG_DIR, LOG_FILE.parent):
    p.mkdir(parents=True, exist_ok=True)

_root = logging.getLogger()
_root.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
_fh = RotatingFileHandler(LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
_fh.setFormatter(_fmt)
_root.addHandler(_fh)
if sys.stdout.isatty():
    _sh = logging.StreamHandler(sys.stdout)
    _sh.setFormatter(_fmt)
    _root.addHandler(_sh)
logging.getLogger("aiogram").setLevel(logging.WARNING)
log = logging.getLogger("apex")

from core import ME_ID, db, i18n, registry  # noqa: E402

# ---------- routers ----------
from modules import (chain, crypto, domain_osint, email, exif, instagram,  # noqa: E402
                     ip_osint, lang, name, passwords, phone, search_dork, system,
                     telegram_osint, username, watchdog, web_osint)

bot = Bot(TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
dp = Dispatcher()

dp.include_router(system.router)
dp.include_router(lang.router)
dp.include_router(watchdog.router)
dp.include_router(chain.router)
dp.include_router(name.router)
dp.include_router(username.router)
dp.include_router(instagram.router)
dp.include_router(telegram_osint.router)
dp.include_router(phone.router)
dp.include_router(email.router)
dp.include_router(ip_osint.router)
dp.include_router(domain_osint.router)
dp.include_router(web_osint.router)
dp.include_router(search_dork.router)
dp.include_router(passwords.router)
dp.include_router(exif.router)
dp.include_router(crypto.router)


async def set_bot_commands():
    """Register the command menu in all 10 languages."""
    entries = [(e["cmds"][0], e["desc"]) for e in registry.HELP if e["cmds"]]
    base = [BotCommand(command=c, description=i18n.t("en", d)[:255]) for c, d in entries]
    try:
        await bot.set_my_commands(base)
    except TelegramAPIError:
        pass
    for code in i18n.supported():
        cmds = [BotCommand(command=c, description=i18n.t(code, d)[:255]) for c, d in entries]
        try:
            await bot.set_my_commands(cmds, language_code=code)
        except TelegramAPIError:
            log.warning("set_my_commands failed for %s", code)


async def notify_owner_startup():
    """Notify the owner (if known) that the bot started."""
    oid = OWNER_ID or db.owner_id()
    if not oid:
        return
    lang = db.get_lang(oid) or "en"
    try:
        await bot.send_message(
            oid,
            i18n.t(lang, "boot_msg", name=BOT_NAME, ver="v3.0", by=BOT_BY))
    except TelegramAPIError:
        pass


async def main():
    global ME_ID  # noqa: PLW0603
    i18n.load()
    db.init()

    me = await bot.get_me()
    ME_ID = me.id
    log.info("BOT_OK @%s id=%s name=%s", me.username, me.id, me.first_name)

    await set_bot_commands()
    await notify_owner_startup()

    log.info("polling boshlandi...")
    await dp.start_polling(bot, drop_pending_updates=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        log.info("to'xtatildi.")
    except Exception:
        log.exception("fatal error")
        sys.exit(1)

