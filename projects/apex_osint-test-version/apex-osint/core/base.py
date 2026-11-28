"""Shared helpers: HTML-escape, message splitting, error guards."""
import functools
import html as _html
import logging

from aiogram.types import BufferedInputFile, Message

from core import db, i18n

log = logging.getLogger("apex")


def esc(s) -> str:
    return _html.escape(str(s), quote=False)


def chunk_text(text: str, size: int = 3900):
    parts, cur = [], ""
    for line in text.splitlines(keepends=True):
        if len(cur) + len(line) > size and cur:
            parts.append(cur)
            cur = ""
        cur += line
    if cur:
        parts.append(cur)
    return parts or [""]


async def reply(m: Message, text: str, **kw):
    kw.setdefault("disable_web_page_preview", True)
    for part in chunk_text(text):
        await m.answer(part, **kw)


def lang_for(m: Message) -> str:
    """Resolve the user's language (DB -> Telegram locale -> default)."""
    uid = (m.from_user or m.chat).id
    lang = db.get_lang(uid)
    if lang:
        return lang
    code = getattr(m.from_user, "language_code", "") or ""
    lang = i18n.resolve_tel(code)
    try:
        db.set_lang(uid, lang)
    except Exception:
        pass
    return lang


def tr(m: Message, key: str, **fmt) -> str:
    """Translate a catalog key for this message's author."""
    return i18n.t(lang_for(m), key, **fmt)


def cmd_text(m: Message) -> str:
    """Buyruqdan keyingi argumentni qaytaradi (bo'sh bo'lsa '')."""
    raw = (m.text or m.caption or "").strip()
    parts = raw.split(maxsplit=1)
    return parts[1].strip() if len(parts) > 1 else ""


def safe(h):
    """Handler xatolarini logga yozib, foydalanuvchiga qisqa xabar beradi."""
    @functools.wraps(h)
    async def wrapper(m: Message, *a, **k):
        try:
            return await h(m, *a, **k)
        except Exception as e:
            log.exception("handler error in %s", getattr(h, "__name__", "?"))
            try:
                await reply(m, tr(m, "err_generic", err=esc(str(e))))
            except Exception:
                pass
    return wrapper


async def send_file(m: Message, filename: str, content: bytes, caption: str = ""):
    await m.answer_document(BufferedInputFile(content, filename=filename),
                            caption=caption, disable_web_page_preview=True)


def record_search(m: Message, typ: str, query: str, summary: str, data: dict | None = None):
    try:
        uid = (m.from_user or m.chat).id
        un = m.from_user.username if m.from_user else None
        fn = m.from_user.first_name if m.from_user else None
        db.ensure_user(uid, un or "", fn or "")
        db.save_search(uid, typ, query, summary, data)
    except Exception:
        pass

