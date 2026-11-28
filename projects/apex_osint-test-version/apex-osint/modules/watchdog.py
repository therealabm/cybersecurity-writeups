"""WATCHDOG — bot guruhda admin bo'lsa, xabarlarni yozib boradi.

/watch on | off | status      — guruhda kuzatuvni yoqish/o'chirish
/user ID yoki username        — shaxs qaysi guruhlarda yozgan (bazadan)
/top [N]                      — guruhdagi eng faol ishtirokchilar
Bot guruhga qo'shilganda xabar tashlanadi va agar bot admin bo'lsa kuzatuv avtomatik yoqiladi.
"""
from aiogram import Router
from aiogram.filters import Command
from aiogram.types import ChatMemberUpdated, Message

from core import db, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="watchdog")


@router.message(Command("watch"))
@safe
async def watch_cmd(m: Message):
    if m.chat.type not in ("group", "supergroup"):
        await reply(m, "📋 <b>/watch</b> faqat guruhlarda ishlaydi.\n\nBotni guruhga admin qilib qo'shing, so'ng guruhda <code>/watch on</code> — shu paytdan boshlab har bir xabar bazaga yoziladi: kim qaysi guruhda, qachon, nima yozgan.")
        return
    uid = m.from_user.id if m.from_user else 0
    arg = cmd_text(m).strip().lower()
    if not arg:
        st = db.watch_state(m.chat.id)
        await reply(m, f"📋 Kuzatuv: <b>{'yoqilgan ✅' if st else 'o\'chirilgan ❌'}</b>\n<code>/watch on</code> yoki <code>/watch off</code>")
        return
    if not db.is_owner(uid):
        # guruhda haqiqiy adminlikni tekshirish
        ok = False
        try:
            me = await m.bot.get_chat_member(m.chat.id, m.from_user.id)
            from aiogram.enums import ChatMemberStatus
            ok = me.status in (ChatMemberStatus.ADMINISTRATOR, ChatMemberStatus.CREATOR)
        except Exception:
            ok = False
        if not ok:
            await reply(m, "⛔ Faqat guruh egasi/admini kuzatuvni boshqara oladi.")
            return
    if arg in ("on", "yoq"):
        # bot adminligini tekshirish
        try:
            from core import ME_ID
            me = await m.bot.get_chat_member(m.chat.id, ME_ID)
            from aiogram.enums import ChatMemberStatus
            if me.status not in (ChatMemberStatus.ADMINISTRATOR, ChatMemberStatus.CREATOR):
                await reply(m, "⚠️ Bot guruhda admin EMAS. Kuzatuv ikkinchi darajali ishlaydi (faqat ochiq xabarlar).\nAdmin qilish: Guruh sozlamalari → Administratorlar → @osintapex_bot → 'Xabarlarni o'qish' yoqish.")
        except Exception:
            pass
        db.watch_set(m.chat.id, m.chat.title or "", True)
        await reply(m, "✅ <b>Kuzatuv yoqildi!</b>\nEndi barcha xabarlar ma'lumotlar bazasiga yozilmoqda.\n\n• <code>/user ID</code> yoki <code>/user @username</code> — shaxs faolligi\n• <code>/top</code> — eng faollar\n• <code>/watch off</code> — o'chirish")
    elif arg in ("off", "oqir"):
        db.watch_set(m.chat.id, m.chat.title or "", False)
        await reply(m, "❌ Kuzatuv o'chirildi. Yangi xabarlar yozilmaydi (eski tarix bazada qoladi).")
    elif arg == "status" or arg == "holat":
        st = db.watch_state(m.chat.id)
        await reply(m, f"📋 Guruh: <b>{esc(m.chat.title or '?')}</b>\nKuzatuv: <b>{'yoqilgan ✅' if st else 'o\'chirilgan ❌'}</b>")


@router.message(Command("user"))
@safe
async def user_cmd(m: Message):
    q = cmd_text(m).strip()
    if not q:
        # reply qilingan xabardan foydalanuvchi
        if m.reply_to_message and m.reply_to_message.from_user:
            uid = m.reply_to_message.from_user.id
            un = m.reply_to_message.from_user.username or ""
        else:
            await reply(m, "👤 <b>Faollik:</b>\n<code>/user 123456789</code> — ID bo'yicha\n<code>/user @username</code> — username bo'yicha\n<code>/user adminabdu</code>\n\nQaysi guruhda, qachon, necha marta yozgan — batafsil.\n<i>Faqat kuzatuv yoqilgan guruhlardagi xabarlar hisobga olinadi.</i>")
            return
    else:
        if q.startswith("@"):
            rows = db.resolve_user_by_username(q[1:].lower())
            if rows:
                uid = rows[0]["user_id"]
                un = q[1:]
            else:
                uid = 0
                un = ""
        else:
            try:
                uid = int(q)
            except ValueError:
                rows = db.resolve_user_by_username(q.lower())
                if rows:
                    uid = rows[0]["user_id"]
                    un = q
                else:
                    uid = 0
                    un = ""
    if not uid:
        await reply(m, f"❌ <code>{esc(q)}</code> kuzatuv bazasida topilmadi. Bu shaxs hali <b>/watch</b> yoqilgan guruhda yozmagan .")
        return
    act = db.user_activity(uid)
    if not act:
        await reply(m, f"❌ ID <code>{uid}</code> bo'yicha faollik topilmadi.")
        return
    uname = un or (act[0]["username"] or "")
    lines = [f"👤 <b>SHaxs FAOLIYATI</b> <code>{esc(uname) if uname else uid}</code>", ""]
    total = sum(r["cnt"] for r in act)
    lines.append(f"Jami xabarlar: <b>{total}</b> | Guruhlar: <b>{len(act)}</b>")
    lines.append("")
    for r in act:
        lines.append(f"• <b>{esc(r['chat_title'] or r['chat_id'])}</b>")
        lines.append(f"   Xabarlar: <b>{r['cnt']}</b> | Birinchi: {esc(r['first_seen'] or '?')} | So'nggi: {esc(r['last_seen'] or '?')}")
    lines.append("")
    lines.append("<i>To'liq matnlarni ko'rish: /last @username</i>")
    record_search(m, "user", str(uid), f"{total} xabar", {"activity": [dict(r) for r in act]})
    await reply(m, "\n".join(lines))


@router.message(Command("last"))
@safe
async def last_cmd(m: Message):
    q = cmd_text(m).strip().lstrip("@")
    if not q:
        await reply(m, "📜 <b>So'nggi xabarlar:</b>\n<code>/last @username</code> — shaxsning kuzatilgan xabarlari matnlari.")
        return
    rows = db.resolve_user_by_username(q.lower())
    if not rows:
        await reply(m, f"❌ <code>@{esc(q)}</code> bazada topilmadi.")
        return
    uid = rows[0]["user_id"]
    from core import db as _db
    msgs = _db._q("SELECT chat_title,message_text,mid,ts FROM watch_messages WHERE user_id=? ORDER BY id DESC LIMIT 10", (uid,))
    if not msgs:
        await reply(m, "❌ Xabarlar topilmadi.")
        return
    out = [f"📜 <b>So'nggi xabarlar:</b> <code>@{esc(q)}</code>", ""]
    for r in msgs:
        txt = (r["message_text"] or "(media / bo'sh)")[:280]
        out.append(f"<b>{esc(r['chat_title'] or '?')}</b> [{esc(r['ts'] or '')}]\n{esc(txt)}")
        out.append("")
    out.append("<i>Faqat /watch yoqilgan guruhlardagi xabarlar.</i>")
    await reply(m, "\n".join(out))


@router.message(Command("top"))
@safe
async def top_cmd(m: Message):
    if m.chat.type not in ("group", "supergroup"):
        await reply(m, "📊 <b>/top</b> faqat guruhlarda ishlaydi — eng faol ishtirokchilar.")
        return
    arg = cmd_text(m).strip()
    try:
        n = int(arg) if arg else 10
    except ValueError:
        n = 10
    n = max(3, min(n, 20))
    rows = db.chat_top(m.chat.id, n)
    if not rows:
        await reply(m, f"📊 {esc(m.chat.title or 'guruh')} da kuzatilgan xabarlar yo'q. <code>/watch on</code> bosing.")
        return
    out = [f"📊 <b>Eng faol {n}:</b> {esc(m.chat.title or '')}", ""]
    total = sum(r["cnt"] for r in rows)
    for i, r in enumerate(rows, 1):
        pct = r["cnt"] / total * 100 if total else 0
        name = r["first_name"] or r["username"] or r["user_id"]
        un = f" (@{r['username']})" if r["username"] else ""
        out.append(f"{i}. <b>{esc(name)}</b>{esc(un)} — {r['cnt']} xabar ({pct:.0f}%)")
    out.append("")
    out.append(f"<i>Jami bazada: {total} xabar</i>")
    await reply(m, "\n".join(out))


# ---- xabarlarni yozib borish ----
@router.message(lambda m: m.chat.type in ("group", "supergroup") and m.from_user is not None and not m.from_user.is_bot)
async def on_group_message(m: Message):
    try:
        if not db.watch_state(m.chat.id):
            return
        uid = m.from_user.id
        un = (m.from_user.username or "").lower()
        fn = m.from_user.first_name or ""
        txt = m.text or m.caption or ""
        if not txt:
            # media matni
            if m.sticker:
                txt = "[stiker]"
            elif m.photo:
                txt = "[rasm]"
            elif m.document:
                txt = "[fayl] " + (m.document.file_name or "")
            else:
                txt = "[media]"
        db.add_watch_message(m.chat.id, m.chat.title or "", uid, un, fn, m.message_id, txt)
        db.ensure_user(uid, un, fn)
    except Exception:
        pass


# ---- bot guruhga qo'shilganda ----
@router.my_chat_member()
async def on_my_chat_member(ev: ChatMemberUpdated):
    try:
        if ev.chat.type not in ("group", "supergroup"):
            return
        from aiogram.enums import ChatMemberStatus
        was = ev.old_chat_member.status
        now = ev.new_chat_member.status
        if now in (ChatMemberStatus.MEMBER, ChatMemberStatus.ADMINISTRATOR, ChatMemberStatus.CREATOR) and was in (ChatMemberStatus.LEFT, ChatMemberStatus.KICKED, ChatMemberStatus.RESTRICTED):
            db.watch_set(ev.chat.id, ev.chat.title or "", True)
            await ev.bot.send_message(ev.chat.id,
                "👋 <b>APEX OSINT</b> guruhda!\n\n"
                "Kuzatuv <b>avtomatik yoqildi</b> ✅ — endi xabarlar bazaga yoziladi.\n\n"
                "• <code>/watch off</code> — o'chirish\n• <code>/watch status</code> — holat\n"
                "• <code>/top</code> — eng faol ishtirokchilar\n• <code>/user @username</code> — faollik\n\n"
                "<i>Full kuzatuv uchun botni administrator qiling.</i>")
    except Exception:
        pass


registry.reg(["watch"], "Guruh kuzatuvi: on/off/status (admin)", "Watchdog")
registry.reg(["user"], "Shaxsning qaysi guruhlarda faolligini ko'rsatish", "Watchdog")
registry.reg(["last"], "Shaxsning so'nggi xabarlari", "Watchdog")
registry.reg(["top"], "Guruhdagi eng faol ishtirokchilar", "Watchdog")
