"""SQLite lokal bazasi: foydalanuvchilar, qidiruvlar tarixi, watchdog ma'lumotlari."""
import sqlite3
import threading

from config import DB_PATH

DB_PATH.parent.mkdir(parents=True, exist_ok=True)
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  tg_id INTEGER UNIQUE,
  username TEXT DEFAULT '',
  first_name TEXT DEFAULT '',
  is_owner INTEGER DEFAULT 0,
  lang TEXT DEFAULT '',
  added TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS searches(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tg_id INTEGER,
  type TEXT,
  query TEXT,
  summary TEXT,
  result TEXT,
  ts TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS watch_groups(
  chat_id INTEGER PRIMARY KEY,
  title TEXT DEFAULT '',
  enabled INTEGER DEFAULT 0,
  added TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS watch_messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER,
  chat_title TEXT DEFAULT '',
  user_id INTEGER,
  username TEXT DEFAULT '',
  first_name TEXT DEFAULT '',
  mid INTEGER,
  message_text TEXT DEFAULT '',
  ts TEXT DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_wm_user ON watch_messages(user_id);
CREATE INDEX IF NOT EXISTS idx_wm_chat ON watch_messages(chat_id);
"""


def init():
    with sqlite3.connect(DB_PATH) as c:
        c.executescript(SCHEMA)
        # migratsiya: eski bazalarga `lang` ustunini qo'shish
        cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
        if "lang" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN lang TEXT DEFAULT ''")


def _exec(sql, args=()):
    with _lock:
        c = sqlite3.connect(DB_PATH, check_same_thread=False)
        try:
            c.execute(sql, args)
            c.commit()
        finally:
            c.close()


def _q(sql, args=()):
    with _lock:
        c = sqlite3.connect(DB_PATH, check_same_thread=False)
        c.row_factory = sqlite3.Row
        try:
            return c.execute(sql, args).fetchall()
        finally:
            c.close()


def _one(sql, args=()):
    rows = _q(sql, args)
    return rows[0] if rows else None


def ensure_user(tg_id, username="", first_name=""):
    _exec("INSERT OR IGNORE INTO users(tg_id, username, first_name) VALUES(?,?,?)",
          (tg_id, username, first_name))
    _exec("UPDATE users SET username=?, first_name=? WHERE tg_id=? AND (username='' OR username IS NULL)",
          (username, first_name, tg_id))


def owner_id():
    row = _one("SELECT tg_id FROM users WHERE is_owner=1 ORDER BY id LIMIT 1")
    return row["tg_id"] if row else 0


def set_owner_if_empty(tg_id, username="", first_name=""):
    if owner_id() == 0:
        _exec("UPDATE users SET is_owner=1 WHERE tg_id=?", (tg_id,))


def is_owner(tg_id):
    return owner_id() == tg_id


def stats():
    return {
        "users": _one("SELECT COUNT(*) c FROM users")["c"],
        "searches": _one("SELECT COUNT(*) c FROM searches")["c"],
        "groups": _one("SELECT COUNT(*) c FROM watch_groups WHERE enabled=1")["c"],
        "messages": _one("SELECT COUNT(*) c FROM watch_messages")["c"],
    }


def set_lang(tg_id, lang):
    if not lang:
        return
    _exec("UPDATE users SET lang=? WHERE tg_id=?", (lang, tg_id))


def get_lang(tg_id):
    row = _one("SELECT lang FROM users WHERE tg_id=?", (tg_id,))
    return (row["lang"] if row and row["lang"] else "") or ""


def save_search(tg_id, typ, query, summary, data: dict | None = None):
    import json as _json
    try:
        payload = _json.dumps(data or {}, ensure_ascii=False)[:200000]
    except Exception:
        payload = ""
    _exec("INSERT INTO searches(tg_id,type,query,summary,result) VALUES(?,?,?,?,?)",
          (tg_id, typ, query, summary, payload))


def last_searches(tg_id, n=10):
    return _q("SELECT type,query,summary,ts FROM searches WHERE tg_id=? ORDER BY id DESC LIMIT ?", (tg_id, n))


# ---------- Watchdog ----------

def watch_set(chat_id, title, on):
    _exec("INSERT INTO watch_groups(chat_id,title,enabled) VALUES(?,?,?) "
          "ON CONFLICT(chat_id) DO UPDATE SET title=excluded.title, enabled=excluded.enabled",
          (chat_id, title, 1 if on else 0))


def watch_state(chat_id):
    row = _one("SELECT enabled FROM watch_groups WHERE chat_id=?", (chat_id,))
    return bool(row and row["enabled"])


def watch_groups():
    return _q("SELECT chat_id,title,enabled FROM watch_groups ORDER BY enabled DESC, chat_id")


def add_watch_message(chat_id, chat_title, user_id, username, first_name, mid, txt):
    _exec("INSERT INTO watch_messages(chat_id,chat_title,user_id,username,first_name,mid,message_text)"
          " VALUES(?,?,?,?,?,?,?)",
          (chat_id, chat_title, user_id, username, first_name, mid, txt[:800]))


def user_activity(user_id):
    return _q("SELECT chat_title,chat_id,COUNT(*) cnt,MIN(ts) first_seen,MAX(ts) last_seen "
              "FROM watch_messages WHERE user_id=? GROUP BY chat_id ORDER BY cnt DESC", (user_id,))


def resolve_user_by_username(username):
    return _q("SELECT DISTINCT user_id,username,first_name FROM watch_messages WHERE username=? LIMIT 5",
              (username,))


def chat_top(chat_id, n=10):
    return _q("SELECT user_id,username,first_name,COUNT(*) cnt FROM watch_messages "
              "WHERE chat_id=? GROUP BY user_id ORDER BY cnt DESC LIMIT ?", (chat_id, n))

