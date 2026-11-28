"""i18n engine — 10 languages with English fallback.

Catalog files: i18n/{lang}.json  (e.g. i18n/en.json, i18n/uz.json)
Language codes: en uz ru tr ar es fr de hi zh
Auto-resolves Telegram `language_code` to the nearest supported locale.
"""
import json
import threading
from pathlib import Path

from config import BASE_DIR

DEFAULT_LANG = "en"
LANGS = ["en", "uz", "ru", "tr", "ar", "es", "fr", "de", "hi", "zh"]

# Native language names (shown in /lang menu and docs)
LANG_NAMES = {
    "en": "🇬🇧 English",
    "uz": "🇺🇿 O'zbekcha",
    "ru": "🇷🇺 Русский",
    "tr": "🇹🇷 Türkçe",
    "ar": "🇸🇦 العربية",
    "es": "🇪🇸 Español",
    "fr": "🇫🇷 Français",
    "de": "🇩🇪 Deutsch",
    "hi": "🇮🇳 हिन्दी",
    "zh": "🇨🇳 中文 (简体)",
}

# Telegram language_code -> supported code
_TEL_MAP = {
    "en": "en", "en-us": "en", "en-gb": "en",
    "uz": "uz", "uz-latn": "uz", "uz-cyrl": "uz",
    "ru": "ru", "ru-ua": "ru", "uk": "ru",
    "tr": "tr", "az": "tr", "kk": "tr",
    "ar": "ar", "fa": "ar", "ur": "ar",
    "es": "es", "pt": "es", "pt-br": "es", "it": "es",
    "fr": "fr",
    "de": "de", "nl": "de",
    "hi": "hi", "ne": "hi",
    "zh": "zh", "zh-cn": "zh", "zh-hans": "zh", "zh-hant": "zh", "zh-tw": "zh",
}

_tr = {}            # lang -> {key: text}
_tr_lock = threading.Lock()


def load(i18n_dir: Path | None = None):
    """Load all i18n/*.json files. Missing keys fall back to English."""
    d = i18n_dir or (BASE_DIR / "i18n")
    files = sorted(d.glob("*.json")) if d.is_dir() else [Path(d)]
    loaded = {}
    for f in files:
        lang = f.stem
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                loaded[lang] = data
        except Exception:
            loaded[lang] = {}
    with _tr_lock:
        _tr.clear()
        _tr.update(loaded)
        _tr.setdefault(DEFAULT_LANG, {})
    return sorted(loaded.keys())


def resolve_tel(lang_code: str | None) -> str:
    """Telegram language_code -> nearest supported lang."""
    if not lang_code:
        return DEFAULT_LANG
    return _TEL_MAP.get((lang_code or "").lower().strip(), DEFAULT_LANG)


def supported() -> list:
    return list(LANGS)


def t(lang: str, key: str, **fmt) -> str:
    """Translate key for lang; fallback english -> key. `fmt` fills {placeholders}."""
    if not _tr:
        load()
    lang = lang if lang in _tr else DEFAULT_LANG
    txt = _tr.get(lang, {}).get(key) or _tr.get(DEFAULT_LANG, {}).get(key) or key
    if fmt:
        try:
            txt = txt.format(**fmt)
        except Exception:
            pass
    return txt


def t_lang(lang: str, data_key: str) -> str:
    """Shortcut used by tests/scripts."""
    return t(lang, data_key)


def lang_name(code: str) -> str:
    return LANG_NAMES.get(code, code)


def missing_keys() -> list:
    """Keys present in English catalog but missing in any other language."""
    en = _tr.get(DEFAULT_LANG, {})
    out = []
    for k in en:
        for lang in LANGS:
            if lang != DEFAULT_LANG and not _tr.get(lang, {}).get(k, "").strip():
                out.append((lang, k))
    return out


