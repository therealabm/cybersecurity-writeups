"""HTTP mijoz — per-host rate limiting, UA almashish, HTML/JSON yordamchilari.
Barcha tashqi so'rovlar shu yerdan o'tadi. API kalit talab qilinmaydi.
"""
import asyncio
import logging
import random
import time
from urllib.parse import urlsplit

import httpx
from bs4 import BeautifulSoup

log = logging.getLogger("apex.hc")

UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
]

_client = None
_last = {}
_locks = {}
_sem = asyncio.Semaphore(14)
MIN_GAP = 0.9  # har bir host o'rtasida minimal pauza (sekund)


def _lock_for(host: str) -> asyncio.Lock:
    if host not in _locks:
        _locks[host] = asyncio.Lock()
    return _locks[host]


def _proxy_url():
    from config import PROXY
    return PROXY or None


async def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        proxy = _proxy_url()
        _client = httpx.AsyncClient(
            follow_redirects=True,
            timeout=20.0,
            proxy=proxy,
            limits=httpx.Limits(max_connections=25, max_keepalive_connections=10),
            headers={"Accept-Language": "en-US,en;q=0.9"},
        )
    return _client


async def get(url, headers=None, params=None, timeout=20.0, follow=True):
    host = urlsplit(url).netloc or "local"
    async with _sem:
        async with _lock_for(host):
            now = time.monotonic()
            wait = MIN_GAP - (now - _last.get(host, 0.0))
            if wait > 0:
                await asyncio.sleep(wait)
            _last[host] = time.monotonic()
            try:
                c = await client()
                hdrs = {"User-Agent": random.choice(UAS)}
                if headers:
                    hdrs.update(headers)
                return await c.get(url, headers=hdrs, params=params,
                                   timeout=timeout, follow_redirects=follow)
            except Exception as e:
                log.debug("GET fail %s -> %s", url, e)
                return None


async def text(url, **kw) -> str:
    r = await get(url, **kw)
    if r is None:
        return ""
    try:
        return r.text
    except Exception:
        return ""


async def json(url, **kw):
    r = await get(url, **kw)
    if r is None:
        return None
    try:
        return r.json()
    except Exception:
        return None


async def soup(url, **kw) -> BeautifulSoup:
    t = await text(url, **kw)
    return BeautifulSoup(t or "", "lxml")


def plain(s: str) -> str:
    if not s:
        return ""
    return BeautifulSoup(s, "lxml").get_text(" ", strip=True)
