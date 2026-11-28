"""Rasm METADATA (EXIF) OSINT — kamera, GPS (koordinata → manzil), vaqt."""
import os
import re

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import Message
from PIL import Image, ExifTags
from PIL.ExifTags import GPSTAGS

from config import TMP_DIR
from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="exif")

ALLOWED_EXT = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".bmp", ".heic"}


def _gps_dms(val):
    try:
        d = float(val[0]); m = float(val[1]); s = float(val[2])
        return d + m / 60.0 + s / 3600.0
    except Exception:
        return None


async def _reverse_geo(lat: float, lon: float) -> str:
    try:
        r = await hc.get("https://api.bigdatacloud.net/data/reverse-geocode-client",
                         params={"latitude": lat, "longitude": lon, "localityLanguage": "en"}, timeout=15)
        j = r.json() if r and r.status_code == 200 else {}
        if not j:
            return ""
        parts = [j.get("city") or j.get("locality") or "", j.get("principalSubdivision") or "", j.get("countryName") or ""]
        return ", ".join(x for x in parts if x) or ""
    except Exception:
        return ""


def parse_exif(path: str) -> dict:
    img = Image.open(path)
    exif = img.getexif()
    if not exif:
        return {}
    out = {}
    for k, v in exif.items():
        name = ExifTags.TAGS.get(k, str(k))
        if isinstance(v, bytes):
            try:
                v = v.decode("utf-8", errors="replace")
            except Exception:
                v = "(binary)"
        out[name] = str(v)[:300]
    gps = exif.get_ifd(0x8825) if exif.get_ifd(0x8825) else exif.get_ifd(ExifTags.IFD.GPSInfo)
    if gps:
        lat_ref = gps.get(1); lat = gps.get(2)
        lon_ref = gps.get(3); lon = gps.get(4)
        la = _gps_dms(lat) if lat else None
        lo = _gps_dms(lon) if lon else None
        if la is not None and lo is not None:
            if lat_ref in ("S", "s"):
                la = -la
            if lon_ref in ("W", "w"):
                lo = -lo
            out["_gps"] = {"lat": round(la, 6), "lon": round(lo, 6)}
            out["GPS Lat"] = str(la)
            out["GPS Lon"] = str(lo)
    return out


def fmt_exif(d: dict, addr: str = "") -> str:
    if not d:
        return "❌ EXIF ma'lumot topilmadi.\n\n<i>Ko'pgina ijtimoiy tarmoqlar (Telegram, WhatsApp, Instagram) xabarni qayta kompresslashda EXIFni o'chiradi. Asl fayl (kamera/skrin) kerak.</i>"
    common_keys = ("Make", "Model", "DateTime", "DateTimeOriginal", "Software",
                   "ExposureTime", "FNumber", "ISOSpeedRatings", "FocalLength",
                   "LensModel", "Artist", "Copyright", "ImageDescription", "GPSLatitude", "GPSLongitude", "GPSInfo", "_gps")
    lines = ["🖼 <b>EXIF / METADATA</b>", ""]
    for k in common_keys:
        if k in d:
            v = d[k]
            if k == "_gps":
                lines.append(f"📍 <b>GPS:</b> <code>{v['lat']:.6f}, {v['lon']:.6f}</code>")
                if addr:
                    lines.append(f"   📮 Manzil: <b>{esc(addr)}</b>")
                lines.append(f"   🗺 <a href='https://www.openstreetmap.org/?mlat={v['lat']:.6f}&mlon={v['lon']:.6f}#map=15/{v['lat']:.6f}/{v['lon']:.6f}'>OpenStreetMap xaritasi</a>")
                continue
            if k == "GPSLatitude":
                continue
            if k == "GPSLongitude":
                continue
            if k == "GPSInfo":
                continue
            lines.append(f"{k}: <code>{esc(str(v)[:200])}</code>")
    other = [(k, v) for k, v in d.items() if k not in common_keys and not k.startswith("GPS")]
    if other:
        lines.append("")
        lines.append("📄 <b>Boshqa maydonlar:</b>")
        for k, v in other[:12]:
            lines.append(f"   {esc(k)}: <code>{esc(str(v)[:120])}</code>")
    return "\n".join(lines)


@router.message(Command("exif"))
@safe
async def exif_cmd(m):
    await m.answer("⏳ Rasm yuboring — EXIF/GPS tahlil qilaman.\n<i>Telegram rasmlardan EXIFni o'chirishi mumkin — asl fayl yuboring.</i>")


@router.message(lambda m: m.document is not None and any(m.document.file_name.lower().endswith(e) for e in ALLOWED_EXT))
@safe
async def on_doc(m: Message):
    await m.answer("⏳ Rasm yuklab tahlil qilinmoqda...")
    await _handle_image(m, m.document.file_id, m.document.file_name)


@router.message(lambda m: m.photo is not None)
@safe
async def on_photo(m: Message):
    await m.answer("⏳ Rasm yuklab tahlil qilinmoqda...")
    ph = m.photo[-1]
    await _handle_image(m, ph.file_id, f"photo_{ph.file_id}.jpg")


async def _handle_image(m: Message, file_id: str, fname: str):
    fpath = None
    try:
        TMP_DIR.mkdir(parents=True, exist_ok=True)
        fpath = TMP_DIR / f"exif_{file_id}.bin"
        fbuf = await _download(m, file_id)
        if fbuf is None:
            await reply(m, "❌ Faylni yuklab bo'lmadi.")
            return
        fpath.write_bytes(fbuf)
        try:
            ex = parse_exif(str(fpath))
        except Exception as e:
            await reply(m, f"❌ Rasmni o'qib bo'lmadi: <i>{esc(str(e))}</i>")
            return
        addr = ""
        if "_gps" in ex:
            g = ex["_gps"]
            addr = await _reverse_geo(g["lat"], g["lon"])
        txt = fmt_exif(ex, addr)
        record_search(m, "exif", fname, "GPS!" if "_gps" in ex else "EXIF yo'q", {"gps": ex.get("_gps"), "has_exif": bool(ex)})
        await reply(m, txt)
    except Exception as e:
        try:
            await reply(m, f"⚠️ Xatolik: <i>{esc(str(e))}</i>")
        except Exception:
            pass
    finally:
        if fpath:
            try:
                os.remove(fpath)
            except Exception:
                pass


async def _get_path(m: Message, file_id: str):
    f = await m.bot.get_file(file_id)
    return f.file_path


async def _download(m: Message, file_id: str):
    try:
        f = await m.bot.get_file(file_id)
        if not f.file_path:
            return None
        fbuf = await m.bot.download_file(f.file_path)
        return fbuf.read() if hasattr(fbuf, "read") else fbuf
    except Exception:
        return None


registry.reg(["exif"], "Rasm EXIF/GPS tahlili (rasm yuboring)", "Fayllar")
