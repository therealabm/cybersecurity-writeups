"""Kripto OSINT — BTC manzil tahlili (kalitsiz), narxlar."""
import re

from aiogram import Router
from aiogram.filters import Command

from core import hc, registry
from core.base import cmd_text, esc, record_search, reply, safe

router = Router(name="crypto")

BTC_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$|^bc1[0-9A-HJ-NP-Za-km-z]{25,60}$")


@router.message(Command("btc"))
@safe
async def btc_cmd(m):
    a = cmd_text(m).strip()
    if not a:
        await reply(m, "₿ <b>BTC manzil tahlili:</b>\n<code>/btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa</code>\n− joriy balans, tranzaksiyalar, taxminiy qiymat (kalitsiz).")
        return
    if not BTC_RE.match(a):
        await reply(m, f"❌ <code>{esc(a)}</code> yaroqsiz Bitcoin manzili (legacy/segwit/bech32).")
        return
    await m.answer("⏳ Manzil tahlil qilinmoqda...")
    d = await hc.json(f"https://api.blockcypher.com/v1/btc/main/addrs/{a}", params={"limit": "5"})
    if not d:
        await reply(m, "❌ BlockCypher javob bermadi (tarmoq cheklovi yoki manzil noto'g'ri).")
        return
    lines = [f"₿ <b>BITCOIN OSINT</b> <code>{esc(a)}</code>", ""]
    bal = d.get("balance", d.get("final_balance", 0)) / 1e8
    unspent = d.get("unconfirmed_balance", 0) / 1e8
    total = d.get("total_received", 0) / 1e8
    sent = d.get("total_sent", 0) / 1e8
    ntx = d.get("n_tx", d.get("final_n_tx", 0))
    lines.append(f"💰 Balans: <b>{bal:.8f} BTC</b> ({bal:,.4f} BTC)")
    if unspent:
        lines.append(f"⏳ Tasdiqlanmagan (+{unspent:.8f} BTC)")
    lines.append(f"↕️ Jami qabul: {total:.6f} BTC | Jami yuborilgan: {sent:.6f} BTC")
    lines.append(f"🔁 Tranzaksiyalar soni: <b>{ntx}</b>")
    try:
        pr = await hc.json("https://api.coinbase.com/v2/prices/BTC-USD/spot")
        usd = float((pr or {}).get("data", {}).get("amount", 0))
        if usd:
            lines.append(f"💵 ≈ <b>${bal * usd:,.0f}</b> (BTC narxi ${usd:,.0f})")
    except Exception:
        pass
    txs = d.get("txrefs") or []
    if txs:
        lines.append("")
        lines.append("🕳 <b>So'nggi tranzaksiyalar:</b>")
        for t in txs[:5]:
            val = t.get("value", 0) / 1e8
            dirn = "⇣ qabul" if t.get("tx_input_n") is None else "⇡ yuborilgan"
            lines.append(f"   • <code>{val:.6f} BTC</code> {dirn} — <a href='https://blockstream.info/tx/{esc(t.get('tx_hash',''))}'>tx</a>")
    lines.append("")
    lines.append("<i>Faqat ochiq blokcheyn ma'lumotlari. Hash256 bo'yicha ulash (chainanalysis) shaxsiy emas.</i>")
    record_search(m, "btc", a[:20], f"{bal:.4f} BTC", {"balance": bal, "ntx": ntx})
    await reply(m, "\n".join(lines))


@router.message(Command("price"))
@safe
async def price_cmd(m):
    c = cmd_text(m).strip().upper() or "BTC"
    c = re.sub(r"[^A-Z]", "", c)[:10]
    j = await hc.json(f"https://api.coingecko.com/api/v3/simple/price",
                      params={"ids": _coin_gecko(c), "vs_currencies": "usd,eur,rub,uzs"}, timeout=20)
    if not j:
        await reply(m, f"❌ <code>{esc(c)}</code> uchun narx topilmadi (CoinGecko ma'lumotini tekshiring).")
        return
    d = j.get(_coin_gecko(c), {})
    out = [f"💹 <b>{esc(c)} narxi:</b>"]
    for cur, val in d.items():
        out.append(f"   {cur.upper()}: <b>{val:,.2f}</b>")
    record_search(m, "price", c, "", {"data": d})
    await reply(m, "\n".join(out))


def _coin_gecko(sym: str) -> str:
    # asosiy qisqartmalar (qo'shimcha: CoinGecko API o'zi id so'raydi — fallback)
    m = {
        "BTC": "bitcoin", "ETH": "ethereum", "USDT": "tether", "TON": "the-open-network",
        "BNB": "binancecoin", "SOL": "solana", "XRP": "ripple", "DOGE": "dogecoin",
        "ADA": "cardano", "TRX": "tron", "SHIB": "shiba-inu", "DOT": "polkadot",
        "LTC": "litecoin", "BCH": "bitcoin-cash", "UNI": "uniswap", "LINK": "chainlink",
        "XLM": "stellar", "AVAX": "avalanche-2", "NEAR": "near", "APT": "aptos",
        "SUI": "sui", "MATIC": "matic-network", "APT": "aptos", "LDO": "lido-dao",
        "ARB": "arbitrum", "OP": "optimism", "INJ": "injective-protocol", "SEI": "sei-network",
    }
    return m.get(sym, sym.lower())


registry.reg(["btc"], "BTC manzil balans va tranzaksiya tahlili", "Kripto")
registry.reg(["price"], "Kripto narxlar (CoinGecko)", "Kripto")
