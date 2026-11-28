# 🔰 APEX OSINT — To'liq o'quv qo'llanma
### Keyless Telegram OSINT Bot (powered by Abdullajanov) — v2.0

> Ushbu qo'llanma APEX OSINT botini to'liq tushunish, ishga tushirish va undan
> professional darajada foydalanish uchun yozilgan. Har bir bo'lim: **nima?**, **qanday?**, **misol**.

---

## 📖 Mundarija

1. [OSINT nima?](#1-osint-nima)
2. [APEX OSINT nima va nima uchun kalitsiz?](#2-apex-osint)
3. [O'rnatish (tezkor yo'riqnoma)](#3-ornatish)
4. [Arxitektura — qanday ishlaydi](#4-arxitektura)
5. [Buyruqlar bo'yicha qo'llanma](#5-buyruqlar)
   - 5.1. Shaxs OSINT
   - 5.2. Telegram OSINT (asosiy imkoniyat!)
   - 5.3. Tarmoq OSINT
   - 5.4. Qidiruv
   - 5.5. Parollar va kripto
   - 5.6. Watchdog — jonli kuzatuv
   - 5.7. Super buyruq: /chain
6. [Amaliy ssenariylar](#6-amaliy-ssenariylar)
7. [Foydalanilgan manbalar ro'yxati](#7-manbalar)
8. [Servisni boshqarish (systemd)](#8-servis)
9. [Xavfsizlik va axloq](#9-axloq)
10. [Muammolarni hal qilish](#10-muammolar)

---

## 1. OSINT nima?

**OSINT** (Open Source Intelligence) — ochiq manbalardan ma'lumot to'plash va tahlil qilish.
Bu josuslik emas, balki **ommaviy** ma'lumotlar bilan ishlash: ijtimoiy tarmoqlar, veb-saytlar,
ro'yxatlar, xabarlar arxivlari va boshqa ochiq manbalar.

OSINT uchta ustunga tayanadi:
- **Ma'lumot ochiq** — hamma ko'ra oladi (profil, post, kanal xabari).
- **Ma'lumot biriktiradi** — bitta fakt ikkinchisiga olib boradi (raqam → ism → username → kanallar).
- **Ma'lumot tekshiradi** — qarama-qarshi manbalar tasdiqlaydi yoki inkor etadi.

> ⚖️ OSINT — **ochiq** ma'lumot. Ammo natijalardan shaxsiy hayotni buzish, ta'qib yoki
> zarar yetkazish uchun foydalanish NOQONUNIY. 9-bo'limni albatta o'qing.

---

## 2. APEX OSINT

**APEX OSINT** — Telegram orqali ishlaydigan OSINT boti. Asosiy xususiyatlari:

| Xususiyat | Tavsif |
|---|---|
| 🔑 **Keyless** | Hech qanday API kalit talab qilmaydi — 100% bepul ochiq manbalar |
| 📲 **Telegram OSINT** | Shaxs qaysi kanal/chatda yozganini qidiradi (asosiy vazifa!) |
| 👤 **Shaxs tahlili** | Telefon, email, username, ism bo'yicha profil |
| 🌐 **Tarmoq OSINT** | IP, domen, subdomen, veb-sayt tahlili |
| 📋 **Watchdog** | Bot guruhda bo'lsa — har bir xabarni arxivlaydi, kim qayerda yozganini ko'rsatadi |
| 🕵️ **/chain** | Yagona buyruq bilan to'liq profil hisoboti |
| 🇺🇿 **O'zbek tilida** | Barcha javoblar o'zbekcha |

**Asosiy imkoniyat (asl g'oya):** *"Qaysi kanal, qaysi chatda yozishgan"* — bu ikki mexanizm orqali hal qilinadi:

1. **/tgsearch** — ochiq Telegram kanallarini username bo'yicha qidiradi (`t.me/s/{kanal}?q=`)
   va shaxs ushbu kanalda qaysi postlarda uchraganini havola bilan ko'rsatadi.
2. **/watch + /user** — botni o'z guruhlaringizga admin qilib qo'ysangiz, u har bir xabarni
   ma'lumotlar bazasiga yozadi; keyin `/user username` buyrug'i bilan shaxsning **qaysi
   guruhda, nechta xabar, qaysi vaqtda** yozganini ko'rasiz.

---

## 3. O'rnatish

Bot allaqachon **/home/abdullajanov/apex-osint** da o'rnatilgan. Struktura:

```
apex-osint/
├── main.py              # asosiy ishga tushirish fayli
├── config.py            # sozlamalar (TOKEN, OWNER_ID, ...)
├── requirements.txt     # kerakli kutubxonalar
├── start.sh / stop.sh / status.sh
├── apex-osint.service   # systemd servis fayli
├── APEX_OSINT_GUIDE.md  # shu qo'llanma
├── core/                # yadro: hc (http), db (SQLite), base (yordamchilar), registry
└── modules/             # 16 ta funksional modul
    ├── system.py        # /start /help /stats /log + inline menyu
    ├── watchdog.py      # guruh kuzatuvi, /watch /user /top
    ├── chain.py         # /chain super buyruq
    ├── name.py          # /name ism tahlili
    ├── username.py      # /socials — 50+ platforma
    ├── instagram.py     # /insta — kalitsiz Instagram tahlili
    ├── telegram_osint.py# /tg /tgfree /tgsearch
    ├── phone.py         # /phone — raqam OSINT
    ├── email.py         # /email — email OSINT
    ├── ip_osint.py      # /ip /scan — IP + portlar
    ├── domain_osint.py  # /domain /sub /hist
    ├── web_osint.py     # /web — sayt tahlili
    ├── search_dork.py   # /search /dork — qidiruv + dorklar
    ├── passwords.py     # /pw /hash /genpw
    ├── exif.py          # rasm EXIF + GPS
    └── crypto.py        # /btc /price
```

### Yangi mashinada o'rnatish (agar kerak bo'lsa)

```bash
# 1) Yuklab olish / ko'chirish
mkdir -p /home/abdullajanov/apex-osint && cd /home/abdullajanov/apex-osint

# 2) Kutubxonalar (Kali Linux)
pip3 install --break-system-packages aiogram httpx beautifulsoup4 lxml phonenumbers dnspython pillow

# 3) Token sozlash (config.py dagi default ham ishlaydi)
export APEX_TOKEN="<SIZNING_TOKEN>"

# 4) Ishga tushirish
./start.sh        # yoki: systemd uchun → sudo systemctl enable --now apex-osint
```

> Token: Telegram'da @BotFather → /newbot → token olasiz. Yoki mavjud
> `/home/abdullajanov/apex-osint/config.py` dagi TOKEN qatorini yangilang.

---

## 4. Arxitektura

```
┌──────────────┐     getUpdates (polling)     ┌────────────────────────────┐
│   Telegram   │ ◄─────────────────────────── │  main.py (aiogram 3)      │
│  foydalanuvchi│ ────────── javob ──────────► │  ├─ core/ (yadro)         │
└──────────────┘                              │  │  ├─ hc: HTTP muallif     │
                                              │  │  │   (rate-limit, UA)    │
       ┌────────────────────┐                 │  │  ├─ db: SQLite (apex.db)│
       │  Ochiq manbalar    │                 │  │  └─ base: yordamchilar  │
       │  (kalitsiz, bepul) │                 │  ├─ modules/*.py (16 ta)  │
       │  t.me/s, DDG, HIBP │                 │  └─ Dispatcher (routerlar) │
       │  ip-api, whois, ...│                 └────────────────────────────┘
       └─────────▲──────────┘
                 │ httpx (asyncio)
```

**Ish oqimi:**
1. Foydalanuvchi buyruq yuboradi (masalan `/tgsearch ali`)
2. `modules/telegram_osint.py` dagi handler ishga tushadi
3. Handler `core/hc` orqali ochiq manbalarga so'rov yuboradi
4. Natija tozalanadi, HTML-formatda qaytariladi
5. Har bir qidiruv `core/db` (SQLite) ga yoziladi — statistika uchun

**Muhim yadro detallari:**
- `core/hc.py` — barcha HTTP so'rovlar shu orqali: har bir domen uchun ~1 soniya
  interval (rate-limit), user-agent almashish — bloklanishni kamaytiradi.
- `core/db.py` — SQLite jadval: `users`, `searches`, `watch_groups`, `watch_messages`.
- `core/base.py` — `safe` dekoratori: xatoliklar logga yoziladi, foydalanuvchiga
  tushunarli xabar chiqadi, bot yiqilmaydi.

---

## 5. Buyruqlar

### 5.1. Shaxs OSINT

#### ☎️ /phone — Telefon raqam tahlili
```
/phone +998901234567
```
Qaytaradi:
- Raqam formati (E.164), davlat, hudud, operator (MTS/Ucell/Beeline/...)
- Vaqt mintaqasi
- Raqam bo'yicha veb-qidiruv natijalari (ochiq sahifalarda uchrasa)

> 💡 **Maslahat:** Raqamni hech qanday formatda yuboring — bot o'zi tozalaydi.
> Noma'lum hudud kodlari (masalan +99899) aniqlanmasa, xizmat "aniqlab bo'lmadi" deydi.

#### 📧 /email — Email tahlili
```
/email example@gmail.com
```
Qaytaradi:
- MX serverlar (qaysi pochta xizmati — Gmail/Yandex/...)
- SPF va DMARC yozuvlari (domen xavfsizlik darajasi)
- Gravatar (foydalanuvchi rasmi bor/yo'q)
- Email bo'yicha veb-qidiruv (ochiq manbalarda uchrasa)

#### 📸 /insta — Instagram tahlili (kalitsiz!)
```
/insta username
```
3 bosqichli usul ishlatadi: `i.instagram.com` ommaviy profili → `__a=1` → og: meta.
Sessiya kukisi bo'lmasa ham ishlaydi; aniqroq natija uchun `IG_SESSION` env o'zgaruvchisiga
Instagram sessiya kukisini yozish mumkin (ixtiyoriy).

#### 👤 /socials — Username 50+ platformada
```
/socials johndoe
```
Bir vaqtning o'zida 50+ ijtimoiy tarmoq va saytda `johndoe` bandligini tekshiradi:
GitHub, Instagram, Reddit, X/Twitter, TikTok, YouTube, Telegram va boshqalar.
Har biri uchun: ✅ mavjud / ❌ topilmadi / ⚠️ bloklandi.

#### 🧑 /name — Ism bo'yicha qidiruv
```
/name John Smith
```
Telegram'da shu ismli foydalanuvchilarni topadi (get_chat usuli orqali username variantlari),
eng mashhur platformalarda tekshiradi.

#### 🖼 Rasm yuborish — EXIF tahlili
Fotosurat yuboring (yoki `/exif` buyruq bilan) — bot:
- Rasm metama'lumotlarini o'qiydi (EXIF: kamera, sana, sozlamalar)
- GPS koordinata bo'lsa — joyni aniqlaydi (BigDataCloud) va OpenStreetMap xarita
  havolasini beradi

> ⚠️ Telegram rasm yuborilganda EXIF ko'pincha o'chiriladi (kompressiya).
> Aniq tahlil uchun **fayl sifatida** (📎 Attachment → Document) yuboring.
> Havfsiz foydalanish: o'z rasmlaringizni tekshirib, nashr oldidan EXIFni tozalash.

### 5.2. Telegram OSINT (asosiy!)

#### 📲 /tg — Profil/kanal tahlili
```
/tg username
/tg @username
/tg https://t.me/username
```
- Bot API orqali: nomi, turi (foydalanuvchi/guruh/kanal), a'zolar soni, tavsif, taklif havolasi
- Agar yopiq/cheklangan bo'lsa: `t.me/username` sahifasidan ochiq ma'lumotlar
- Kanal bo'lsa — postlar arxivi havolasi: `t.me/s/username`

#### 🆓 /tgfree — Username band/bo'sh?
```
/tgfree username
```
`t.me/username` sahifasiga qarab band (profil mavjud) yoki bo'sh/ochirilgan deb aniqlaydi.
Kanal/guruh/foydalanuvchi farqlaydi.

#### 🔍 /tgsearch — **KANAL ICHIDA QIDIRUV** (asl g'oya!)
```
/tgsearch username
```
1. DDG orqali ochiq kanallarni topadi: `"username" site:t.me`
2. Har bir topilgan kanalda `t.me/s/{kanal}?q={username}` usuli bilan qidiradi
3. Shaxs uchragan postlar ro'yxatini **to'g'ridan-to'g'ri havola bilan** qaytaradi:
   `https://t.me/{kanal}/{post_id}`

Misol natija:
```
🔍 "ali" uchun kanallar topildi (2/4):
📢 @tehnomax — 3 ta post:
   • https://t.me/tehnomax/1201
   • https://t.me/tehnomax/1198
```
> Bu usul **ochiq** kanallar bilan ishlaydi. Xususiy guruhlar va yopiq chatlar
> tashqaridan ko'rinmaydi — ular uchun Watchdog (5.6) dan foydalaning.

### 5.3. Tarmoq OSINT

#### 🌐 /ip — IP manzil tahlili
```
/ip 8.8.8.8
/ip example.com     (domen → IP avtomatik)
```
- Geolokatsiya: davlat, shahar, koordinata, vaqt mintaqasi
- OpenStreetMap xaritada joylashuv
- ISP/organizatsiya/AS raqami
- WHOIS (NetRange, netname, ...)
- Ob-havo (shahardagi joriy harorat)
- Ochiq portlar (top-25 tezkor tekshiruv)

#### 🚪 /scan — Port skaner
```
/scan 8.8.8.8
```
Top-25 keng tarqalgan portlarni asinxron tekshiradi, banner o'qiydi.

#### 🏛 /domain — Domen WHOIS
```
/domain example.com
```
Ro'yxatdan o'tish sanasi, egasi (agar ochiq), serverlar, status.

#### 🧩 /sub — Subdomenlar
```
/sub example.com
```
crt.sh (sertifikat logi) orqali barcha ma'lum subdomenlarni topadi va qaysilari
jonli ekanini tekshiradi.

#### 🕰 /hist — Sayt tarixi
```
/hist example.com
```
Wayback Machine (web.archive.org) orqali saytning yillar davomidagi skrinshotlari
va o'zgarishlari haqida ma'lumot.

#### 🕸 /web — Sayt xavfsizlik tahlili
```
/web example.com
```
- HTTP/HTTPS holati, qayta yo'naltirish
- Xavfsizlik sarlavhalari tekshiruvi (HSTS, CSP, X-Frame-Options...)
- Texnologiya aniqlash (server, framework)
- SSL sertifikat ma'lumotlari
- robots.txt

### 5.4. Qidiruv

#### 🔎 /search — Veb qidiruv (kalitsiz)
```
/search open source intelligence
```
DuckDuckGo HTML orqali top natijalarni qaytaradi (kalit talab qilmaydi).

#### 🧨 /dork — Google Dorklar
```
/dork gmail ali
/dork phone +998901234567
/dork email ali@example.com
```
OSINT dorklar to'plamini tayyor holda chiqaradi:
```
👤 Shaxs dorklari (gmail ali):
   • "gmail ali" site:facebook.com
   • "gmail ali" site:instagram.com
   • "gmail ali" filetype:pdf
   ...
```
Dorklarni Google'ga qo'lda yozasiz — bot sizga tayyor so'roqlarni beradi.

### 5.5. Parollar va kripto

#### 🔑 /pw — Parol buzilganmi?
```
/pw mypassword123
```
HIBP (Have I Been Pwned) k-anonim usulida tekshiradi: parol SHA-1 → birinchi 5 belgi
serverga yuboriladi, parolning o'zi **hech qachon** tarmoqqa chiqmaydi. Natija:
"bu parol 123456 marta buzilishlarda uchragan".

#### 🧬 /hash — Hash turini aniqlash
```
/hash 5f4dcc3b5aa765d61d8327deb882cf99
```
MD5, SHA-1, SHA-256, bcrypt, ... — turini aniqlaydi.

#### 🎲 /genpw — Kuchli parol yaratish
```
/genpw 16
```
Harflar + raqam + maxsus belgi. **Saqlanmaydi.**

#### ₿ /btc — Bitcoin manzil tahlili
```
/btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
```
Balans, tranzaksiyalar soni, so'nggi tranzaksiyalar, joriy qiymat (USD).

#### 💹 /price — Kripto narx
```
/price btc
/price eth
```
CoinGecko orqali USD/EUR/RUB/UZS narxlar.

### 5.6. Watchdog — jonli kuzatuv

Bu bo'lim **"qaysi chatda yozgan"** degan savolning ikkinchi yarmini hal qiladi:
**o'z guruhlaringizdagi** harakatni kuzatadi.

#### Sozlash:
1. Botni o'z guruhingizga qo'shing (kanal bo'lsa — admin qiling)
2. Guruhda: `/watch on`  — kuzatuvni yoqadi
3. Endi guruhdagi har bir xabar bazaga yoziladi (kim, qachon, nima yozgan)

#### Buyruqlar:
```
/watch on|off|status   — kuzatuvni boshqarish (faqat guruh admini/egasi)
/user username         — bu shaxs qaysi guruhlarda, nechta xabar yozgan, oxirgi faolligi
/top 10                — guruhning eng faol yozuvchilari reytingi
/last username         — shaxsning so'nggi 10 ta xabari (guruh, matn, sana)
```
Misol `/user ali`:
```
👤 @ali (Ali Karimov)
📋 Faollik:
   • IT Guruh — 34 ta xabar, oxirgi 2026-08-09 21:10
   • Dasturchilar — 12 ta xabar, oxirgi 2026-08-05 14:02
```
> Bot siz yozgan guruhlarda emas, balki **o'zi a'zo bo'lgan** guruhlarda kuzatadi.
> Shaxsiy suhbatlar (DM) kuzatilmaydi — bu botning dizayn cheklovi, xavfsizlik uchun.

### 5.7. /chain — Super buyruq

```
/chain +998901234567
/chain example@mail.com
/chain 8.8.8.8
/chain example.com
/chain username
```
Kirish turini avtomatik aniqlaydi (raqam/email/IP/domen/username) va barcha tegishli
modullarni ishga tushiradi — **bitta fayl** (`.md`) shaklida to'liq profil hisoboti
beradi. Uzoq tahlil uchun: Telegram xabar uzunligi cheklangan, shuning uchun natija
fayl sifatida yuboriladi.

---

## 6. Amaliy ssenariylar

### Ssenariy A: "Bu odam qaysi kanallarda yozgan?" (asosiy vazifa)
```text
1) /tgsearch ali              → ochiq kanallarda uchragan postlar havolalari
2) /socials ali               → boshqa platformalardagi profillari
3) /tg ali                    → Telegram profil tahlili
4) /chain ali                 → barchasi bitta faylda
```

### Ssenariy B: "Bu raqam kimniki?"
```text
1) /phone +998XX XXX XX XX    → operator, hudud
2) /search "+998XX XXX XX XX" → raqam ochiq manbalarda uchrasa
3) /dork phone +998XX...      → tayyor Google dorklari
4) /chain +998XX...           → to'liq hisobot
```

### Ssenariy C: Guruhdagi faollikni kuzatish
```text
1) Botni guruhga qo'shing
2) /watch on
3) Bir necha kundan keyin: /top → faol a'zolar; /user @kimdir → uning faolligi
```

### Ssenariy D: O'z ma'lumotlaringizni tekshirish (himoya)
```text
1) /pw parolingiz       → buzilishlar bazasida bormi?
2) /email o'z emailingiz → SPF/DMARC yetarlimi?
3) Rasm yuboring        → EXIF/GPS ochiq qolganmi?
4) /tgfree o'z username → bandligi
```

---

## 7. Foydalanilgan manbalar (100% kalitsiz)

| Modul | Manba(lar) | Turi |
|---|---|---|
| /search | html.duckduckgo.com | veb qidiruv |
| /tgsearch | t.me/s/{kanal}?q= | Telegram ochiq kanallar arxivi |
| /tg | Bot API + t.me/{username} | Telegram ochiq profil |
| /phone | phonenumbers (offline) + DDG | raqam geolokatsiyasi |
| /email | MX/SPF/DMARC DNS + Gravatar + DDG | pochta tahlili |
| /insta | i.instagram.com ommaviy profil | Instagram (kalitsiz) |
| /socials | 50+ sayt ochiq sahifalari | username bandlik |
| /ip | ip-api.com + open-meteo.com + whois | IP geolokatsiya/ob-havo |
| /scan | asyncio socket | port skaner |
| /domain | whois CLI | domen egaligi |
| /sub | crt.sh | sertifikat loglari |
| /hist | web.archive.org (Wayback CDX) | sayt tarixi |
| /web | bevosita HTTP + ssl | sayt tahlili |
| /pw | api.pwnedpasswords.com (HIBP k-anonim) | parol buzilishlari |
| /btc | api.blockcypher.com + coinbase | Bitcoin tahlili |
| /price | api.coingecko.com | kripto narxlar |
| /exif | PIL + bigdatacloud.com | EXIF/GPS |

> Barcha manbalar bepul va API kalitsiz. Ba'zi manbalar tez-tez so'rovda
> vaqtincha bloklashi mumkin — bot bu holatlarni xatosiz boshqaradi (⚠️ holat).

---

## 8. Servisni boshqarish

### Oddiy usul (skriptlar):
```bash
cd /home/abdullajanov/apex-osint
./start.sh     # ishga tushirish
./stop.sh      # to'xtatish
./status.sh    # holat + log
```

### Professional usul (systemd — avtomatik qayta ishga tushadi):
```bash
# servis fayli tayyor: apex-osint.service
sudo cp apex-osint.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now apex-osint   # o'chirish: sudo systemctl disable --now apex-osint
sudo systemctl status apex-osint         # holat
journalctl -u apex-osint -f              # jonli log
```

### Loglar:
```
/home/abdullajanov/apex-osint/data/logs/apex.log   # asosiy log (2MB × 3)
```
Botda: `/log` buyrug'i (faqat egasi) — log faylni Telegram'ga yuboradi.

### Ma'lumotlar bazasi:
```
/home/abdullajanov/apex-osint/data/apex.db   # SQLite
```
Zaxira: `sqlite3 data/apex.db ".backup backup.db"`

---

## 9. Xavfsizlik va axloq

1. **Faqat ochiq ma'lumot.** Bot faqat ommaviy manbalardan foydalanadi.
   Xususiy hisoblar, yopiq guruhlar, DM-lar — tashqarida.
2. **Qonuniylik.** O'zbekiston va boshqa davlatlarda shaxsiy ma'lumotlarni yig'ish
   va tarqatish cheklangan. Faqat:
   - o'z ma'lumotlaringizni tekshirish;
   - ruxsat berilgan tashkilot/topshiriq doirasida;
   - jurnalistika va tadqiqotda — ehtiyotkorlik bilan.
3. **Ta'qib qilish taqiqlanadi.** Natijalardan odamni qo'rqitish, shantaj, ta'qib
   uchun foydalanish — jinoyat.
4. **Kuzatuv cheklovlari.** Watchdog faqat bot a'zo bo'lgan guruhlarda ishlaydi.
   Guruh a'zolariga guruhda kuzatuv yoqilganini bilishga haqqingiz bor — shaffof bo'ling.
5. **Hisobotlarni himoyalang.** /chain hisobotlarida shaxsiy ma'lumot bor —
   fayllarni ommaviy joyga qo'ymang.
6. **Botni boshqalarga soting/ruxsatsiz ishlatmang** — bu sizning tokeningiz va
   bazangiz, mas'uliyat ham sizniki.

---

## 10. Muammolarni hal qilish

| Muammo | Sabab va yechim |
|---|---|
| Bot javob bermayapti | `./status.sh` → jarayon yo'q bo'lsa `./start.sh`. Logda "Connection reset" — tarmoq vaqtinchalik, bot o'zi qayta urinadi |
| /insta ⚠️ natija | Instagram so'rovlarni cheklaydi — biroz kuting yoki `IG_SESSION` kukisini sozlang |
| /tgsearch sekin | 15–40 soniya normal (bir nechta kanal tekshiriladi) |
| /pw "yetib bormadi" | HIBP vaqtincha bloklagan — 1-2 daqiqa kuting |
| Xatolik xabari chiqdi | `safe` himoyasi ishladi; `/log` bilan egasiga log yuboriladi, muammo aniqlanadi |
| Bot guruhda /watch yozsa ham "yoqilmadi" | Bot guruh admini bo'lishi kerak (kanalda ayniqsa) |
| Token muddati tugadi | @BotFather → /revoke → yangi token → config.py yoki systemd `Environment` ga yozing |

---

## 🎓 Yakuniy maslahatlar

- **/chain** — eng kuchli buyruq: bitta kirish → to'liq hisobot fayli.
- **/tgsearch** — "qaysi kanalda yozgan" degan savolning javobi.
- **/watch** — o'z guruhlaringizni kuzatuvga olish, /user bilan shaxs faolligi.
- Har bir qidiruv **bazaga yoziladi** — `/stats` bilan statistika, keyinchalik
  qidiruvlar tarixini qo'shish oson (core/db tayyor).
- YAngi modul qo'shish: `modules/` ga fayl yarating, `router` eksport qiling,
  `registry.reg(...)` qiling va `main.py` ga `dp.include_router(...)` qo'shing.

**APEX OSINT — bilim kuch, lekin mas'uliyat bilan.**

<p align="right"><i>powered by Abdullajanov · v2.0.0 · 100% keyless</i></p>
