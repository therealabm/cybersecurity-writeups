## Saving & Reporting Nmap Results

- **Barcha formatlarda saqlash:**
  `sudo nmap <TARGET_IP> -p- -sS --min-rate 1000 -Pn -n -oA scans/nmap-full`
- **XML dan HTML hisobot yaratish:**
  `xsltproc scans/nmap-full.xml -o scans/nmap-full.html`
- **Formatlar:** `.nmap` (oddiy), `.gnmap` (`grep` uchun), `.xml` (`xsltproc` / parserlar uchun).
