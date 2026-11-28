# Saving the Results — HTB Academy (Section 5)

## Overview
Documented Section 5 ("Saving the Results") of the *Network Enumeration with Nmap* module on HackTheBox Academy. Saving scan outputs in structured formats preserves enumeration data for later analysis, filtering, and reporting.

## Output Formats & HTML Conversion
Nmap supports three primary output formats, all of which can be generated at once using `-oA`:
- **Normal (`-oN` / `.nmap`):** Human-readable output matching standard terminal display.
- **Grepable (`-oG` / `.gnmap`):** Line-oriented output suitable for quick parsing with `grep` or `awk`.
- **XML (`-oX` / `.xml`):** Structured data format used by tools and converted to HTML via `xsltproc`.

## Lab Execution (`10.129.66.190`)

### 1. Full TCP Scan with `-oA`
```bash
sudo nmap 10.129.66.190 -p- -sS --min-rate 1000 -Pn -n -oA target
