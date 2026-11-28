# Cybersecurity Write-ups & Security Tooling

A personal repository where I document my hands-on lab notes from HackTheBox and TryHackMe, keep field-tested enumeration cheatsheets, and store custom security tools I build along the way.

## Repository Layout

* `hackthebox/` — Step-by-step lab notes and module write-ups from HTB Academy and retired machines.
* `tryhackme/` — Walkthroughs and room notes from TryHackMe challenges.
* `methodology-cheatsheets/` — Quick-reference command notes for network enumeration, scanning, and recon.
* `projects/` — Custom offensive/defensive security tools, exploit labs, and OSINT utilities.
* `templates/` — Standardized Markdown templates I use to keep new write-ups consistent.

## Projects

| Project | Overview | Stack |
| :--- | :--- | :--- |
| **`ucop-x-version1`** | Modular, offline-first cybersecurity operations platform (UCOP-X Enterprise). | Rust, C/C++, Go, Python, Assembly |
| **`abdullajanov-pwd-lab`** | Multi-stage ROP exploitation lab bypassing ASLR, DEP/NX, PIE, Full-RELRO, and Stack Canaries on x86_64 Linux. | Python, Assembly |
| **`cyber-toolkit`** | Collection of standalone utilities for log analysis, packet parsing, file integrity monitoring, and uptime checks. | Python |
| **`cyber_warfare_nexus`** | Multi-language offensive security and network reconnaissance suite. | Python, C/C++, Go |
| **`Abdullajanov-Cyber-Core`** | Core security modules, C2 architecture, and evasion research components. | Python, C/C++, Rust |
| **`apex_osint-test-version`** | Modular open-source intelligence (OSINT) gathering framework. | Python |

## Current Progress & Notes

* **HTB Academy — Network Enumeration with Nmap:**
  * [Host and Port Scanning](hackthebox/academy/network-enumeration-with-nmap/04-host-and-port-scanning/README.md)
  * [Saving the Results](hackthebox/academy/network-enumeration-with-nmap/05-saving-the-results/README.md)
  * [Service Enumeration](hackthebox/academy/network-enumeration-with-nmap/06-service-enumeration/README.md)
  * [Firewall and IDS/IPS Evasion (Medium Lab)](hackthebox/academy/network-enumeration-with-nmap/11-firewall-and-ids-ips-evasion-medium-lab/readme.md)
  * [Nmap Scripting Engine (NSE)](hackthebox/academy/network-enumeration-with-nmap/nmap-scripting-engine/README.md)
* **Cheatsheets:**
  * [Nmap Enumeration](methodology-cheatsheets/nmap-enumeration.md)
