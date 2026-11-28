# Host and Port Scanning — HTB Academy (Section 4)

## Overview
Notes and lab results from **Section 4: Host and Port Scanning** of the *Network Enumeration with Nmap* module on HackTheBox Academy.

## Core Concepts
- **6 Port States:** `open`, `closed`, `filtered`, `unfiltered`, `open|filtered`, `closed|filtered`.
- **SYN Scan (`-sS`) vs Connect Scan (`-sT`):** `-sS` requires root and leaves connection incomplete (`SYN` -> `SYN-ACK` -> `RST`), making it stealthier than full 3-way handshake `-sT`.
- **Filtered Behavior:** **Drop** = no reply + retries (`--max-retries`), slower scan; **Reject** = fast `ICMP Type 3 Code 3` (port unreachable).
- **UDP Scan (`-sU`):** Stateless protocol; slower than TCP, open ports often stay silent unless a service-specific probe gets a reply (`open|filtered` when no response).
- **Version Scan (`-sV`):** Sends service probes to detect daemon versions, OS details, and `Service Info` fields.

## Lab Execution (`10.129.66.190`)

### 1. All TCP Ports (`-p-`)
```bash
sudo nmap -p- -sS --min-rate 1000 -Pn -n 10.129.66.190
flag1- 7
flag2- NIX-NMAP-DEFAULT
