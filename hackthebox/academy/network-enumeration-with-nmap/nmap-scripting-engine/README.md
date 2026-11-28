# Nmap Scripting Engine (NSE)

## Overview

During the **Network Enumeration with Nmap** module (Section 7/12), I practiced using the **Nmap Scripting Engine (NSE)** to move beyond basic open-port discovery into service-level enumeration and vulnerability checks against target `10.129.2.49`.

## Core Concepts

- **NSE Architecture:** Scripts are written in **Lua** and divided into **14 categories** (`auth`, `broadcast`, `brute`, `default`, `discovery`, `dos`, `exploit`, `external`, `fuzzer`, `intrusive`, `malware`, `safe`, `version`, `vuln`).
- **Execution Modes:**
  - Default scripts: `sudo nmap <target> -sC`
  - Category-wide scan: `sudo nmap <target> --script <category>`
  - Specific scripts: `sudo nmap <target> --script <script1>,<script2>`
  - Aggressive scan (`-A`): Combines `-sV`, `-O`, `--traceroute`, and `-sC`.
- **Safe vs. Disruptive Categories:** Stick to targeted categories like `default`, `discovery`, or `vuln` during standard enumeration; avoid `dos` or noisy `fuzzer` scans unless explicitly required.

## Lab Execution & Flag Retrieval

### 1. Enumerating HTTP (`80/tcp`) with NSE

Running the `vuln` script category against port `80` on `10.129.2.49` identified `/robots.txt` via `http-enum`:

```bash
sudo nmap 10.129.2.49 -p 80 --script vuln
