HackTheBox Academy — Firewall and IDS/IPS Evasion (Medium Lab)
Module: Network Enumeration with Nmap

Section: 11 / 12 — Firewall and IDS/IPS Evasion - Medium Lab

Target IP: 10.129.2.48

VPN Protocol: UDP (htb-6lfmaflkjc.htb-cloud.com, Pwnbox IP: 10.10.15.148)

Objective: Identify the target's DNS server version despite stricter firewall and IDS/IPS filtering.

1. Scenario & Threat Model
Following the initial assessment, network administrators hardened firewall rules and IDS/IPS signatures to filter traffic more strictly. Standard host discovery probes and unspoofed UDP requests toward port 53 either time out, get dropped, or show open|filtered without revealing service versions.

Key constraints observed during testing:

The lab requires a UDP VPN connection.

ICMP echo / standard ping probes can be ignored by the host or firewall (Host seems down without -Pn).

Outbound traffic spoofing source port 53 (--source-port 53 or -b <local-ip>#53) helps bypass rules that permit traffic originating from DNS (UDP/53).

Binding to a privileged local port (53) requires elevated privileges (sudo).

2. Reconnaissance & Enumeration Steps
Step 1: Bypass Host Discovery & Scan UDP/53 with Source Port 53
Running a standard scan without -Pn reported the host as down due to blocked discovery probes:

Bash
sudo nmap -Pn -sU -p 53 --source-port 53 -sV -T3 10.129.2.48
This confirmed 53/udp is open and returned raw responses (1 service unrecognized despite returning data), though default version probes did not parse a clean version string on the first pass.

Step 2: Query version.bind (CHAOS / TXT) Using Source Port 53
To query the DNS server directly for its version string while preserving source port 53 via sudo:

Bash
sudo dig @10.129.2.48 -p 53 -b 10.10.15.148#53 version.bind txt chaos +short
(Note: dig -v shows the local client version—such as DiG 9.20.18-1~deb13u1-Debian—which must not be confused with the target server's version.)

Step 3: Additional Nmap NSE & Version Intensity Verification
If standard -sV does not resolve the banner, increase probe coverage while keeping --source-port 53 and -Pn:

Bash
sudo nmap -Pn -sU -p 53 --source-port 53 --script dns-nsid,dns-recursion -sV --version-intensity 7 10.129.2.48
3. Defensive Takeaways (Blue Team Perspective)
Do not trust static --source-port 53 rules: Attackers and enumeration tools can easily set the UDP source port to 53. Use stateful inspection (conntrack / established session tracking) rather than stateless source-port allowlists.

Restrict or mask version.bind: Production DNS servers should hide internal version strings (for example, setting version "not currently available"; in BIND) to reduce reconnaissance surface.

Tune IDS/IPS rate and anomaly thresholds: Detect unusual UDP/53 traffic patterns, malformed probes, or source-port anomalies without breaking legitimate resolver traffic.

4. Terminal Save Commands
To save this write-up directly into your repository structure from Kali/Pwnbox:

Bash
mkdir -p ~/Desktop/cybersecurity-writeups/hackthebox/academy/network-enumeration-with-nmap/11-firewall-and-ids-ips-evasion-medium-lab
cat << 'EOF' > ~/Desktop/cybersecurity-writeups/hackthebox/academy/network-enumeration-with-nmap/11-firewall-and-ids-ips-evasion-medium-lab/README.md
# Firewall and IDS/IPS Evasion - Medium Lab

Target: 10.129.2.48 | Module: Network Enumeration with Nmap (Section 11/12)

## Key Commands
- `sudo nmap -Pn -sU -p 53 --source-port 53 -sV -T3 10.129.2.48`
- `sudo dig @10.129.2.48 -p 53 -b 10.10.15.148#53 version.bind txt chaos +short`
- `sudo nmap -Pn -sU -p 53 --source-port 53 --script dns-nsid,dns-recursion -sV --version-intensity 7 10.129.2.48`
Answer:HTB{GoTtgUnyze9Psw4vGjcuMpHRp}
