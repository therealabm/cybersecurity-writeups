# Service Enumeration — HTB Academy (Section 6)

## Overview
Completed **Section 6: Service Enumeration** of the *Network Enumeration with Nmap* module on HackTheBox Academy against `10.129.66.190`. Running targeted `-sV` enumeration across the 7 open TCP ports uncovered full service versions and exposed a custom banner containing the section flag on port `31337/tcp`.

## Lab Execution (`10.129.66.190`)

### Targeted Service & Version Scan
After stopping an overly broad `-p- -sV` run, I scanned only the 7 confirmed open TCP ports:

```bash
sudo nmap 10.129.66.190 -p 22,80,110,139,143,445,31337 -sV -Pn -n
flag:HTB{pr0F7pDv3r510nb4nn3r}
