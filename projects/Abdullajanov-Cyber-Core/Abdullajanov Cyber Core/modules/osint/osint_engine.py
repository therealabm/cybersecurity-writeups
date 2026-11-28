#!/usr/bin/env python3
# ============================================================
# ABJSEC OSINT Engine — SOCMINT, GEOINT, TECHINT
# ============================================================
import asyncio
import aiohttp
import json
import os
import re
import sys
import time
import hashlib
import argparse
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, asdict
from urllib.parse import urlparse, quote
from bs4 import BeautifulSoup
import dns.resolver
import dns.zone
import dns.query
import dns.name

# ─── DNS Reconnaissance ───
class DNSRecon:
    def __init__(self, domain: str):
        self.domain = domain
        self.results = {
            'a': [], 'aaaa': [], 'mx': [], 'ns': [], 'txt': [],
            'cname': [], 'soa': [], 'srv': [], 'ptr': []
        }
    
    def query_all(self):
        """Query all common DNS record types"""
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'SRV']
        
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8', '1.1.1.1', '8.8.4.4']
        resolver.timeout = 5
        resolver.lifetime = 10
        
        for rtype in record_types:
            try:
                answers = resolver.resolve(self.domain, rtype)
                for rdata in answers:
                    self.results[rtype.lower()].append(str(rdata))
                    print(f"  {rtype:5}: {rdata}")
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                print(f"  [-] Domain does not exist")
                return self.results
            except Exception as e:
                print(f"  [!] {rtype} error: {e}")
        
        return self.results
    
    def zone_transfer(self, nameserver: str = "") -> Optional[str]:
        """Attempt DNS zone transfer"""
        if not nameserver:
            # Try all NS servers
            for ns_record in self.results.get('ns', []):
                try:
                    ns_ip = str(dns.resolver.resolve(ns_record, 'A')[0])
                    print(f"[*] Attempting zone transfer on {ns_record} ({ns_ip})")
                    
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.domain))
                    if zone:
                        result = f"Zone transfer successful from {ns_record}:\n"
                        for name, node in zone.nodes.items():
                            result += f"  {name}\n"
                        return result
                except Exception as e:
                    print(f"  [-] Zone transfer failed: {e}")
        else:
            try:
                ns_ip = str(dns.resolver.resolve(nameserver, 'A')[0])
                zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.domain))
                if zone:
                    result = f"Zone transfer successful:\n"
                    for name, node in zone.nodes.items():
                        result += f"  {name}\n"
                    return result
            except Exception as e:
                print(f"  [-] Zone transfer failed: {e}")
        
        return None
    
    def subdomain_bruteforce(self, wordlist: str = "/opt/abjsec-lab/wordlists/subdomains.txt") -> List[str]:
        """Bruteforce subdomains"""
        found = []
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8', '1.1.1.1']
        
        if not os.path.exists(wordlist):
            # Use common subdomains
            common = ['www', 'mail', 'admin', 'api', 'dev', 'test', 'vpn',
                     'remote', 'blog', 'shop', 'portal', 'secure', 'webmail',
                     'support', 'cdn', 'static', 'assets', 'img', 'css', 'js',
                     'app', 'm', 'mobile', 'ftp', 'sftp', 'ssh', 'git',
                     'jenkins', 'jira', 'confluence', 'wiki', 'intranet',
                     'vpn', 'ns1', 'ns2', 'mx', 'smtp', 'pop3', 'imap']
            subdomains = common
        else:
            with open(wordlist) as f:
                subdomains = [l.strip() for l in f if l.strip()]
        
        print(f"[*] Brute-forcing {len(subdomains)} subdomains...")
        
        for sub in subdomains[:500]:  # Limit to 500
            fqdn = f"{sub}.{self.domain}"
            try:
                answers = resolver.resolve(fqdn, 'A')
                ip = str(answers[0])
                found.append(fqdn)
                print(f"  [+] {fqdn:40} -> {ip}")
            except:
                pass
        
        return found

# ─── Certificate Transparency ───
class CertTransparency:
    def __init__(self, domain: str):
        self.domain = domain
    
    def search_crtsh(self) -> List[Dict]:
        """Search crt.sh for certificates"""
        import requests
        
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        try:
            resp = requests.get(url, timeout=15, headers={'User-Agent': 'Mozilla/5.0'})
            if resp.status_code == 200:
                data = resp.json()
                domains = set()
                for entry in data:
                    name_value = entry.get('name_value', '')
                    for d in name_value.split('\n'):
                        d = d.strip()
                        if d.endswith(self.domain) and d != self.domain:
                            domains.add(d)
                
                results = []
                for d in sorted(domains)[:100]:
                    results.append({'domain': d, 'source': 'crt.sh'})
                    print(f"  [+] {d}")
                return results
        except Exception as e:
            print(f"[-] crt.sh error: {e}")
        
        return []

# ─── Shodan Intelligence ───
class ShodanIntel:
    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.environ.get('SHODAN_API_KEY', '')
    
    def search(self, query: str) -> List[Dict]:
        """Search Shodan"""
        import shodan
        
        if not self.api_key:
            print("[-] No Shodan API key. Set SHODAN_API_KEY env var")
            return []
        
        try:
            api = shodan.Shodan(self.api_key)
            results = api.search(query)
            
            entries = []
            for result in results.get('matches', [])[:20]:
                entry = {
                    'ip': result.get('ip_str', ''),
                    'port': result.get('port', 0),
                    'org': result.get('org', ''),
                    'hostnames': result.get('hostnames', []),
                    'product': result.get('product', ''),
                    'cve': result.get('vulns', [])
                }
                entries.append(entry)
                cve_str = ', '.join(entry['cve'][:3]) if entry['cve'] else ''
                print(f"  {entry['ip']:15}:{entry['port']:5} {entry['product']:20} {cve_str}")
            
            return entries
            
        except Exception as e:
            print(f"[-] Shodan error: {e}")
        
        return []

# ─── Social Media Search ───
class SocialSearch:
    def __init__(self):
        self.platforms = {
            'github': 'https://github.com/{}',
            'twitter': 'https://twitter.com/{}',
            'linkedin': 'https://linkedin.com/in/{}',
            'facebook': 'https://facebook.com/{}',
            'instagram': 'https://instagram.com/{}',
            'reddit': 'https://reddit.com/user/{}',
            'telegram': 'https://t.me/{}',
            'youtube': 'https://youtube.com/@{}',
            'tiktok': 'https://tiktok.com/@{}',
            'medium': 'https://medium.com/@{}',
            'hackernews': 'https://news.ycombinator.com/user?id={}',
            'keybase': 'https://keybase.io/{}',
            'aboutme': 'https://about.me/{}',
        }
    
    async def check_username(self, session: aiohttp.ClientSession, 
                            platform: str, url: str, username: str) -> Optional[Dict]:
        """Check if username exists on platform"""
        try:
            async with session.get(url.format(username), timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    return {'platform': platform, 'username': username, 'url': url.format(username)}
        except:
            pass
        return None
    
    async def search_all(self, username: str) -> List[Dict]:
        """Search username across all platforms"""
        async with aiohttp.ClientSession() as session:
            tasks = []
            for platform, url_template in self.platforms.items():
                task = self.check_username(session, platform, url_template, username)
                tasks.append(task)
            
            results = await asyncio.gather(*tasks)
            found = [r for r in results if r]
            
            for r in found:
                print(f"  [+] {r['platform']:12}: {r['url']}")
            
            return found

# ─── Email OSINT ───
class EmailOSINT:
    def __init__(self):
        self.breach_services = [
            'https://haveibeenpwned.com/api/v3/breachedaccount/{}',
        ]
    
    def check_hunterio(self, domain: str, api_key: str = "") -> List[Dict]:
        """Check Hunter.io for email addresses"""
        key = api_key or os.environ.get('HUNTER_API_KEY', '')
        if not key:
            print("[-] Hunter.io API key required")
            return []
        
        import requests
        url = f"https://api.hunter.io/v2/domain-search?domain={domain}&api_key={key}"
        
        try:
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200:
                data = resp.json().get('data', {})
                emails = data.get('emails', [])
                for e in emails:
                    print(f"  [+] {e.get('value', ''):35} {e.get('type', ''):10} {e.get('confidence', 0)}%")
                return emails
        except Exception as e:
            print(f"[-] Hunter.io error: {e}")
        
        return []
    
    def check_emailrep(self, email: str) -> Dict:
        """Check emailrep.io for reputation"""
        import requests
        
        url = "https://emailrep.io/{}".format(email)
        try:
            resp = requests.get(url, timeout=10, headers={'Key': os.environ.get('EMAILREP_API_KEY', '')})
            if resp.status_code == 200:
                data = resp.json()
                print(f"  Reputation: {json.dumps(data, indent=4)}")
                return data
        except Exception as e:
            print(f"[-] emailrep error: {e}")
        
        return {}

# ─── Main OSINT Engine ───
class OSINTEngine:
    def __init__(self):
        self.results = {}
    
    async def full_recon(self, domain: str):
        """Complete OSINT reconnaissance"""
        print(f"\n{'='*60}")
        print(f"  ABJSEC OSINT — Full Recon: {domain}")
        print(f"{'='*60}\n")
        
        # Phase 1: DNS
        print("[*] Phase 1: DNS Reconnaissance")
        dns = DNSRecon(domain)
        dns.query_all()
        self.results['dns'] = dns.results
        
        # Phase 2: Subdomains
        print("\n[*] Phase 2: Subdomain Discovery")
        subs = dns.subdomain_bruteforce()
        self.results['subdomains'] = subs
        
        # Phase 3: Certificate Transparency
        print("\n[*] Phase 3: Certificate Transparency")
        ct = CertTransparency(domain)
        certs = ct.search_crtsh()
        self.results['certificates'] = certs
        
        # Phase 4: Emails
        print("\n[*] Phase 4: Email Discovery")
        emails = EmailOSINT()
        hunter_emails = emails.check_hunterio(domain)
        self.results['emails'] = hunter_emails
        
        # Phase 5: Summary
        print(f"\n{'='*60}")
        print(f"  Recon Summary for {domain}")
        print(f"{'='*60}")
        print(f"  DNS Records: {sum(len(v) for v in dns.results.values())}")
        print(f"  Subdomains:  {len(subs)}")
        print(f"  Certificates: {len(certs)}")
        print(f"  Emails:      {len(hunter_emails)}")
        
        return self.results

async def main():
    parser = argparse.ArgumentParser(description="ABJSEC OSINT Engine")
    parser.add_argument('--domain', help='Target domain')
    parser.add_argument('--email', help='Target email')
    parser.add_argument('--username', help='Target username')
    parser.add_argument('--shodan', help='Shodan search query')
    parser.add_argument('--action', choices=['dns', 'subdomains', 'crt', 
                                            'email', 'social', 'shodan', 'full'],
                       default='full')
    
    args = parser.parse_args()
    
    engine = OSINTEngine()
    
    if args.action == 'full' and args.domain:
        await engine.full_recon(args.domain)
    elif args.domain:
        dns = DNSRecon(args.domain)
        if args.action == 'dns':
            dns.query_all()
        elif args.action == 'subdomains':
            dns.subdomain_bruteforce()
        elif args.action == 'crt':
            ct = CertTransparency(args.domain)
            ct.search_crtsh()
        elif args.action == 'email':
            email = EmailOSINT()
            email.check_hunterio(args.domain)
    elif args.email:
        email = EmailOSINT()
        email.check_emailrep(args.email)
    elif args.username:
        ss = SocialSearch()
        await ss.search_all(args.username)
    elif args.shodan:
        shodan = ShodanIntel()
        shodan.search(args.shodan)

if __name__ == "__main__":
    asyncio.run(main())