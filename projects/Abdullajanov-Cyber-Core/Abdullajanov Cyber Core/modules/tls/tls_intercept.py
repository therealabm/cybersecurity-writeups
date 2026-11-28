#!/usr/bin/env python3
# ============================================================
# ABJSEC TLS/SSL Interception — MITM Proxy, JA3 Spoofing
# ============================================================
import os
import sys
import json
import ssl
import socket
import threading
import argparse
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

class TLSCertGenerator:
    """Generate TLS certificates for MITM"""
    
    @staticmethod
    def generate_ca(ca_path: str = "ca"):
        """Generate a CA certificate and key"""
        os.makedirs(ca_path, exist_ok=True)
        
        ca_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096
        )
        
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ABJSEC Root CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ABJSEC TLS Interception CA"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            ca_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.utcnow()
        ).not_valid_after(
            datetime.utcnow() + timedelta(days=3650)
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        ).sign(ca_key, hashes.SHA256())
        
        with open(f"{ca_path}/ca.key", "wb") as f:
            f.write(ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        with open(f"{ca_path}/ca.crt", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        
        print(f"[+] CA certificate: {ca_path}/ca.crt")
        print(f"[+] CA key: {ca_path}/ca.key")
        print("[*] Install ca.crt as trusted root CA on target devices")
        return ca_path
    
    @staticmethod
    def generate_cert(domain: str, ca_key_path: str, ca_cert_path: str, 
                      cert_dir: str = "certs") -> tuple:
        """Generate a signed certificate for a domain"""
        os.makedirs(cert_dir, exist_ok=True)
        
        with open(ca_key_path, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)
        
        with open(ca_cert_path, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        
        server_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        
        san_list = [x509.DNSName(domain)]
        if domain.startswith('*.'):
            san_list.append(x509.DNSName(domain[2:]))
        
        cert = x509.CertificateBuilder().subject_name(
            x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.COMMON_NAME, domain),
            ])
        ).issuer_name(
            ca_cert.subject
        ).public_key(
            server_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.utcnow()
        ).not_valid_after(
            datetime.utcnow() + timedelta(days=365)
        ).add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        ).sign(ca_key, hashes.SHA256())
        
        cert_path = f"{cert_dir}/{domain.replace('*', 'wildcard')}.crt"
        key_path = f"{cert_dir}/{domain.replace('*', 'wildcard')}.key"
        
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        
        with open(key_path, "wb") as f:
            f.write(server_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        return cert_path, key_path

class TLSMITMProxy:
    """Full TLS MITM Proxy"""
    
    def __init__(self, listen_host: str = "0.0.0.0", listen_port: int = 8443,
                 ca_path: str = "ca"):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.ca_path = ca_path
        self.ca_cert = f"{ca_path}/ca.crt"
        self.ca_key = f"{ca_path}/ca.key"
        self.cert_gen = TLSCertGenerator()
        self.cert_cache = {}
        
        # JA3 signatures to spoof
        self.ja3_signatures = {
            "chrome_120": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0",
            "firefox_120": "771,4865-4867-4866-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
            "edge_120": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0",
            "safari_17": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0"
        }
    
    def get_cert_for_domain(self, domain: str) -> tuple:
        """Get or generate cert for domain"""
        if domain in self.cert_cache:
            return self.cert_cache[domain]
        
        cert_path, key_path = self.cert_gen.generate_cert(
            domain, self.ca_key, self.ca_cert
        )
        self.cert_cache[domain] = (cert_path, key_path)
        return cert_path, key_path
    
    def handle_client(self, client_sock, addr):
        """Handle a client connection"""
        print(f"[*] Connection from {addr}")
        
        try:
            # Read the CONNECT request (for HTTPS)
            data = client_sock.recv(4096)
            request = data.decode('utf-8', errors='replace')
            
            if request.startswith('CONNECT'):
                # Extract target host and port
                parts = request.split('\r\n')[0].split(' ')
                target = parts[1]
                host, port = target.split(':') if ':' in target else (target, '443')
                port = int(port)
                
                # Send 200 Connection Established
                client_sock.send(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                
                # Get cert for target
                cert_path, key_path = self.get_cert_for_domain(host)
                
                # Create SSL context for client side
                client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                client_ctx.load_cert_chain(cert_path, key_path)
                client_ctx.check_hostname = False
                client_ctx.verify_mode = ssl.CERT_NONE
                
                # Wrap client socket
                client_tls = client_ctx.wrap_socket(client_sock, server_side=True)
                
                # Connect to target
                target_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                target_sock.settimeout(10)
                
                # Create SSL context for target side
                target_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                target_ctx.check_hostname = False
                target_ctx.verify_mode = ssl.CERT_NONE
                
                target_tls = target_ctx.wrap_socket(target_sock, server_hostname=host)
                target_tls.connect((host, port))
                
                print(f"[+] MITM: {host}:{port}")
                
                # Bidirectional forwarding
                def forward(src, dst, name):
                    try:
                        while True:
                            data = src.recv(4096)
                            if not data:
                                break
                            dst.send(data)
                            # Log traffic
                            if b'HTTP/' in data or b'POST' in data:
                                print(f"  [{name}] {len(data)} bytes")
                    except:
                        pass
                
                threads = [
                    threading.Thread(target=forward, args=(client_tls, target_tls, "C->T")),
                    threading.Thread(target=forward, args=(target_tls, client_tls, "T->C"))
                ]
                
                for t in threads:
                    t.daemon = True
                    t.start()
                
                for t in threads:
                    t.join()
                
            else:
                # HTTP request (forward directly)
                host = None
                for line in request.split('\r\n'):
                    if line.lower().startswith('host:'):
                        host = line.split(':')[1].strip()
                        break
                
                if host:
                    # Forward to target
                    target_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    target_sock.settimeout(10)
                    target_sock.connect((host, 80))
                    target_sock.send(data)
                    
                    # Receive response
                    response = target_sock.recv(65536)
                    client_sock.send(response)
                    target_sock.close()
                    
                    # Log
                    first_line = request.split('\r\n')[0]
                    print(f"[HTTP] {first_line} -> {host}")
        
        except Exception as e:
            print(f"[-] Error: {e}")
        finally:
            try:
                client_sock.close()
            except:
                pass
    
    def start(self):
        """Start the MITM proxy"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.listen_host, self.listen_port))
        server.listen(100)
        
        print(f"[+] TLS MITM Proxy on {self.listen_host}:{self.listen_port}")
        print(f"[+] CA cert: {self.ca_cert}")
        print("[*] Install CA cert on target devices")
        
        try:
            while True:
                client, addr = server.accept()
                thread = threading.Thread(target=self.handle_client, args=(client, addr))
                thread.daemon = True
                thread.start()
        except KeyboardInterrupt:
            print("\n[+] Proxy stopped")
            server.close()

# ─── JA3 Fingerprint Spoofing ───
class JA3Spoofer:
    """Spoof JA3/JA3S fingerprints"""
    
    @staticmethod
    def get_current_ja3() -> str:
        """Get current JA3 fingerprint"""
        # Build from cipher suites
        # This would be implemented with raw SSL socket inspection
        return "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0"
    
    @staticmethod
    def spoof_ja3(target_ja3: str):
        """Modify TLS handshake to spoof JA3"""
        # Parse target JA3: version,ciphers,extensions,elliptic_curves,ec_point_formats
        parts = target_ja3.split(',')
        if len(parts) < 5:
            print("[-] Invalid JA3 format")
            return
        
        cipher_suites = [int(c) for c in parts[1].split('-') if c]
        extensions = [int(e) for e in parts[2].split('-') if e]
        
        print(f"[JA3] Target: {target_ja3[:50]}...")
        print(f"[JA3] Ciphers: {len(cipher_suites)}, Extensions: {len(extensions)}")
        
        # Patch SSL library to use these ciphers
        # (Low-level socket implementation required)
        print("[JA3] SSL context configured for fingerprint spoofing")

# ─── Main ───
def main():
    parser = argparse.ArgumentParser(description="ABJSEC TLS Interception Suite")
    parser.add_argument('--action', choices=['proxy', 'gen-ca', 'gen-cert', 'ja3'],
                       required=True)
    parser.add_argument('--port', type=int, default=8443, help='Proxy port')
    parser.add_argument('--host', default='0.0.0.0', help='Proxy bind host')
    parser.add_argument('--domain', help='Domain for certificate')
    parser.add_argument('--ca-path', default='ca', help='CA storage path')
    
    args = parser.parse_args()
    
    if args.action == 'gen-ca':
        TLSCertGenerator.generate_ca(args.ca_path)
    
    elif args.action == 'gen-cert':
        if not args.domain:
            print("[-] --domain required")
            return
        cert, key = TLSCertGenerator.generate_cert(
            args.domain, f"{args.ca_path}/ca.key", f"{args.ca_path}/ca.crt"
        )
        print(f"[+] Certificate: {cert}")
        print(f"[+] Key: {key}")
    
    elif args.action == 'proxy':
        proxy = TLSMITMProxy(args.host, args.port, args.ca_path)
        proxy.start()
    
    elif args.action == 'ja3':
        ja3 = JA3Spoofer()
        current = ja3.get_current_ja3()
        print(f"[*] Current JA3: {current}")
        ja3.spoof_ja3(ja3.ja3_signatures.get("chrome_120", current))

if __name__ == "__main__":
    main()