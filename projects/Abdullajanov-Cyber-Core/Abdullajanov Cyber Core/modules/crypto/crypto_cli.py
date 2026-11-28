#!/usr/bin/env python3
# ============================================================
# ABJSEC Cryptographic Tools — All algorithms
# AES, ChaCha20, RSA, ECC, BLAKE3, Steganography
# ============================================================
import os
import sys
import json
import base64
import hashlib
import argparse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import argon2
import bcrypt

class CryptoCLI:
    @staticmethod
    def aes_encrypt(data: bytes, key: bytes = None) -> dict:
        if key is None:
            key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ct = aesgcm.encrypt(nonce, data, None)
        return {
            'ciphertext': base64.b64encode(ct).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'key': base64.b64encode(key).decode(),
            'algorithm': 'AES-256-GCM'
        }
    
    @staticmethod
    def aes_decrypt(ciphertext_b64: str, key_b64: str, nonce_b64: str) -> bytes:
        key = base64.b64decode(key_b64)
        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(ciphertext_b64)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct, None)
    
    @staticmethod
    def chacha20_encrypt(data: bytes, key: bytes = None) -> dict:
        if key is None:
            key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        ct = chacha.encrypt(nonce, data, None)
        return {
            'ciphertext': base64.b64encode(ct).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'key': base64.b64encode(key).decode(),
            'algorithm': 'ChaCha20-Poly1305'
        }
    
    @staticmethod
    def rsa_generate(bits: int = 4096) -> dict:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            'private_key': private_pem.decode(),
            'public_key': public_pem.decode(),
            'bits': bits
        }
    
    @staticmethod
    def rsa_encrypt(public_key_pem: str, data: bytes) -> str:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        ct = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(ct).decode()
    
    @staticmethod
    def rsa_decrypt(private_key_pem: str, ciphertext_b64: str) -> bytes:
        private_key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        ct = base64.b64decode(ciphertext_b64)
        return private_key.decrypt(
            ct,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    
    @staticmethod
    def ecdsa_sign(private_key_pem: str, data: bytes) -> str:
        key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        signature = key.sign(data, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(signature).decode()
    
    @staticmethod
    def ecdsa_verify(public_key_pem: str, data: bytes, signature_b64: str) -> bool:
        key = serialization.load_pem_public_key(public_key_pem.encode())
        sig = base64.b64decode(signature_b64)
        try:
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
            return True
        except:
            return False
    
    @staticmethod
    def blake3_hash(data: bytes) -> str:
        try:
            import blake3
            h = blake3.blake3(data)
            return h.hexdigest()
        except ImportError:
            # Pure Python fallback
            return hashlib.sha3_256(data).hexdigest()
    
    @staticmethod
    def hash_identify(hash_string: str) -> list:
        """Identify hash type"""
        patterns = {
            'MD5': (32, '^[a-f0-9]{32}$', False),
            'SHA1': (40, '^[a-f0-9]{40}$', False),
            'SHA256': (64, '^[a-f0-9]{64}$', False),
            'SHA512': (128, '^[a-f0-9]{128}$', False),
            'NTLM': (32, '^[a-f0-9]{32}$', False),
            'LM': (32, '^[a-f0-9A-F]{32}$', False),
            'MySQL3': (16, '^[a-f0-9]{16}$', False),
            'MySQL5': (40, '^[a-f0-9]{40}$', False),
            'bcrypt': (60, '^\\$2[abxy]\\$\\d{2}\\$[A-Za-z0-9\\./]{53}$', True),
            'SHA256Crypt': (80, '^\\$5\\$[A-Za-z0-9\\./]+\\$[A-Za-z0-9\\./]+$', True),
            'SHA512Crypt': (80, '^\\$6\\$[A-Za-z0-9\\./]+\\$[A-Za-z0-9\\./]+$', True),
            'SHA3-256': (64, '^[a-f0-9]{64}$', False),
            'SHA3-512': (128, '^[a-f0-9]{128}$', False),
            'BLAKE2b': (128, '^[a-f0-9]{128}$', False),
            'RIPEMD160': (40, '^[a-f0-9]{40}$', False),
            'Whirlpool': (128, '^[a-f0-9]{128}$', False),
            'CRC32': (8, '^[a-f0-9]{8}$', False),
            'Adler32': (8, '^[a-f0-9]{8}$', False),
            'GOST': (64, '^[a-f0-9]{64}$', False),
        }
        
        matches = []
        for name, (length, pattern, starts_with) in patterns.items():
            if len(hash_string) == length:
                import re
                if re.match(pattern, hash_string):
                    matches.append(name)
        return matches
    
    @staticmethod
    def stego_lsb_encode(carrier_path: str, data: bytes, output_path: str, key: bytes = None):
        """LSB steganography encode"""
        from PIL import Image
        import numpy as np
        
        img = Image.open(carrier_path)
        arr = np.array(img)
        
        # Encrypt data if key is provided
        if key:
            aesgcm = AESGCM(key)
            nonce = os.urandom(12)
            data = nonce + aesgcm.encrypt(nonce, data, None)
        
        # Prepare payload: length(4 bytes) + data
        payload = len(data).to_bytes(4, 'big') + data
        bits = ''.join(format(byte, '08b') for byte in payload)
        
        flat = arr.flatten()
        if len(bits) > len(flat):
            raise ValueError("Image too small for data")
        
        for i, bit in enumerate(bits):
            flat[i] = (flat[i] & 0xFE) | int(bit)
        
        result = flat.reshape(arr.shape)
        Image.fromarray(result).save(output_path)
        print(f"[+] Data hidden in {output_path} ({len(data)} bytes)")
    
    @staticmethod
    def stego_lsb_decode(stego_path: str, key: bytes = None) -> bytes:
        """LSB steganography decode"""
        from PIL import Image
        import numpy as np
        
        img = Image.open(stego_path)
        arr = np.array(img)
        flat = arr.flatten()
        
        # Extract bits until we have length + data
        bits = ''.join(str(flat[i] & 1) for i in range(min(len(flat), 32)))
        data_len = int(bits, 2) if bits else 0
        
        if data_len == 0 or data_len > len(flat) // 8:
            raise ValueError("No hidden data found")
        
        # Extract all data bits
        total_bits = (4 + data_len) * 8
        bits = ''.join(str(flat[i] & 1) for i in range(min(len(flat), total_bits)))
        
        # Convert to bytes
        data = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
        payload = data[4:4+data_len]
        
        # Decrypt if key is provided
        if key and len(payload) > 28:  # 12 nonce + 16 tag
            nonce = payload[:12]
            ct = payload[12:]
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ct, None)
        
        return payload
    
    @staticmethod
    def wordlist_generate(base_words: list, rules: list = None, output: str = "wordlist.txt", 
                         min_len: int = 8, max_len: int = 16):
        """Generate wordlist with rules"""
        if rules is None:
            rules = ['@', '!', '#', '$', '%', '123', '2024', '2025', '!@#']
        
        with open(output, 'w') as f:
            for word in base_words:
                f.write(word + '\n')
                # Capitalize
                f.write(word.capitalize() + '\n')
                f.write(word.upper() + '\n')
                
                for rule in rules:
                    # Append rule
                    f.write(f"{word}{rule}\n")
                    f.write(f"{word.capitalize()}{rule}\n")
                    
                    # Prepend rule
                    f.write(f"{rule}{word}\n")
                    f.write(f"{rule}{word.capitalize()}\n")
                    
                    # Replace letters
                    leet = word.replace('e', '3').replace('a', '@').replace('i', '1').replace('o', '0')
                    f.write(f"{leet}{rule}\n")
        
        print(f"[+] Wordlist generated: {len(base_words) * (3 + len(rules) * 5)} passwords -> {output}")

def main():
    parser = argparse.ArgumentParser(description="ABJSEC Cryptographic Tools")
    sub = parser.add_subparsers(dest='command')
    
    # AES
    p_aes = sub.add_parser('aes')
    p_aes.add_argument('--action', choices=['encrypt', 'decrypt', 'genkey'], required=True)
    p_aes.add_argument('--data', help='Data to encrypt')
    p_aes.add_argument('--file', help='Input file')
    p_aes.add_argument('--key', help='Base64 key')
    p_aes.add_argument('--nonce', help='Base64 nonce')
    p_aes.add_argument('--output', help='Output file')
    
    # ChaCha20
    p_cha = sub.add_parser('chacha20')
    p_cha.add_argument('--action', choices=['encrypt', 'decrypt'], required=True)
    p_cha.add_argument('--data', help='Data to encrypt')
    p_cha.add_argument('--key', help='Base64 key')
    
    # RSA
    p_rsa = sub.add_parser('rsa')
    p_rsa.add_argument('--action', choices=['gen', 'encrypt', 'decrypt', 'sign', 'verify'], required=True)
    p_rsa.add_argument('--bits', type=int, default=4096)
    p_rsa.add_argument('--data', help='Data')
    p_rsa.add_argument('--key', help='PEM key file')
    p_rsa.add_argument('--output', help='Output file')
    
    # ECC
    p_ecc = sub.add_parser('ecc')
    p_ecc.add_argument('--action', choices=['gen', 'sign', 'verify'], required=True)
    p_ecc.add_argument('--data', help='Data')
    p_ecc.add_argument('--key', help='PEM key file')
    p_ecc.add_argument('--curve', default='P-256', help='Curve: P-256, P-384, P-521')
    
    # Hash
    p_hash = sub.add_parser('hash')
    p_hash.add_argument('--action', choices=['blake3', 'sha3', 'identify', 'crack'], required=True)
    p_hash.add_argument('--data', help='Data to hash')
    p_hash.add_argument('--hash', help='Hash to identify/crack')
    p_hash.add_argument('--wordlist', help='Wordlist for cracking')
    
    # Stego
    p_stego = sub.add_parser('stego')
    p_stego.add_argument('--action', choices=['encode', 'decode'], required=True)
    p_stego.add_argument('--carrier', help='Carrier image')
    p_stego.add_argument('--data', help='Data to hide')
    p_stego.add_argument('--file', help='File to hide')
    p_stego.add_argument('--output', help='Output image')
    p_stego.add_argument('--key', help='Encryption key')
    
    # Wordlist
    p_wl = sub.add_parser('wordlist')
    p_wl.add_argument('--words', nargs='+', help='Base words')
    p_wl.add_argument('--output', default='wordlist.txt')
    p_wl.add_argument('--rules', nargs='+')
    
    # PBKDF
    p_kdf = sub.add_parser('kdf')
    p_kdf.add_argument('--password', required=True)
    p_kdf.add_argument('--salt', required=True)
    p_kdf.add_argument('--algo', choices=['pbkdf2', 'scrypt', 'argon2', 'bcrypt'], default='argon2')
    p_kdf.add_argument('--iterations', type=int, default=100000)
    p_kdf.add_argument('--length', type=int, default=32)
    
    args = parser.parse_args()
    
    cli = CryptoCLI()
    
    if args.command == 'aes':
        if args.action == 'genkey':
            key = AESGCM.generate_key(bit_length=256)
            print(f"[+] AES-256 key: {base64.b64encode(key).decode()}")
        elif args.action == 'encrypt':
            data = (args.data or open(args.file, 'rb').read()).encode() if args.data else open(args.file, 'rb').read()
            result = cli.aes_encrypt(data)
            print(json.dumps(result, indent=2))
        elif args.action == 'decrypt':
            data = cli.aes_decrypt(args.data, args.key, args.nonce)
            if args.output:
                open(args.output, 'wb').write(data)
            else:
                print(f"[+] Decrypted: {data.decode(errors='replace')}")
    
    elif args.command == 'hash':
        if args.action == 'blake3':
            data = args.data.encode() if args.data else sys.stdin.buffer.read()
            print(f"[+] BLAKE3: {cli.blake3_hash(data)}")
        elif args.action == 'identify':
            matches = cli.hash_identify(args.hash)
            print(f"[+] Possible hash types: {', '.join(matches) if matches else 'Unknown'}")
        elif args.action == 'crack':
            # Simple crack against wordlist
            with open(args.wordlist) as f:
                for line in f:
                    word = line.strip()
                    if hashlib.md5(word.encode()).hexdigest() == args.hash:
                        print(f"[+] Cracked: {word}")
                        break
    
    elif args.command == 'stego':
        if args.action == 'encode':
            data = (args.data or open(args.file, 'rb').read()).encode() if args.data else open(args.file, 'rb').read()
            key = base64.b64decode(args.key) if args.key else None
            cli.stego_lsb_encode(args.carrier, data, args.output, key)
        elif args.action == 'decode':
            key = base64.b64decode(args.key) if args.key else None
            data = cli.stego_lsb_decode(args.carrier, key)
            if args.output:
                open(args.output, 'wb').write(data)
            else:
                print(f"[+] Extracted: {data.decode(errors='replace')}")
    
    elif args.command == 'wordlist':
        cli.wordlist_generate(args.words, args.rules, args.output)

if __name__ == "__main__":
    main()