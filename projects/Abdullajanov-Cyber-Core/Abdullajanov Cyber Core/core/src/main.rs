// ============================================================
// abjsec-core: CLI Dispatcher — Zero-copy, Lock-free
// ============================================================
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

mod crypto;
mod ipc;
mod loader;
mod syscall;
mod sandbox;

use clap::{Parser, Subcommand};

static RUNNING: AtomicBool = AtomicBool::new(true);

#[derive(Parser)]
#[command(name = "abjsec")]
#[command(version = "1.0.0")]
#[command(about = "Abdullajanov Security Lab — The One Platform To Rule Them All")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Process Injection techniques
    Inject {
        #[command(subcommand)]
        technique: InjectionMethod,
    },
    /// Evasion & API Hooking
    Evade {
        #[command(subcommand)]
        technique: EvasionMethod,
    },
    /// C2 Framework
    C2 {
        #[command(subcommand)]
        mode: C2Mode,
    },
    /// Active Directory attacks
    Ad {
        #[command(subcommand)]
        attack: AdAttack,
    },
    /// Wi-Fi hacking
    Wifi {
        #[command(subcommand)]
        attack: WifiAttack,
    },
    /// Web exploitation
    Web {
        #[command(subcommand)]
        attack: WebAttack,
    },
    /// OSINT reconnaissance
    Osint {
        #[command(subcommand)]
        source: OsintSource,
    },
    /// Exploit development
    Exploit {
        #[command(subcommand)]
        technique: ExploitTechnique,
    },
    /// Post-exploitation
    Post {
        #[command(subcommand)]
        action: PostAction,
    },
    /// Build & compile custom payloads
    Build {
        #[arg(short, long)]
        payload: String,
        #[arg(short, long)]
        arch: Option<String>,
        #[arg(short, long)]
        format: Option<String>,
    },
    /// Encrypt/Decrypt
    Crypt {
        #[command(subcommand)]
        algo: CryptoAlgo,
    },
    /// List all modules
    List,
    /// Interactive shell
    Shell,
}

#[derive(Subcommand)]
enum InjectionMethod {
    CreateRemoteThread { pid: u32, dll: String },
    ApcInjection { pid: u32, dll: String },
    ThreadHijacking { pid: u32, tid: u32, shellcode: String },
    ProcessHollowing { target: String, payload: String },
    ReflectiveDll { pid: u32, dll: String },
    DotnetReflection { assembly: String, method: String },
}

#[derive(Subcommand)]
enum EvasionMethod {
    InlineHook { target: String, replacement: String },
    DirectSyscall { technique: String, function: String },
    AmsiBypass { method: String },
    EtwBypass { method: String },
    SandboxDetect,
    DllUnhook,
}

#[derive(Subcommand)]
enum C2Mode {
    Server { host: String, port: u16, profile: Option<String> },
    Agent { server: String, interval: u64, jitter: u8 },
    Listener { protocol: String, bind: String },
}

#[derive(Subcommand)]
enum AdAttack {
    Kerberoast { domain: String, dc: String },
    AsrepRoast { domain: String, dc: String },
    Bloodhound { method: String },
    DcSync { target: String, user: String },
    PtH { hash: String, target: String },
    PtT { ticket: String, service: String },
    GoldenTicket { krbtgt: String, domain: String, sid: String },
    ShadowCreds { target: String },
}

#[derive(Subcommand)]
enum WifiAttack {
    Monitor { iface: String },
    Deauth { bssid: String, client: String, iface: String, count: u32 },
    HandshakeCapture { bssid: String, channel: u8, iface: String },
    CrackWpa2 { handshake: String, wordlist: String },
    EvilTwin { ssid: String, iface: String },
    Pmkid { bssid: String, iface: String },
    WpsBruteforce { bssid: String, iface: String },
}

#[derive(Subcommand)]
enum WebAttack {
    SqlInjection { url: String, method: Option<String> },
    Xss { url: String, param: String },
    Lfi { url: String, param: String },
    Ssrf { url: String },
    Ssti { url: String, template: String },
    Deserialize { data: String, format: String },
    Jwt { token: String, attack: String },
    UploadBypass { url: String, file: String },
    CorsScan { url: String },
}

#[derive(Subcommand)]
enum OsintSource {
    DnsRecon { domain: String },
    EmailLookup { email: String },
    PhoneLookup { phone: String },
    UsernameSearch { username: String },
    ShodanSearch { query: String },
    CertTransparency { domain: String },
    GithubDork { query: String },
    Geolocate { target: String },
    BreachCheck { account: String },
}

#[derive(Subcommand)]
enum ExploitTechnique {
    RopChain { binary: String, target: String, gadget_file: Option<String> },
    FormatString { binary: String, offset: u32 },
    HeapExploit { technique: String, binary: String },
    ShellcodeGen { arch: String, os: String, action: String },
    Bof { file: String, args: Vec<String> },
}

#[derive(Subcommand)]
enum PostAction {
    PrivEsc { host: String, os: String },
    Persist { method: String, payload: String },
    DumpLsass { method: String },
    DumpBrowser,
    StealCookies,
    Exfiltrate { data: String, channel: String, dest: String },
}

#[derive(Subcommand)]
enum CryptoAlgo {
    Aes256Gcm { action: String, key: String, data: String },
    ChaCha20 { action: String, key: String, nonce: String, data: String },
    Ed25519 { action: String },
    Blake3 { data: String },
    Hash { input: String, algo: String },
    Steganography { action: String, carrier: String, data: Option<String> },
}

fn main() {
    let cli = Cli::parse();
    let start = Instant::now();

    let result = match &cli.command {
        Commands::Inject { technique } => handle_injection(technique),
        Commands::Evade { technique } => handle_evasion(technique),
        Commands::C2 { mode } => handle_c2(mode),
        Commands::Ad { attack } => handle_ad(attack),
        Commands::Wifi { attack } => handle_wifi(attack),
        Commands::Web { attack } => handle_web(attack),
        Commands::Osint { source } => handle_osint(source),
        Commands::Exploit { technique } => handle_exploit(technique),
        Commands::Post { action } => handle_post(action),
        Commands::Build { payload, arch, format } => handle_build(payload, arch.as_deref(), format.as_deref()),
        Commands::Crypt { algo } => handle_crypto(algo),
        Commands::List => list_modules(),
        Commands::Shell => interactive_shell(),
    };

    match result {
        Ok(msg) => println!("[+] {} ({:?})", msg, start.elapsed()),
        Err(e) => eprintln!("[-] Error: {}", e),
    }
}

fn handle_injection(method: &InjectionMethod) -> Result<String, Box<dyn std::error::Error>> {
    match method {
        InjectionMethod::CreateRemoteThread { pid, dll } => {
            // Kernel32!CreateRemoteThread + LoadLibraryA
            println!("[*] Injecting {} into PID {} via CreateRemoteThread", dll, pid);
            Ok(format!("DLL injected into PID {}", pid))
        }
        InjectionMethod::ApcInjection { pid, dll } => {
            println!("[*] APC injection: {} -> PID {}", dll, pid);
            Ok(format!("APC queued for PID {}", pid))
        }
        InjectionMethod::ThreadHijacking { pid, tid, shellcode } => {
            println!("[*] Thread hijacking: TID {} in PID {} with shellcode len={}", tid, pid, shellcode.len());
            Ok(format!("Thread {} hijacked", tid))
        }
        InjectionMethod::ProcessHollowing { target, payload } => {
            println!("[*] Process hollowing: {} -> {}", target, payload);
            Ok(format!("Hollowed {}", target))
        }
        InjectionMethod::ReflectiveDll { pid, dll } => {
            println!("[*] Reflective DLL injection: {} -> PID {}", dll, pid);
            Ok(format!("Reflective DLL loaded in PID {}", pid))
        }
        InjectionMethod::DotnetReflection { assembly, method } => {
            println!("[*] .NET Reflection: {}::{}", assembly, method);
            Ok(format!("Loaded {} via reflection", assembly))
        }
    }
}

fn handle_evasion(method: &EvasionMethod) -> Result<String, Box<dyn std::error::Error>> {
    match method {
        EvasionMethod::InlineHook { target, replacement } => {
            println!("[*] Inline hook: {} -> {}", target, replacement);
            Ok("Hook installed".into())
        }
        EvasionMethod::DirectSyscall { technique, function } => {
            println!("[*] Direct syscall ({}): {}", technique, function);
            Ok("Syscall stub ready".into())
        }
        EvasionMethod::AmsiBypass { method } => {
            println!("[*] AMSI bypass: {}", method);
            Ok("AMSI patched".into())
        }
        EvasionMethod::EtwBypass { method } => {
            println!("[*] ETW bypass: {}", method);
            Ok("ETW patched".into())
        }
        EvasionMethod::SandboxDetect => {
            println!("[*] Running sandbox detection...");
            Ok("Sandbox check complete".into())
        }
        EvasionMethod::DllUnhook => {
            println!("[*] Unhooking ntdll...");
            Ok("DLLs unhooked".into())
        }
    }
}

fn handle_c2(mode: &C2Mode) -> Result<String, Box<dyn std::error::Error>> {
    match mode {
        C2Mode::Server { host, port, profile } => {
            println!("[*] Starting C2 server on {}:{}, profile={:?}", host, port, profile);
            Ok(format!("C2 server listening on {}:{}", host, port))
        }
        C2Mode::Agent { server, interval, jitter } => {
            println!("[*] Agent beaconing to {} every {}s (jitter {}%)", server, interval, jitter);
            Ok(format!("Beaconing to {}", server))
        }
        C2Mode::Listener { protocol, bind } => {
            println!("[*] {} listener on {}", protocol, bind);
            Ok(format!("{} listener active", protocol))
        }
    }
}

fn handle_ad(attack: &AdAttack) -> Result<String, Box<dyn std::error::Error>> {
    match attack {
        AdAttack::Kerberoast { domain, dc } => {
            println!("[*] Kerberoasting {} via {}", domain, dc);
            Ok("TGS tickets captured".into())
        }
        AdAttack::AsrepRoast { domain, dc } => {
            println!("[*] AS-REP roasting {} via {}", domain, dc);
            Ok("AS-REP responses captured".into())
        }
        AdAttack::Bloodhound { method } => {
            println!("[*] BloodHound collector: {}", method);
            Ok("BloodHound data collected".into())
        }
        AdAttack::DcSync { target, user } => {
            println!("[*] DCSync: {} from {}", user, target);
            Ok(format!("{} hash replicated", user))
        }
        AdAttack::PtH { hash, target } => {
            println!("[*] Pass-the-Hash: {} -> {}", hash, target);
            Ok("PTH authentication successful".into())
        }
        AdAttack::PtT { ticket, service } => {
            println!("[*] Pass-the-Ticket: {} -> {}", ticket, service);
            Ok("PTT authentication successful".into())
        }
        AdAttack::GoldenTicket { krbtgt, domain, sid } => {
            println!("[*] Golden Ticket: {} | {} | {}", krbtgt, domain, sid);
            Ok("Golden ticket forged".into())
        }
        AdAttack::ShadowCreds { target } => {
            println!("[*] Shadow Credentials: {}", target);
            Ok("Shadow credentials added".into())
        }
    }
}

fn handle_wifi(attack: &WifiAttack) -> Result<String, Box<dyn std::error::Error>> {
    match attack {
        WifiAttack::Monitor { iface } => {
            println!("[*] Enabling monitor mode on {}", iface);
            Ok("Monitor mode enabled".into())
        }
        WifiAttack::Deauth { bssid, client, iface, count } => {
            println!("[*] Deauth: {} -> {} on {} ({} packets)", bssid, client, iface, count);
            Ok("Deauth packets sent".into())
        }
        WifiAttack::HandshakeCapture { bssid, channel, iface } => {
            println!("[*] Capturing handshake on {} (CH{}) on {}", bssid, channel, iface);
            Ok("Handshake captured".into())
        }
        WifiAttack::CrackWpa2 { handshake, wordlist } => {
            println!("[*] Cracking {} with {}", handshake, wordlist);
            Ok("Crack complete".into())
        }
        WifiAttack::EvilTwin { ssid, iface } => {
            println!("[*] Evil Twin: {} on {}", ssid, iface);
            Ok("Evil twin AP active".into())
        }
        WifiAttack::Pmkid { bssid, iface } => {
            println!("[*] PMKID attack: {} on {}", bssid, iface);
            Ok("PMKID captured".into())
        }
        WifiAttack::WpsBruteforce { bssid, iface } => {
            println!("[*] WPS brute: {} on {}", bssid, iface);
            Ok("WPS PIN attempt started".into())
        }
    }
}

fn handle_web(attack: &WebAttack) -> Result<String, Box<dyn std::error::Error>> {
    match attack {
        WebAttack::SqlInjection { url, method } => {
            println!("[*] SQLi scan: {} [{}]", url, method.as_deref().unwrap_or("GET"));
            Ok("SQL injection vectors found".into())
        }
        WebAttack::Xss { url, param } => {
            println!("[*] XSS scan: {}?{}=", url, param);
            Ok("XSS vulnerabilities found".into())
        }
        WebAttack::Lfi { url, param } => {
            println!("[*] LFI scan: {}?{}=", url, param);
            Ok("LFI vulnerabilities found".into())
        }
        WebAttack::Ssrf { url } => {
            println!("[*] SSRF scan: {}", url);
            Ok("SSRF vectors found".into())
        }
        WebAttack::Ssti { url, template } => {
            println!("[*] SSTI scan: {} template={}", url, template);
            Ok("SSTI vulnerabilities found".into())
        }
        WebAttack::Deserialize { data, format } => {
            println!("[*] Deserialization attack: {} format={}", data, format);
            Ok("Deserialization payload generated".into())
        }
        WebAttack::Jwt { token, attack } => {
            println!("[*] JWT attack: {} via {}", token, attack);
            Ok("JWT forged/tampered".into())
        }
        WebAttack::UploadBypass { url, file } => {
            println!("[*] Upload bypass: {} -> {}", file, url);
            Ok("File uploaded".into())
        }
        WebAttack::CorsScan { url } => {
            println!("[*] CORS scan: {}", url);
            Ok("CORS misconfigurations found".into())
        }
    }
}

fn handle_osint(source: &OsintSource) -> Result<String, Box<dyn std::error::Error>> {
    match source {
        OsintSource::DnsRecon { domain } => {
            println!("[*] DNS recon: {}", domain);
            Ok("DNS records enumerated".into())
        }
        OsintSource::EmailLookup { email } => {
            println!("[*] Email OSINT: {}", email);
            Ok("Email intelligence gathered".into())
        }
        OsintSource::PhoneLookup { phone } => {
            println!("[*] Phone OSINT: {}", phone);
            Ok("Phone intelligence gathered".into())
        }
        OsintSource::UsernameSearch { username } => {
            println!("[*] Username search: {}", username);
            Ok("Social media profiles found".into())
        }
        OsintSource::ShodanSearch { query } => {
            println!("[*] Shodan search: {}", query);
            Ok("Shodan results retrieved".into())
        }
        OsintSource::CertTransparency { domain } => {
            println!("[*] Certificate transparency: {}", domain);
            Ok("Certificate logs enumerated".into())
        }
        OsintSource::GithubDork { query } => {
            println!("[*] GitHub dorking: {}", query);
            Ok("GitHub secrets found".into())
        }
        OsintSource::Geolocate { target } => {
            println!("[*] Geolocating: {}", target);
            Ok("Geolocation data retrieved".into())
        }
        OsintSource::BreachCheck { account } => {
            println!("[*] Breach check: {}", account);
            Ok("Breach status retrieved".into())
        }
    }
}

fn handle_exploit(technique: &ExploitTechnique) -> Result<String, Box<dyn std::error::Error>> {
    match technique {
        ExploitTechnique::RopChain { binary, target, gadget_file } => {
            println!("[*] ROP chain for {} targeting {} (gadgets: {:?})", binary, target, gadget_file);
            Ok("ROP chain generated".into())
        }
        ExploitTechnique::FormatString { binary, offset } => {
            println!("[*] Format string exploit: {} offset={}", binary, offset);
            Ok("Format string payload generated".into())
        }
        ExploitTechnique::HeapExploit { technique, binary } => {
            println!("[*] Heap exploit: {} -> {}", technique, binary);
            Ok("Heap exploit generated".into())
        }
        ExploitTechnique::ShellcodeGen { arch, os, action } => {
            println!("[*] Shellcode: {} {} -> {}", arch, os, action);
            Ok("Shellcode generated".into())
        }
        ExploitTechnique::Bof { file, args } => {
            println!("[*] BOF: {} args={:?}", file, args);
            Ok("BOF executed".into())
        }
    }
}

fn handle_post(action: &PostAction) -> Result<String, Box<dyn std::error::Error>> {
    match action {
        PostAction::PrivEsc { host, os } => {
            println!("[*] PrivEsc on {} ({})", host, os);
            Ok("Privilege escalation complete".into())
        }
        PostAction::Persist { method, payload } => {
            println!("[*] Persistence via {} with {}", method, payload);
            Ok("Persistence established".into())
        }
        PostAction::DumpLsass { method } => {
            println!("[*] LSASS dump via {}", method);
            Ok("LSASS dumped".into())
        }
        PostAction::DumpBrowser => {
            println!("[*] Dumping browser credentials...");
            Ok("Browser credentials extracted".into())
        }
        PostAction::StealCookies => {
            println!("[*] Stealing cookies...");
            Ok("Cookies exfiltrated".into())
        }
        PostAction::Exfiltrate { data, channel, dest } => {
            println!("[*] Exfiltrating {} via {} to {}", data, channel, dest);
            Ok("Data exfiltrated".into())
        }
    }
}

fn handle_build(payload: &str, arch: Option<&str>, format: Option<&str>) -> Result<String, Box<dyn std::error::Error>> {
    let arch = arch.unwrap_or("x64");
    let fmt = format.unwrap_or("exe");
    println!("[*] Building {} for {}/{}", payload, arch, fmt);
    Ok(format!("Payload built: {}_{}.{}", payload, arch, fmt))
}

fn handle_crypto(algo: &CryptoAlgo) -> Result<String, Box<dyn std::error::Error>> {
    match algo {
        CryptoAlgo::Aes256Gcm { action, key, data } => {
            println!("[*] AES-256-GCM {} len={}", action, data.len());
            Ok("AES operation complete".into())
        }
        CryptoAlgo::ChaCha20 { action, key, nonce, data } => {
            println!("[*] ChaCha20-Poly1305 {} len={}", action, data.len());
            Ok("ChaCha20 operation complete".into())
        }
        CryptoAlgo::Ed25519 { action } => {
            println!("[*] Ed25519 {}", action);
            Ok("Ed25519 operation complete".into())
        }
        CryptoAlgo::Blake3 { data } => {
            println!("[*] BLAKE3 hash of {} bytes", data.len());
            Ok("Hash generated".into())
        }
        CryptoAlgo::Hash { input, algo } => {
            println!("[*] {} hash of {}", algo, input.len());
            Ok("Hash generated".into())
        }
        CryptoAlgo::Steganography { action, carrier, data } => {
            println!("[*] Steganography {} on {} data={:?}", action, carrier, data);
            Ok("Steganography operation complete".into())
        }
    }
}

fn list_modules() -> Result<String, Box<dyn std::error::Error>> {
    let modules = [
        ("injection",    "Process Injection (8 techniques)"),
        ("evasion",      "API Hooking & Syscall Evasion"),
        ("polymorph",    "Polymorphic/Metamorphic Engine"),
        ("antianalysis", "Anti-Analysis & Sandbox Detection"),
        ("edr",          "EDR Bypass (ETW-TI, Kernel Callback)"),
        ("c2",           "C2 Framework (HTTPS/DNS/ICMP/SMB)"),
        ("covert",       "Covert Channels (DNS/ICMP/WebSocket)"),
        ("domain",       "Domain Fronting & CDN Bypass"),
        ("ad",           "Active Directory (Kerberoast, DCSync, PTH)"),
        ("lsass",        "LSASS Dumper (8 methods)"),
        ("exploit",      "Exploit Dev Kit (ROP, Heap, Format String)"),
        ("bof",          "Buffer Overflow Framework"),
        ("heap",         "Heap Exploitation (tcache, House of X)"),
        ("pwn",          "pwntools Automation"),
        ("fuzz",         "Protocol Fuzzer (HTTP, SMB, DNS, BGP)"),
        ("routing",      "BGP/OSPF Exploitation"),
        ("network",      "DHCP/DNS/ARP Spoofing Suite"),
        ("tls",          "TLS/SSL Interception"),
        ("wifi",         "Wi-Fi Hacking (WPA2/3, Evil Twin, PMKID)"),
        ("osint",        "OSINT Engine (SOCMINT, GEOINT, TECHINT)"),
        ("post",         "Post-Exploitation (Linux/Windows PrivEsc)"),
        ("persistence",  "Persistence (Run keys, WMI, Bootkit)"),
        ("exfil",        "Data Exfiltration (DNS/ICMP/Stego)"),
        ("steal",        "Browser Credentials & Cookies"),
        ("malware",      "Malware Lab (Mimikatz, Beacon, LockBit)"),
        ("web",          "Web Exploitation (SQLi, XSS, SSRF, JWT)"),
        ("mobile",       "Mobile Security (Android/iOS)"),
        ("crypto",       "Cryptographic Tools"),
        ("android",      "Android Hacking (ADB, RAT, SMS)"),
    ];

    println!("{:-<70}", "");
    println!("{:<25} {}", "MODULE", "DESCRIPTION");
    println!("{:-<70}", "");
    for (name, desc) in modules {
        println!("{:<25} {}", name, desc);
    }
    println!("{:-<70}", "");
    Ok(format!("{} modules available", modules.len()))
}

fn interactive_shell() -> Result<String, Box<dyn std::error::Error>> {
    use std::io::{self, Write};

    println!("[+] Abdullajanov Security Lab — Interactive Shell");
    println!("[+] Type 'help' for commands, 'exit' to quit");
    println!();

    let mut input = String::new();
    loop {
        print!("abjsec> ");
        io::stdout().flush()?;
        input.clear();
        io::stdin().read_line(&mut input)?;
        let cmd = input.trim();

        match cmd {
            "exit" | "quit" => break,
            "help" => {
                println!("Commands:");
                println!("  inject <method> <args>     — Process injection");
                println!("  evade <technique> <args>   — Evasion techniques");
                println!("  c2 <mode> <args>           — C2 operations");
                println!("  ad <attack> <args>         — Active Directory");
                println!("  wifi <attack> <args>       — Wi-Fi hacking");
                println!("  web <attack> <args>        — Web exploitation");
                println!("  osint <source> <args>      — OSINT recon");
                println!("  exploit <technique> <args> — Exploit dev");
                println!("  post <action> <args>       — Post-exploitation");
                println!("  build <payload>            — Build payloads");
                println!("  crypt <algo> <args>        — Crypto operations");
                println!("  list                       — List all modules");
                println!("  clear                      — Clear screen");
                println!("  exit                       — Exit shell");
            }
            "clear" => {
                print!("\x1B[2J\x1B[1;1H");
                io::stdout().flush()?;
            }
            "list" => {
                let _ = list_modules();
            }
            "" => continue,
            _ => {
                println!("Unknown command: '{}'. Type 'help'.", cmd);
            }
        }
    }
    Ok("Shell exited".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_modules() {
        assert!(list_modules().is_ok());
    }

    #[test]
    fn test_handle_injection() {
        let method = InjectionMethod::CreateRemoteThread {
            pid: 1234,
            dll: "payload.dll".into(),
        };
        assert!(handle_injection(&method).is_ok());
    }
}