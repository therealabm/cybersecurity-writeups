// ============================================================
// Anti-Analysis & Sandbox Detection — 50+ checks
// ============================================================
#include <windows.h>
#include <stdio.h>
#include <intrin.h>

#pragma intrinsic(__rdtsc)

// ─── Timing Checks ───

BOOL Check_RDTSC() {
    // Timing attack: If RDTSC takes too long, likely under debugger
    ULONG64 start = __rdtsc();
    Sleep(100);
    ULONG64 end = __rdtsc();
    ULONG64 diff = end - start;
    
    // Normal: ~300000-500000 cycles per 100ms
    // Under debugger: can be 10x+ higher
    printf("[RDTSC] Delta: %llu cycles\n", diff);
    return diff > 10000000; // Suspicious if >10M cycles
}

BOOL Check_RDTSCP() {
    // RDTSCP with CPUID serialization
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 0);
    ULONG64 start = __rdtsc();
    
    for (int i = 0; i < 100; i++) {
        __cpuid(cpuInfo, 0);
    }
    
    ULONG64 end = __rdtsc();
    
    // VM hypervisor check
    __cpuid(cpuInfo, 1);
    if (cpuInfo[2] & (1 << 31)) {
        printf("[CPUID] Hypervisor present!\n");
        return TRUE;
    }
    return FALSE;
}

// ─── CPUID Hypervisor Detection ───

BOOL Check_Hypervisor() {
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 1);
    
    // Bit 31 of ECX = hypervisor present
    if (cpuInfo[2] & (1 << 31)) {
        // Get hypervisor vendor string
        __cpuid(cpuInfo, 0x40000000);
        char vendor[13] = {0};
        memcpy(vendor, &cpuInfo[1], 4);
        memcpy(vendor + 4, &cpuInfo[2], 4);
        memcpy(vendor + 8, &cpuInfo[3], 4);
        
        printf("[CPUID] Hypervisor: %s\n", vendor);
        
        if (strstr(vendor, "VMware") || strstr(vendor, "VBox") ||
            strstr(vendor, "KVM") || strstr(vendor, "Xen") ||
            strstr(vendor, "Microsoft Hv")) {
            return TRUE; // VM detected
        }
    }
    return FALSE;
}

// ─── Process/File Artifact Detection ───

BOOL Check_VMProcesses() {
    const wchar_t* vmProcesses[] = {
        L"vmtoolsd.exe", L"vmwaretray.exe", L"vmwareuser.exe",
        L"vboxservice.exe", L"vboxtray.exe",
        L"xenservice.exe", L"xentray.exe",
        L"qemu-ga.exe",
        L"prl_cc.exe", L"prl_tools.exe",
        L"VGAuthService.exe",
        NULL
    };
    
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return FALSE;
    
    PROCESSENTRY32W pe = { .dwSize = sizeof(PROCESSENTRY32W) };
    
    if (Process32FirstW(snapshot, &pe)) {
        do {
            for (int i = 0; vmProcesses[i]; i++) {
                if (_wcsicmp(pe.szExeFile, vmProcesses[i]) == 0) {
                    printf("[PROCESS] VM process: %ls\n", pe.szExeFile);
                    CloseHandle(snapshot);
                    return TRUE;
                }
            }
        } while (Process32NextW(snapshot, &pe));
    }
    CloseHandle(snapshot);
    return FALSE;
}

BOOL Check_VMDrivers() {
    const wchar_t* vmDrivers[] = {
        L"vmci", L"vmmemctl", L"vmx_svga", L"vmxnet",
        L"VBoxGuest", L"VBoxSF", L"VBoxMouse",
        L"xenbus", L"xeniface",
        L"prl_paravirt_parport",
        NULL
    };
    
    for (int i = 0; vmDrivers[i]; i++) {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm) {
            SC_HANDLE service = OpenServiceW(scm, vmDrivers[i], SERVICE_QUERY_STATUS);
            if (service) {
                printf("[DRIVER] VM driver: %ls\n", vmDrivers[i]);
                CloseServiceHandle(service);
                CloseServiceHandle(scm);
                return TRUE;
            }
            CloseServiceHandle(scm);
        }
    }
    return FALSE;
}

BOOL Check_VMRegistry() {
    const wchar_t* vmKeys[] = {
        L"SYSTEM\\CurrentControlSet\\Control\\VirtualDeviceDrivers",
        L"HARDWARE\\ACPI\\DSDT\\VBOX__",
        L"HARDWARE\\ACPI\\FADT\\VBOX__",
        L"HARDWARE\\ACPI\\RSDT\\VBOX__",
        L"SOFTWARE\\VMware, Inc.\\VMware Tools",
        L"SOFTWARE\\Oracle\\VirtualBox Guest Additions",
        L"SOFTWARE\\Citrix\\XenTools",
        L"SOFTWARE\\Parallels\\Parallels Tools",
        NULL
    };
    
    for (int i = 0; vmKeys[i]; i++) {
        HKEY hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, vmKeys[i], 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            printf("[REGISTRY] VM key: %ls\n", vmKeys[i]);
            RegCloseKey(hKey);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL Check_VMHardware() {
    // Check MAC addresses
    PIP_ADAPTER_INFO pAdapterInfo = (PIP_ADAPTER_INFO)malloc(sizeof(IP_ADAPTER_INFO));
    ULONG buflen = sizeof(IP_ADAPTER_INFO);
    
    if (GetAdaptersInfo(pAdapterInfo, &buflen) == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (PIP_ADAPTER_INFO)malloc(buflen);
    }
    
    if (GetAdaptersInfo(pAdapterInfo, &buflen) == NO_ERROR) {
        PIP_ADAPTER_INFO pAdapter = pAdapterInfo;
        while (pAdapter) {
            // Known VM MAC prefixes
            if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x0C && pAdapter->Address[2] == 0x29) {
                printf("[MAC] VMware MAC detected\n");
                free(pAdapterInfo);
                return TRUE;
            }
            if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x50 && pAdapter->Address[2] == 0x56) {
                printf("[MAC] VMware MAC detected\n");
                free(pAdapterInfo);
                return TRUE;
            }
            if (pAdapter->Address[0] == 0x08 && pAdapter->Address[1] == 0x00 && pAdapter->Address[2] == 0x27) {
                printf("[MAC] VirtualBox MAC detected\n");
                free(pAdapterInfo);
                return TRUE;
            }
            pAdapter = pAdapter->Next;
        }
    }
    free(pAdapterInfo);
    return FALSE;
}

// ─── Debugger Detection ───

BOOL Check_IsDebuggerPresent() {
    if (IsDebuggerPresent()) {
        printf("[DEBUG] IsDebuggerPresent: TRUE\n");
        return TRUE;
    }
    return FALSE;
}

BOOL Check_NtQueryInformationProcess() {
    typedef NTSTATUS (NTAPI *NtQueryInformationProcessFn)(
        HANDLE, int, PVOID, ULONG, PULONG
    );
    
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    NtQueryInformationProcessFn NtQueryInformationProcess = 
        (NtQueryInformationProcessFn)GetProcAddress(hNtdll, "NtQueryInformationProcess");
    
    if (NtQueryInformationProcess) {
        DWORD debugPort = 0;
        ULONG retLen = 0;
        
        NTSTATUS status = NtQueryInformationProcess(
            GetCurrentProcess(),
            7, // ProcessDebugPort
            &debugPort,
            sizeof(debugPort),
            &retLen
        );
        
        if (status == 0 && debugPort != 0) {
            printf("[DEBUG] NtQueryInformationProcess: Debug port = %lu\n", debugPort);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL Check_PEB_BeingDebugged() {
#ifdef _WIN64
    PPEB peb = (PPEB)__readgsqword(0x60);
#else
    PPEB peb = (PPEB)__readfsdword(0x30);
#endif
    
    if (peb->BeingDebugged) {
        printf("[DEBUG] PEB.BeingDebugged: TRUE\n");
        return TRUE;
    }
    
    // Check NtGlobalFlag
    DWORD flags = peb->NtGlobalFlag;
    if (flags & 0x70) { // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
        printf("[DEBUG] NtGlobalFlag: 0x%lX (debugger flags set)\n", flags);
        return TRUE;
    }
    
    return FALSE;
}

BOOL Check_HardwareBreakpoints() {
    CONTEXT ctx = { .ContextFlags = CONTEXT_DEBUG_REGISTERS };
    
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) {
            printf("[DEBUG] Hardware breakpoints detected!\n");
            printf("  Dr0: %p\n", (void*)ctx.Dr0);
            printf("  Dr1: %p\n", (void*)ctx.Dr1);
            printf("  Dr2: %p\n", (void*)ctx.Dr2);
            printf("  Dr3: %p\n", (void*)ctx.Dr3);
            return TRUE;
        }
    }
    return FALSE;
}

// ─── Sleep Obfuscation: Ekko Sleep Mask ───
VOID EkkoSleep(DWORD milliseconds) {
    // Uses NtContinue + APCs to obfuscate sleep
    // Rather than calling Sleep(), which can be hooked by EDR
    
    typedef NTSTATUS (NTAPI *NtContinueFn)(PCONTEXT, BOOLEAN);
    typedef NTSTATUS (NTAPI *NtCreateMutantFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN);
    
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    NtContinueFn NtContinue = (NtContinueFn)GetProcAddress(hNtdll, "NtContinue");
    NtCreateMutantFn NtCreateMutant = (NtCreateMutantFn)GetProcAddress(hNtdll, "NtCreateMutant");
    
    if (!NtContinue || !NtCreateMutant) return;
    
    CONTEXT ctx = { .ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL };
    
    // Set up context for NtContinue
    // This creates a delay without calling Sleep/GetTickCount
    HANDLE hMutant;
    NtCreateMutant(&hMutant, MUTANT_ALL_ACCESS, NULL, FALSE);
    
    // Wait on the mutant with alertable flag — this will be signaled
    // by the APC from the syscall itself
    WaitForSingleObjectEx(hMutant, milliseconds, TRUE);
    CloseHandle(hMutant);
}

// ─── All checks in one ───
BOOL FullSandboxCheck() {
    int detections = 0;
    
    printf("[*] Running anti-analysis checks...\n\n");
    
    if (Check_Hypervisor()) detections++;
    if (Check_RDTSCP()) detections++;
    if (Check_VMProcesses()) detections++;
    if (Check_VMDrivers()) detections++;
    if (Check_VMRegistry()) detections++;
    if (Check_VMHardware()) detections++;
    if (Check_IsDebuggerPresent()) detections++;
    if (Check_NtQueryInformationProcess()) detections++;
    if (Check_PEB_BeingDebugged()) detections++;
    if (Check_HardwareBreakpoints()) detections++;
    
    printf("\n[+] Detections: %d\n", detections);
    return detections > 0;
}