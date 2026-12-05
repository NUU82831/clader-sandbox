#include "ipc_protocol.h"
#include "hook_engine.h"

#include <winternl.h>
#include <algorithm>
#include <cstdio>

namespace clader {

namespace {

using NtAllocateVirtualMemoryFn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
using NtProtectVirtualMemoryFn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
using NtWriteVirtualMemoryFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using NtUnmapViewOfSectionFn = NTSTATUS(NTAPI*)(HANDLE, PVOID);
using NtQueueApcThreadFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, PVOID, PVOID);
using NtResumeThreadFn = NTSTATUS(NTAPI*)(HANDLE, PULONG);
using NtLoadDriverFn = NTSTATUS(NTAPI*)(PUNICODE_STRING);
using NtSetSystemInformationFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG);

using CreateProcessWFn = BOOL(WINAPI*)(
    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
    BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION
);
using CreateRemoteThreadFn = HANDLE(WINAPI*)(
    HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD
);
using CreateServiceWFn = SC_HANDLE(WINAPI*)(
    SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR
);
using DeviceIoControlFn = BOOL(WINAPI*)(
    HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED
);

NtAllocateVirtualMemoryFn g_orig_NtAllocateVirtualMemory = nullptr;
NtProtectVirtualMemoryFn g_orig_NtProtectVirtualMemory = nullptr;
NtWriteVirtualMemoryFn g_orig_NtWriteVirtualMemory = nullptr;
NtUnmapViewOfSectionFn g_orig_NtUnmapViewOfSection = nullptr;
NtQueueApcThreadFn g_orig_NtQueueApcThread = nullptr;
NtResumeThreadFn g_orig_NtResumeThread = nullptr;
NtLoadDriverFn g_orig_NtLoadDriver = nullptr;
NtSetSystemInformationFn g_orig_NtSetSystemInformation = nullptr;

CreateProcessWFn g_orig_CreateProcessW = nullptr;
CreateRemoteThreadFn g_orig_CreateRemoteThread = nullptr;
CreateServiceWFn g_orig_CreateServiceW = nullptr;
DeviceIoControlFn g_orig_DeviceIoControl = nullptr;

bool IsRemoteProcess(HANDLE h) {
    return h != nullptr && h != GetCurrentProcess() && GetProcessId(h) != GetCurrentProcessId();
}

std::string HexAddr(const void* p) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(p)));
    return buf;
}

NTSTATUS NTAPI HookedNtAllocateVirtualMemory(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect
) {
    NTSTATUS status = g_orig_NtAllocateVirtualMemory(
        ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect
    );
    if (IsInHook() || !NT_SUCCESS(status)) return status;
    HookGuard guard;

    bool is_rwx = (Protect == PAGE_EXECUTE_READWRITE);
    bool is_remote = IsRemoteProcess(ProcessHandle);
    SIZE_T sz = RegionSize ? *RegionSize : 0;
    void* base = BaseAddress ? *BaseAddress : nullptr;

    if (is_remote) {
        EmitEvent(
            "INJECTION",
            "CRITICAL",
            "NtAllocateVirtualMemory",
            "Cross-process memory allocation in remote PID " + std::to_string(GetProcessId(ProcessHandle)),
            "T1055",
            false,
            "\"base\":\"" + HexAddr(base) + "\",\"size\":" + std::to_string(sz) +
            ",\"target_pid\":" + std::to_string(GetProcessId(ProcessHandle))
        );
    } else if (is_rwx && sz >= 64) {
        EmitEvent(
            "MEMORY",
            "HIGH",
            "NtAllocateVirtualMemory",
            "RWX executable memory allocated (" + std::to_string(sz) + " bytes at " + HexAddr(base) + ")",
            "T1055.012",
            false,
            "\"base\":\"" + HexAddr(base) + "\",\"size\":" + std::to_string(sz) + ",\"prot\":\"RWX\",\"trigger\":\"ALLOC_RWX\""
        );
    }
    return status;
}

NTSTATUS NTAPI HookedNtProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect
) {
    NTSTATUS status = g_orig_NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    if (IsInHook() || !NT_SUCCESS(status)) return status;
    HookGuard guard;

    if (NewProtect == PAGE_EXECUTE_READWRITE || NewProtect == PAGE_EXECUTE_READ) {
        SIZE_T sz = RegionSize ? *RegionSize : 0;
        void* base = BaseAddress ? *BaseAddress : nullptr;
        EmitEvent(
            "MEMORY",
            NewProtect == PAGE_EXECUTE_READWRITE ? "HIGH" : "MEDIUM",
            "NtProtectVirtualMemory",
            std::string("Memory transitioned to ") + (NewProtect == PAGE_EXECUTE_READWRITE ? "RWX" : "RX") +
            " at " + HexAddr(base) + " (" + std::to_string(sz) + " bytes)",
            "T1027.002",
            false,
            "\"base\":\"" + HexAddr(base) + "\",\"size\":" + std::to_string(sz) + ",\"trigger\":\"VIRTUAL_PROTECT_RWX\""
        );
    }
    return status;
}

NTSTATUS NTAPI HookedNtWriteVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten
) {
    if (!IsInHook() && IsRemoteProcess(ProcessHandle)) {
        HookGuard guard;
        EmitEvent(
            "INJECTION",
            "CRITICAL",
            "NtWriteVirtualMemory",
            "Process injection write into remote PID " + std::to_string(GetProcessId(ProcessHandle)) +
            " (" + std::to_string(NumberOfBytesToWrite) + " bytes)",
            "T1055.012",
            false,
            "\"base\":\"" + HexAddr(BaseAddress) + "\",\"size\":" + std::to_string(NumberOfBytesToWrite) +
            ",\"target_pid\":" + std::to_string(GetProcessId(ProcessHandle))
        );
    }
    return g_orig_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten);
}

NTSTATUS NTAPI HookedNtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress) {
    if (!IsInHook() && IsRemoteProcess(ProcessHandle)) {
        HookGuard guard;
        EmitEvent(
            "INJECTION",
            "CRITICAL",
            "NtUnmapViewOfSection",
            "PROCESS HOLLOWING DETECTED: Unmapped image section in remote PID " +
            std::to_string(GetProcessId(ProcessHandle)),
            "T1055.012",
            false,
            "\"base\":\"" + HexAddr(BaseAddress) + "\",\"target_pid\":" + std::to_string(GetProcessId(ProcessHandle))
        );
    }
    return g_orig_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
}

NTSTATUS NTAPI HookedNtQueueApcThread(HANDLE ThreadHandle, PVOID ApcRoutine, PVOID Arg1, PVOID Arg2, PVOID Arg3) {
    if (!IsInHook()) {
        HookGuard guard;
        EmitEvent(
            "INJECTION",
            "HIGH",
            "NtQueueApcThread",
            "APC injection queued to routine " + HexAddr(ApcRoutine),
            "T1055.004",
            false,
            "\"routine\":\"" + HexAddr(ApcRoutine) + "\""
        );
    }
    return g_orig_NtQueueApcThread(ThreadHandle, ApcRoutine, Arg1, Arg2, Arg3);
}

NTSTATUS NTAPI HookedNtResumeThread(HANDLE ThreadHandle, PULONG SuspendCount) {
    if (!IsInHook()) {
        HookGuard guard;
        EmitEvent("PROCESS", "INFO", "NtResumeThread", "Thread resumed (memory snapshot checkpoint)", "");
    }
    return g_orig_NtResumeThread(ThreadHandle, SuspendCount);
}

// Rootkit & Kernel-Escalation hard-block boundary
NTSTATUS NTAPI HookedNtLoadDriver(PUNICODE_STRING DriverServiceName) {
    HookGuard guard;
    std::string drv = "(unknown)";
    if (DriverServiceName && DriverServiceName->Buffer && DriverServiceName->Length > 0) {
        drv = WideToUtf8(std::wstring_view(DriverServiceName->Buffer, DriverServiceName->Length / sizeof(wchar_t)));
    }
    EmitEvent(
        "ROOTKIT",
        "CRITICAL",
        "NtLoadDriver",
        "BLOCKED KERNEL DRIVER LOAD / ROOTKIT ATTEMPT: " + drv,
        "T1014",
        true,
        "\"driver\":\"" + JsonEscape(drv) + "\""
    );
    return static_cast<NTSTATUS>(0xC0000022L); // STATUS_ACCESS_DENIED unconditionally
}

NTSTATUS NTAPI HookedNtSetSystemInformation(ULONG InfoClass, PVOID Info, ULONG Length) {
    // Block SystemLoadGdiDriverInformation (26), SystemLoadAndCallImage (38), SystemLoadGdiDriverInSystemSpace (54)
    if (InfoClass == 26 || InfoClass == 38 || InfoClass == 54) {
        HookGuard guard;
        EmitEvent(
            "ROOTKIT",
            "CRITICAL",
            "NtSetSystemInformation",
            "BLOCKED kernel image load via NtSetSystemInformation class " + std::to_string(InfoClass),
            "T1014",
            true
        );
        return static_cast<NTSTATUS>(0xC0000022L);
    }
    return g_orig_NtSetSystemInformation(InfoClass, Info, Length);
}

SC_HANDLE WINAPI HookedCreateServiceW(
    SC_HANDLE,
    LPCWSTR lpServiceName,
    LPCWSTR,
    DWORD,
    DWORD dwServiceType,
    DWORD,
    DWORD,
    LPCWSTR lpBinaryPathName,
    LPCWSTR,
    LPDWORD,
    LPCWSTR,
    LPCWSTR,
    LPCWSTR
) {
    HookGuard guard;
    std::string name = lpServiceName ? WideToUtf8(lpServiceName) : "";
    std::string bin = lpBinaryPathName ? WideToUtf8(lpBinaryPathName) : "";
    bool is_kernel = (dwServiceType & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) != 0;

    EmitEvent(
        is_kernel ? "ROOTKIT" : "REGISTRY",
        "CRITICAL",
        "CreateServiceW",
        (is_kernel ? "BLOCKED kernel driver service creation: " : "Blocked persistence service creation: ") + name + " -> " + bin,
        is_kernel ? "T1014" : "T1543.003",
        true,
        "\"service\":\"" + JsonEscape(name) + "\",\"binary\":\"" + JsonEscape(bin) + "\""
    );
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
}

BOOL WINAPI HookedDeviceIoControl(
    HANDLE hDevice,
    DWORD dwIoControlCode,
    LPVOID lpInBuffer,
    DWORD nInBufferSize,
    LPVOID lpOutBuffer,
    DWORD nOutBufferSize,
    LPDWORD lpBytesReturned,
    LPOVERLAPPED lpOverlapped
) {
    if (!IsInHook()) {
        HookGuard guard;
        // Common BYOVD physical read/write IOCTLs (RTCore64, DBUtil, GDRV)
        if (dwIoControlCode == 0x80002048 || dwIoControlCode == 0x8000204C ||
            dwIoControlCode == 0x9B0C1EC4 || dwIoControlCode == 0x9B0C1EC8 ||
            dwIoControlCode == 0xC3502808) {
            char code_hex[16]{};
            std::snprintf(code_hex, sizeof(code_hex), "0x%08lX", dwIoControlCode);
            EmitEvent(
                "ROOTKIT",
                "CRITICAL",
                "DeviceIoControl",
                std::string("BLOCKED known BYOVD vulnerable driver IOCTL ") + code_hex,
                "T1068",
                true,
                std::string("\"ioctl\":\"") + code_hex + "\""
            );
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return g_orig_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
                                  lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
}

HANDLE WINAPI HookedCreateRemoteThread(
    HANDLE hProcess,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    SIZE_T dwStackSize,
    LPTHREAD_START_ROUTINE lpStartAddress,
    LPVOID lpParameter,
    DWORD dwCreationFlags,
    LPDWORD lpThreadId
) {
    if (!IsInHook() && IsRemoteProcess(hProcess)) {
        HookGuard guard;
        EmitEvent(
            "INJECTION",
            "CRITICAL",
            "CreateRemoteThread",
            "Remote thread injection into PID " + std::to_string(GetProcessId(hProcess)) +
            " start=" + HexAddr(reinterpret_cast<const void*>(lpStartAddress)),
            "T1055",
            false,
            "\"target_pid\":" + std::to_string(GetProcessId(hProcess)) +
            ",\"start\":\"" + HexAddr(reinterpret_cast<const void*>(lpStartAddress)) + "\""
        );
    }
    return g_orig_CreateRemoteThread(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress,
                                     lpParameter, dwCreationFlags, lpThreadId);
}

BOOL WINAPI HookedCreateProcessW(
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    if (IsInHook() || !g_orig_CreateProcessW) {
        return g_orig_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                                     bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                     lpStartupInfo, lpProcessInformation);
    }
    HookGuard guard;
    std::string app = lpApplicationName ? WideToUtf8(lpApplicationName) : "";
    std::string cmd = lpCommandLine ? WideToUtf8(lpCommandLine) : app;
    std::string lower = cmd;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    // Block shadow copy tampering unconditionally
    if (lower.find("vssadmin") != std::string::npos ||
        lower.find("shadowcopy") != std::string::npos ||
        lower.find("wbadmin delete") != std::string::npos ||
        (lower.find("bcdedit") != std::string::npos && lower.find("recoveryenabled") != std::string::npos)) {
        EmitEvent(
            "PROCESS",
            "CRITICAL",
            "CreateProcessW",
            "BLOCKED shadow-copy / recovery destruction attempt: " + cmd,
            "T1490",
            true,
            "\"cmdline\":\"" + JsonEscape(cmd) + "\""
        );
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }

    std::string cat = "PROCESS";
    std::string sev = "LOW";
    std::string mitre;
    if (lower.find("powershell") != std::string::npos || lower.find("pwsh") != std::string::npos) {
        cat = "POWERSHELL";
        sev = (lower.find("-enc") != std::string::npos || lower.find("frombase64") != std::string::npos ||
               lower.find("add-mppreference") != std::string::npos) ? "CRITICAL" : "HIGH";
        mitre = "T1059.001";
    } else if (lower.find("mshta") != std::string::npos || lower.find("certutil") != std::string::npos ||
               lower.find("bitsadmin") != std::string::npos || lower.find("regsvr32") != std::string::npos ||
               lower.find("schtasks") != std::string::npos) {
        sev = "HIGH";
        mitre = "T1105";
    }

    bool created_suspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    if (created_suspended) {
        sev = "HIGH";
    }

    BOOL ok = g_orig_CreateProcessW(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation
    );

    DWORD child_pid = (ok && lpProcessInformation) ? lpProcessInformation->dwProcessId : 0;
    EmitEvent(
        cat,
        sev,
        "CreateProcessW",
        "Child process spawned" + std::string(created_suspended ? " [SUSPENDED]" : "") + ": " + cmd,
        mitre,
        false,
        "\"child_pid\":" + std::to_string(child_pid) + ",\"cmdline\":\"" + JsonEscape(cmd) + "\""
    );
    return ok;
}

} // namespace

bool InstallProcMemHooks() {
    auto& eng = HookEngine::Instance();
    eng.InstallInlineHook(L"ntdll.dll", "NtAllocateVirtualMemory", &HookedNtAllocateVirtualMemory, reinterpret_cast<void**>(&g_orig_NtAllocateVirtualMemory));
    eng.InstallInlineHook(L"ntdll.dll", "NtProtectVirtualMemory", &HookedNtProtectVirtualMemory, reinterpret_cast<void**>(&g_orig_NtProtectVirtualMemory));
    eng.InstallInlineHook(L"ntdll.dll", "NtWriteVirtualMemory", &HookedNtWriteVirtualMemory, reinterpret_cast<void**>(&g_orig_NtWriteVirtualMemory));
    eng.InstallInlineHook(L"ntdll.dll", "NtUnmapViewOfSection", &HookedNtUnmapViewOfSection, reinterpret_cast<void**>(&g_orig_NtUnmapViewOfSection));
    eng.InstallInlineHook(L"ntdll.dll", "NtQueueApcThread", &HookedNtQueueApcThread, reinterpret_cast<void**>(&g_orig_NtQueueApcThread));
    eng.InstallInlineHook(L"ntdll.dll", "NtResumeThread", &HookedNtResumeThread, reinterpret_cast<void**>(&g_orig_NtResumeThread));
    eng.InstallInlineHook(L"ntdll.dll", "NtLoadDriver", &HookedNtLoadDriver, reinterpret_cast<void**>(&g_orig_NtLoadDriver));
    eng.InstallInlineHook(L"ntdll.dll", "NtSetSystemInformation", &HookedNtSetSystemInformation, reinterpret_cast<void**>(&g_orig_NtSetSystemInformation));

    eng.RegisterIatHook("kernel32.dll", "CreateProcessW", &HookedCreateProcessW, reinterpret_cast<void**>(&g_orig_CreateProcessW));
    eng.RegisterIatHook("kernel32.dll", "CreateRemoteThread", &HookedCreateRemoteThread, reinterpret_cast<void**>(&g_orig_CreateRemoteThread));
    eng.RegisterIatHook("kernel32.dll", "DeviceIoControl", &HookedDeviceIoControl, reinterpret_cast<void**>(&g_orig_DeviceIoControl));
    eng.RegisterIatHook("advapi32.dll", "CreateServiceW", &HookedCreateServiceW, reinterpret_cast<void**>(&g_orig_CreateServiceW));
    return true;
}

} // namespace clader
