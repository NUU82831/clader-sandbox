#include "ipc_protocol.h"
#include "hook_engine.h"

#include <winternl.h>
#include <atomic>

namespace clader {

namespace {

using SleepFn = VOID(WINAPI*)(DWORD);
using SleepExFn = DWORD(WINAPI*)(DWORD, BOOL);
using GetTickCount64Fn = ULONGLONG(WINAPI*)();
using IsDebuggerPresentFn = BOOL(WINAPI*)();
using CheckRemoteDebuggerPresentFn = BOOL(WINAPI*)(HANDLE, PBOOL);
using NtDelayExecutionFn = NTSTATUS(NTAPI*)(BOOLEAN, PLARGE_INTEGER);
using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

SleepFn g_orig_Sleep = nullptr;
SleepExFn g_orig_SleepEx = nullptr;
GetTickCount64Fn g_orig_GetTickCount64 = nullptr;
IsDebuggerPresentFn g_orig_IsDebuggerPresent = nullptr;
CheckRemoteDebuggerPresentFn g_orig_CheckRemoteDebuggerPresent = nullptr;
NtDelayExecutionFn g_orig_NtDelayExecution = nullptr;
NtQueryInformationProcessFn g_orig_NtQueryInformationProcess = nullptr;

std::atomic<uint64_t> g_accelerated_ms{0};

void PatchPebBeingDebugged() {
#if defined(_M_X64)
    auto peb = reinterpret_cast<uint8_t*>(__readgsqword(0x60));
    if (peb) {
        peb[2] = 0; // BeingDebugged = FALSE
        *reinterpret_cast<uint32_t*>(peb + 0xBC) &= ~0x70u; // Clear NtGlobalFlag heap debug bits
    }
#elif defined(_M_IX86)
    auto peb = reinterpret_cast<uint8_t*>(__readfsdword(0x30));
    if (peb) {
        peb[2] = 0;
        *reinterpret_cast<uint32_t*>(peb + 0x68) &= ~0x70u;
    }
#endif
}

VOID WINAPI HookedSleep(DWORD dwMilliseconds) {
    if (!IsInHook() && GetConfig().time_acceleration && dwMilliseconds > 1000 && dwMilliseconds != INFINITE) {
        HookGuard guard;
        g_accelerated_ms.fetch_add(dwMilliseconds - 25, std::memory_order_relaxed);
        EmitEvent(
            "SYSTEM",
            "MEDIUM",
            "Sleep",
            "Fast-forwarded evasion sleep of " + std::to_string(dwMilliseconds) + "ms -> 25ms",
            "T1497.003",
            false
        );
        g_orig_Sleep(25);
        return;
    }
    g_orig_Sleep(dwMilliseconds);
}

DWORD WINAPI HookedSleepEx(DWORD dwMilliseconds, BOOL bAlertable) {
    if (!IsInHook() && GetConfig().time_acceleration && dwMilliseconds > 1000 && dwMilliseconds != INFINITE) {
        HookGuard guard;
        g_accelerated_ms.fetch_add(dwMilliseconds - 25, std::memory_order_relaxed);
        EmitEvent(
            "SYSTEM",
            "MEDIUM",
            "SleepEx",
            "Fast-forwarded evasion SleepEx of " + std::to_string(dwMilliseconds) + "ms -> 25ms",
            "T1497.003",
            false
        );
        return g_orig_SleepEx(25, bAlertable);
    }
    return g_orig_SleepEx(dwMilliseconds, bAlertable);
}

ULONGLONG WINAPI HookedGetTickCount64() {
    ULONGLONG base = g_orig_GetTickCount64 ? g_orig_GetTickCount64() : 0;
    // Also add 45 minutes of realistic uptime spoofing
    return base + g_accelerated_ms.load(std::memory_order_relaxed) + (45ULL * 60ULL * 1000ULL);
}

BOOL WINAPI HookedIsDebuggerPresent() {
    return FALSE;
}

BOOL WINAPI HookedCheckRemoteDebuggerPresent(HANDLE /*hProcess*/, PBOOL pbDebuggerPresent) {
    if (pbDebuggerPresent) {
        *pbDebuggerPresent = FALSE;
    }
    return TRUE;
}

NTSTATUS NTAPI HookedNtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) {
    if (!IsInHook() && GetConfig().time_acceleration && DelayInterval && DelayInterval->QuadPart < -10000000LL) {
        HookGuard guard;
        int64_t ms = (-DelayInterval->QuadPart) / 10000LL;
        if (ms > 1000 && ms < 86400000LL) {
            g_accelerated_ms.fetch_add(static_cast<uint64_t>(ms - 25), std::memory_order_relaxed);
            LARGE_INTEGER fast{};
            fast.QuadPart = -250000LL; // 25ms
            return g_orig_NtDelayExecution(Alertable, &fast);
        }
    }
    return g_orig_NtDelayExecution(Alertable, DelayInterval);
}

NTSTATUS NTAPI HookedNtQueryInformationProcess(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
) {
    NTSTATUS st = g_orig_NtQueryInformationProcess(
        ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength
    );
    if (NT_SUCCESS(st) && ProcessInformation) {
        // ProcessDebugPort (7)
        if (ProcessInformationClass == ProcessDebugPort && ProcessInformationLength >= sizeof(uintptr_t)) {
            *reinterpret_cast<uintptr_t*>(ProcessInformation) = 0;
        }
        // ProcessDebugObjectHandle (30)
        if (static_cast<ULONG>(ProcessInformationClass) == 30) {
            return static_cast<NTSTATUS>(0xC0000353L); // STATUS_PORT_NOT_SET
        }
        // ProcessDebugFlags (31) -> 1 means NOT debugged
        if (static_cast<ULONG>(ProcessInformationClass) == 31 && ProcessInformationLength >= sizeof(ULONG)) {
            *reinterpret_cast<ULONG*>(ProcessInformation) = 1;
        }
    }
    return st;
}

} // namespace

bool InstallAntiEvasionHooks() {
    PatchPebBeingDebugged();
    auto& eng = HookEngine::Instance();
    eng.InstallInlineHook(L"ntdll.dll", "NtDelayExecution", &HookedNtDelayExecution, reinterpret_cast<void**>(&g_orig_NtDelayExecution));
    eng.InstallInlineHook(L"ntdll.dll", "NtQueryInformationProcess", &HookedNtQueryInformationProcess, reinterpret_cast<void**>(&g_orig_NtQueryInformationProcess));

    eng.RegisterIatHook("kernel32.dll", "Sleep", &HookedSleep, reinterpret_cast<void**>(&g_orig_Sleep));
    eng.RegisterIatHook("kernel32.dll", "SleepEx", &HookedSleepEx, reinterpret_cast<void**>(&g_orig_SleepEx));
    eng.RegisterIatHook("kernel32.dll", "GetTickCount64", &HookedGetTickCount64, reinterpret_cast<void**>(&g_orig_GetTickCount64));
    eng.RegisterIatHook("kernel32.dll", "IsDebuggerPresent", &HookedIsDebuggerPresent, reinterpret_cast<void**>(&g_orig_IsDebuggerPresent));
    eng.RegisterIatHook("kernel32.dll", "CheckRemoteDebuggerPresent", &HookedCheckRemoteDebuggerPresent, reinterpret_cast<void**>(&g_orig_CheckRemoteDebuggerPresent));
    return true;
}

} // namespace clader
