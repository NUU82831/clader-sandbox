#include "hook_engine.h"
#include "ipc_protocol.h"

#include <winternl.h>
#include <algorithm>
#include <cstring>

namespace clader {

namespace {

// Undocumented LdrRegisterDllNotification signatures (stable since Vista)
constexpr ULONG LDR_DLL_NOTIFICATION_REASON_LOADED = 1;

struct LDR_DLL_LOADED_NOTIFICATION_DATA {
    ULONG Flags;
    PCUNICODE_STRING FullDllName;
    PCUNICODE_STRING BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

union LDR_DLL_NOTIFICATION_DATA {
    LDR_DLL_LOADED_NOTIFICATION_DATA Loaded;
    LDR_DLL_LOADED_NOTIFICATION_DATA Unloaded;
};

using PLDR_DLL_NOTIFICATION_FUNCTION = VOID(CALLBACK*)(
    ULONG NotificationReason,
    const LDR_DLL_NOTIFICATION_DATA* NotificationData,
    PVOID Context
);

using LdrRegisterDllNotificationFn = NTSTATUS(NTAPI*)(
    ULONG Flags,
    PLDR_DLL_NOTIFICATION_FUNCTION NotificationFunction,
    PVOID Context,
    PVOID* Cookie
);

using LdrUnregisterDllNotificationFn = NTSTATUS(NTAPI*)(PVOID Cookie);

void CALLBACK OnDllNotification(
    ULONG reason,
    const LDR_DLL_NOTIFICATION_DATA* data,
    PVOID /*context*/
) {
    if (reason != LDR_DLL_NOTIFICATION_REASON_LOADED || !data || !data->Loaded.DllBase) {
        return;
    }
    HookGuard guard;
    if (!guard.Active()) return;

    auto mod = static_cast<HMODULE>(data->Loaded.DllBase);
    HookEngine::Instance().PatchModule(mod);

    if (data->Loaded.FullDllName && data->Loaded.FullDllName->Buffer) {
        std::wstring full(data->Loaded.FullDllName->Buffer,
                          data->Loaded.FullDllName->Length / sizeof(wchar_t));
        std::wstring lower = full;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
        // Flag potential DLL side-loading from non-system paths
        bool in_windows = (lower.find(L"\\windows\\system32\\") != std::wstring::npos ||
                           lower.find(L"\\windows\\syswow64\\") != std::wstring::npos ||
                           lower.find(L"\\windows\\winsxs\\") != std::wstring::npos);
        if (!in_windows && lower.find(L"clader_monitor") == std::wstring::npos) {
            std::string utf8 = WideToUtf8(full);
            EmitEvent(
                "PROCESS",
                "MEDIUM",
                "LdrLoadDll",
                "Non-system DLL loaded: " + utf8,
                "T1574.002",
                false,
                "\"dll_path\":\"" + JsonEscape(utf8) + "\""
            );
        }
    }
}

std::string ToLowerAscii(const char* s) {
    std::string out;
    if (!s) return out;
    while (*s) {
        char c = *s++;
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        out.push_back(c);
    }
    return out;
}

bool IsSelfOrSystemCoreModule(HMODULE mod) {
    if (!mod) return true;
    HMODULE self_mod = nullptr;
    if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&IsSelfOrSystemCoreModule),
            &self_mod)) {
        if (mod == self_mod) return true;
    }
    wchar_t path[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(mod, path, MAX_PATH);
    if (len == 0) return true;
    std::wstring lower(path, len);
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    if (lower.find(L"clader_monitor") != std::wstring::npos) return true;
    if (lower.ends_with(L"\\ntdll.dll") ||
        lower.ends_with(L"\\kernel32.dll") ||
        lower.ends_with(L"\\kernelbase.dll") ||
        lower.ends_with(L"\\ucrtbase.dll") ||
        lower.ends_with(L"\\msvcrt.dll") ||
        lower.ends_with(L"\\rpcrt4.dll") ||
        lower.ends_with(L"\\sechost.dll") ||
        lower.ends_with(L"\\advapi32.dll")) {
        return true;
    }
    return false;
}

} // namespace

HookEngine& HookEngine::Instance() {
    static HookEngine instance;
    return instance;
}

bool HookEngine::Initialize() {
    if (initialized_) return true;
    InitializeCriticalSection(&cs_);
    trampoline_capacity_ = 64 * 1024;
    trampoline_pool_ = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, trampoline_capacity_, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    );
    trampoline_used_ = 0;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto reg_fn = reinterpret_cast<LdrRegisterDllNotificationFn>(
            GetProcAddress(ntdll, "LdrRegisterDllNotification")
        );
        if (reg_fn) {
            reg_fn(0, &OnDllNotification, nullptr, &dll_notify_cookie_);
        }
    }
    initialized_ = true;
    return trampoline_pool_ != nullptr;
}

void HookEngine::Shutdown() {
    if (!initialized_) return;

    if (dll_notify_cookie_) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            auto unreg_fn = reinterpret_cast<LdrUnregisterDllNotificationFn>(
                GetProcAddress(ntdll, "LdrUnregisterDllNotification")
            );
            if (unreg_fn) {
                unreg_fn(dll_notify_cookie_);
            }
        }
        dll_notify_cookie_ = nullptr;
    }

    EnterCriticalSection(&cs_);
    for (const auto& patch : inline_patches_) {
        DWORD old_prot = 0;
        if (VirtualProtect(patch.target, patch.saved_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(patch.target, patch.saved_bytes, patch.saved_len);
            VirtualProtect(patch.target, patch.saved_len, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), patch.target, patch.saved_len);
        }
    }
    inline_patches_.clear();
    iat_hooks_.clear();
    LeaveCriticalSection(&cs_);

    if (trampoline_pool_) {
        VirtualFree(trampoline_pool_, 0, MEM_RELEASE);
        trampoline_pool_ = nullptr;
    }
    DeleteCriticalSection(&cs_);
    initialized_ = false;
}

void* HookEngine::AllocateTrampolineSlot(size_t size) {
    size_t aligned = (size + 15) & ~static_cast<size_t>(15);
    if (!trampoline_pool_ || trampoline_used_ + aligned > trampoline_capacity_) {
        return nullptr;
    }
    void* slot = trampoline_pool_ + trampoline_used_;
    trampoline_used_ += aligned;
    return slot;
}

bool HookEngine::RegisterIatHook(const char* dll_name, const char* func_name, void* detour, void** original_out) {
    if (!dll_name || !func_name || !detour) return false;
    IatHookEntry entry;
    entry.target_dll = ToLowerAscii(dll_name);
    entry.function_name = func_name;
    entry.detour = detour;
    entry.original_out = original_out;

    if (original_out && *original_out == nullptr) {
        HMODULE mod = GetModuleHandleA(dll_name);
        if (mod) {
            *original_out = reinterpret_cast<void*>(GetProcAddress(mod, func_name));
        }
    }

    EnterCriticalSection(&cs_);
    iat_hooks_.push_back(std::move(entry));
    LeaveCriticalSection(&cs_);
    return true;
}

bool HookEngine::PatchSingleModuleIat(HMODULE module, const IatHookEntry& entry) {
    if (!module || IsSelfOrSystemCoreModule(module)) return false;

    auto base = reinterpret_cast<uint8_t*>(module);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return false;

    auto desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);
    bool patched = false;

    for (; desc->Name != 0; ++desc) {
        const char* imp_name = reinterpret_cast<const char*>(base + desc->Name);
        if (ToLowerAscii(imp_name) != entry.target_dll) {
            continue;
        }
        auto orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk)
        );
        auto iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) continue;
            auto imp_by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(imp_by_name->Name), entry.function_name.c_str()) == 0) {
                DWORD old_prot = 0;
                if (VirtualProtect(&iat_thunk->u1.Function, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                    if (entry.original_out && *entry.original_out == nullptr) {
                        *entry.original_out = reinterpret_cast<void*>(iat_thunk->u1.Function);
                    }
                    iat_thunk->u1.Function = reinterpret_cast<uintptr_t>(entry.detour);
                    VirtualProtect(&iat_thunk->u1.Function, sizeof(uintptr_t), old_prot, &old_prot);
                    patched = true;
                }
            }
        }
    }
    return patched;
}

void HookEngine::PatchModule(HMODULE module) {
    if (!initialized_ || !module) return;
    EnterCriticalSection(&cs_);
    auto hooks_copy = iat_hooks_;
    LeaveCriticalSection(&cs_);

    for (const auto& entry : hooks_copy) {
        PatchSingleModuleIat(module, entry);
    }
}

void HookEngine::PatchAllLoadedModules() {
    if (!initialized_) return;
    // Patch main executable first
    HMODULE exe = GetModuleHandleW(nullptr);
    if (exe) {
        PatchModule(exe);
    }
    // Walk PEB InLoadOrderModuleList safely without needing psapi EnumProcessModules
    HMODULE mods[512]{};
    DWORD needed = 0;
    using EnumProcessModulesFn = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto enum_fn = k32 ? reinterpret_cast<EnumProcessModulesFn>(GetProcAddress(k32, "K32EnumProcessModules")) : nullptr;
    if (enum_fn && enum_fn(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        DWORD count = std::min<DWORD>(needed / sizeof(HMODULE), 512);
        for (DWORD i = 0; i < count; ++i) {
            PatchModule(mods[i]);
        }
    }
}

bool HookEngine::InstallInlineHook(const wchar_t* module_name, const char* func_name, void* detour, void** original_out) {
    if (!initialized_ || !module_name || !func_name || !detour || !original_out) return false;
    HMODULE mod = GetModuleHandleW(module_name);
    if (!mod) return false;
    auto target = reinterpret_cast<uint8_t*>(GetProcAddress(mod, func_name));
    if (!target) return false;

    EnterCriticalSection(&cs_);

#if defined(_M_X64)
    // Standard Windows x64 ntdll syscall stub:
    //   00: 4C 8B D1           mov r10, rcx
    //   03: B8 XX XX XX XX     mov eax, ssn
    //   08: F6 04 25 ...       test byte ptr [7FFE0308h], 1  (8 bytes)
    // Total clean prologue before branch: 16 bytes (or 14 bytes for abs jmp).
    // Check exact ntdll syscall signature so we never split an instruction!
    if (target[0] == 0x4C && target[1] == 0x8B && target[2] == 0xD1 && target[3] == 0xB8) {
        // Compute exact instruction boundary >= 14 bytes
        size_t copy_len = 8; // mov r10, rcx (3) + mov eax, imm32 (5)
        // Next is usually: F6 04 25 08 03 FE 7F 01 (8 bytes) -> total 16 bytes
        if (target[8] == 0xF6 && target[9] == 0x04 && target[10] == 0x25) {
            copy_len = 16;
        } else {
            // Unexpected stub layout: fail closed, rely on IAT hooks
            LeaveCriticalSection(&cs_);
            return false;
        }

        uint8_t* tramp = static_cast<uint8_t*>(AllocateTrampolineSlot(copy_len + 16));
        if (!tramp) {
            LeaveCriticalSection(&cs_);
            return false;
        }

        // Copy original prologue into trampoline
        std::memcpy(tramp, target, copy_len);
        // Append FF 25 00 00 00 00 <target + copy_len>
        uint8_t* back = tramp + copy_len;
        back[0] = 0xFF;
        back[1] = 0x25;
        back[2] = 0x00;
        back[3] = 0x00;
        back[4] = 0x00;
        back[5] = 0x00;
        uint64_t resume_addr = reinterpret_cast<uint64_t>(target + copy_len);
        std::memcpy(back + 6, &resume_addr, sizeof(resume_addr));

        InlinePatch patch{};
        patch.target = target;
        patch.saved_len = copy_len;
        std::memcpy(patch.saved_bytes, target, copy_len);
        patch.trampoline = tramp;

        // Publish trampoline pointer BEFORE patching target so recursive calls (e.g. VirtualProtect
        // restoring permissions on NtProtectVirtualMemory itself) never dereference a null original!
        *original_out = tramp;
        MemoryBarrier();

        DWORD old_prot = 0;
        if (!VirtualProtect(target, copy_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *original_out = nullptr;
            LeaveCriticalSection(&cs_);
            return false;
        }
        // Write 14-byte absolute jump + NOP padding
        target[0] = 0xFF;
        target[1] = 0x25;
        target[2] = 0x00;
        target[3] = 0x00;
        target[4] = 0x00;
        target[5] = 0x00;
        uint64_t detour_addr = reinterpret_cast<uint64_t>(detour);
        std::memcpy(target + 6, &detour_addr, sizeof(detour_addr));
        for (size_t i = 14; i < copy_len; ++i) {
            target[i] = 0x90;
        }
        VirtualProtect(target, copy_len, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), target, copy_len);

        inline_patches_.push_back(patch);
        LeaveCriticalSection(&cs_);
        return true;
    }
#elif defined(_M_IX86)
    // Standard Windows x86/WoW64 ntdll syscall stub:
    //   00: B8 XX XX XX XX     mov eax, ssn (5 bytes)
    if (target[0] == 0xB8) {
        constexpr size_t copy_len = 5;
        uint8_t* tramp = static_cast<uint8_t*>(AllocateTrampolineSlot(16));
        if (!tramp) {
            LeaveCriticalSection(&cs_);
            return false;
        }
        std::memcpy(tramp, target, copy_len);
        tramp[5] = 0xE9;
        int32_t rel_back = static_cast<int32_t>((target + copy_len) - (tramp + 10));
        std::memcpy(tramp + 6, &rel_back, sizeof(rel_back));

        InlinePatch patch{};
        patch.target = target;
        patch.saved_len = copy_len;
        std::memcpy(patch.saved_bytes, target, copy_len);
        patch.trampoline = tramp;

        *original_out = tramp;
        MemoryBarrier();

        DWORD old_prot = 0;
        if (!VirtualProtect(target, copy_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *original_out = nullptr;
            LeaveCriticalSection(&cs_);
            return false;
        }
        target[0] = 0xE9;
        int32_t rel_detour = static_cast<int32_t>(reinterpret_cast<uint8_t*>(detour) - (target + 5));
        std::memcpy(target + 1, &rel_detour, sizeof(rel_detour));
        VirtualProtect(target, copy_len, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), target, copy_len);

        inline_patches_.push_back(patch);
        LeaveCriticalSection(&cs_);
        return true;
    }
#endif

    LeaveCriticalSection(&cs_);
    return false;
}

void ApplyIatHooksToModule(HMODULE module) {
    HookEngine::Instance().PatchModule(module);
}

void ApplyIatHooksToAllModules() {
    HookEngine::Instance().PatchAllLoadedModules();
}

} // namespace clader
