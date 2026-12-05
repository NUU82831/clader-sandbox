#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace clader {

struct IatHookEntry {
    std::string target_dll;      // lowercase e.g. "kernel32.dll"
    std::string function_name;
    void* detour;
    void** original_out;
};

class HookEngine {
public:
    static HookEngine& Instance();

    bool Initialize();
    void Shutdown();

    // Register an IAT hook applied across all current and future user modules.
    bool RegisterIatHook(const char* dll_name, const char* func_name, void* detour, void** original_out);

    // Install an inline detour on an ntdll/kernel32 syscall stub or hotpatchable function.
    // Falls back safely if prologue bytes do not match supported patterns.
    bool InstallInlineHook(const wchar_t* module_name, const char* func_name, void* detour, void** original_out);

    void PatchAllLoadedModules();
    void PatchModule(HMODULE module);

private:
    HookEngine() = default;

    struct InlinePatch {
        void* target = nullptr;
        uint8_t saved_bytes[32]{};
        size_t saved_len = 0;
        void* trampoline = nullptr;
    };

    void* AllocateTrampolineSlot(size_t size);
    bool PatchSingleModuleIat(HMODULE module, const IatHookEntry& entry);

    CRITICAL_SECTION cs_{};
    bool initialized_ = false;
    std::vector<IatHookEntry> iat_hooks_;
    std::vector<InlinePatch> inline_patches_;
    uint8_t* trampoline_pool_ = nullptr;
    size_t trampoline_used_ = 0;
    size_t trampoline_capacity_ = 0;
    void* dll_notify_cookie_ = nullptr;
};

} // namespace clader
