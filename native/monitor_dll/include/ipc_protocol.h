#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace clader {

struct MonitorConfig {
    std::wstring session_id;
    std::wstring pipe_name;
    std::wstring vfs_root;
    std::wstring canary_root;
    std::wstring reg_root;
    std::wstring monitor_dll_x64;
    std::wstring monitor_dll_x86;
    uint16_t fakenet_port = 18080;
    bool network_block_all = false;
    bool time_acceleration = true;
    uint64_t session_start_tick = 0;
};

MonitorConfig& GetConfig();
bool LoadConfigFromEnvironment();

// Re-entrancy guard: ensures hooks never recurse into telemetry/VFS internals.
class HookGuard {
public:
    HookGuard() noexcept;
    ~HookGuard() noexcept;
    bool Active() const noexcept { return acquired_; }

    HookGuard(const HookGuard&) = delete;
    HookGuard& operator=(const HookGuard&) = delete;

private:
    bool acquired_;
};

bool IsInHook() noexcept;

// Telemetry transport over named pipe (JSONL lines, bounded, never blocks indefinitely).
bool InitTelemetryPipe();
void ShutdownTelemetryPipe();

std::string WideToUtf8(std::wstring_view ws);
std::wstring Utf8ToWide(std::string_view s);
std::string JsonEscape(std::string_view input);

void EmitEvent(
    std::string_view category,
    std::string_view severity,
    std::string_view api,
    std::string_view summary,
    std::string_view mitre_id = "",
    bool blocked = false,
    std::string_view extra_json_fields = ""
);

// Subsystem hook installers / uninstallers
bool InstallFsHooks();
bool InstallRegHooks();
bool InstallProcMemHooks();
bool InstallNetHooks();
bool InstallSpyAmsiHooks();
bool InstallAntiEvasionHooks();

void ApplyIatHooksToModule(HMODULE module);
void ApplyIatHooksToAllModules();

// Shared helper to check if path is inside our own sandbox directories
bool IsInsideSandboxDir(std::wstring_view path);
std::wstring NormalizeWinPath(std::wstring_view raw);
std::wstring RedirectPathToVfs(std::wstring_view host_path);
bool IsCanaryTargetPath(std::wstring_view lower_path, std::wstring& out_canary_subpath);
bool IsForbiddenRawDevice(std::wstring_view lower_path);

} // namespace clader
