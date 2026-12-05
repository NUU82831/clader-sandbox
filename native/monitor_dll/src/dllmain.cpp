#include "ipc_protocol.h"
#include "hook_engine.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <sstream>

namespace clader {

namespace {

MonitorConfig g_config;
thread_local bool g_in_hook = false;
HANDLE g_pipe = INVALID_HANDLE_VALUE;
CRITICAL_SECTION g_pipe_cs{};
bool g_pipe_cs_init = false;
std::string g_process_name;
DWORD g_pid = 0;
DWORD g_ppid = 0;

std::wstring GetEnvW(const wchar_t* name) {
    wchar_t buf[2048]{};
    DWORD len = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) return L"";
    return std::wstring(buf, len);
}

std::string QueryCurrentProcessName() {
    wchar_t path[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len == 0) return "unknown.exe";
    std::wstring full(path, len);
    size_t slash = full.find_last_of(L"\\/");
    std::wstring base = (slash == std::wstring::npos) ? full : full.substr(slash + 1);
    return WideToUtf8(base);
}

void EnsureDirectoryTree(const std::wstring& dir_path) {
    if (dir_path.empty()) return;
    size_t pos = 0;
    if (dir_path.size() >= 3 && dir_path[1] == L':') {
        pos = 3;
    }
    while ((pos = dir_path.find_first_of(L"\\/", pos)) != std::wstring::npos) {
        std::wstring sub = dir_path.substr(0, pos);
        if (!sub.empty()) {
            CreateDirectoryW(sub.c_str(), nullptr);
        }
        ++pos;
    }
    CreateDirectoryW(dir_path.c_str(), nullptr);
}

} // namespace

MonitorConfig& GetConfig() {
    return g_config;
}

HookGuard::HookGuard() noexcept : acquired_(false) {
    if (!g_in_hook) {
        g_in_hook = true;
        acquired_ = true;
    }
}

HookGuard::~HookGuard() noexcept {
    if (acquired_) {
        g_in_hook = false;
    }
}

bool IsInHook() noexcept {
    return g_in_hook;
}

std::string WideToUtf8(std::wstring_view ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr
    );
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr
    );
    return out;
}

std::wstring Utf8ToWide(std::string_view s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0
    );
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed
    );
    return out;
}

std::string JsonEscape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 16);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool LoadConfigFromEnvironment() {
    g_config.session_id = GetEnvW(L"CLADER_SESSION_ID");
    g_config.pipe_name = GetEnvW(L"CLADER_PIPE_NAME");
    g_config.vfs_root = GetEnvW(L"CLADER_VFS_ROOT");
    g_config.canary_root = GetEnvW(L"CLADER_CANARY_ROOT");
    g_config.reg_root = GetEnvW(L"CLADER_REG_ROOT");
    g_config.monitor_dll_x64 = GetEnvW(L"CLADER_MONITOR_X64");
    g_config.monitor_dll_x86 = GetEnvW(L"CLADER_MONITOR_X86");

    std::wstring port_s = GetEnvW(L"CLADER_FAKENET_PORT");
    if (!port_s.empty()) {
        g_config.fakenet_port = static_cast<uint16_t>(_wtoi(port_s.c_str()));
    }
    std::wstring net_block = GetEnvW(L"CLADER_NET_BLOCK");
    g_config.network_block_all = (net_block == L"1");

    std::wstring time_acc = GetEnvW(L"CLADER_TIME_ACCEL");
    g_config.time_acceleration = (time_acc != L"0");

    g_config.session_start_tick = GetTickCount64();
    g_pid = GetCurrentProcessId();
    g_ppid = 0;
    g_process_name = QueryCurrentProcessName();
    return !g_config.session_id.empty();
}

bool InitTelemetryPipe() {
    if (!g_pipe_cs_init) {
        InitializeCriticalSection(&g_pipe_cs);
        g_pipe_cs_init = true;
    }
    if (g_config.pipe_name.empty()) return false;
    g_pipe = CreateFileW(
        g_config.pipe_name.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    return g_pipe != INVALID_HANDLE_VALUE;
}

void ShutdownTelemetryPipe() {
    if (!g_pipe_cs_init) return;
    EnterCriticalSection(&g_pipe_cs);
    if (g_pipe != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_pipe);
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_pipe_cs);
    DeleteCriticalSection(&g_pipe_cs);
    g_pipe_cs_init = false;
}

void EmitEvent(
    std::string_view category,
    std::string_view severity,
    std::string_view api,
    std::string_view summary,
    std::string_view mitre_id,
    bool blocked,
    std::string_view extra_json_fields
) {
    if (!g_pipe_cs_init) return;
    uint64_t ts = GetTickCount64() - g_config.session_start_tick;

    std::string line;
    line.reserve(256 + summary.size() + extra_json_fields.size());
    line += "{\"ts\":";
    line += std::to_string(ts);
    line += ",\"pid\":";
    line += std::to_string(g_pid);
    line += ",\"ppid\":";
    line += std::to_string(g_ppid);
    line += ",\"proc\":\"";
    line += JsonEscape(g_process_name);
    line += "\",\"cat\":\"";
    line += JsonEscape(category);
    line += "\",\"sev\":\"";
    line += JsonEscape(severity);
    line += "\",\"api\":\"";
    line += JsonEscape(api);
    line += "\",\"summary\":\"";
    line += JsonEscape(summary);
    line += "\"";
    if (!mitre_id.empty()) {
        line += ",\"mitre\":\"";
        line += JsonEscape(mitre_id);
        line += "\"";
    }
    line += ",\"blocked\":";
    line += (blocked ? "true" : "false");
    if (!extra_json_fields.empty()) {
        line += ",";
        line += extra_json_fields;
    }
    line += "}\n";

    EnterCriticalSection(&g_pipe_cs);
    if (g_pipe == INVALID_HANDLE_VALUE && !g_config.pipe_name.empty()) {
        g_pipe = CreateFileW(
            g_config.pipe_name.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
    }
    if (g_pipe != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(g_pipe, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
    LeaveCriticalSection(&g_pipe_cs);
}

std::wstring NormalizeWinPath(std::wstring_view raw) {
    std::wstring out(raw);
    if (out.starts_with(L"\\??\\")) {
        out = out.substr(4);
    } else if (out.starts_with(L"\\\\?\\")) {
        out = out.substr(4);
    }
    std::replace(out.begin(), out.end(), L'/', L'\\');
    return out;
}

bool IsInsideSandboxDir(std::wstring_view path) {
    std::wstring norm = NormalizeWinPath(path);
    std::wstring lower = norm;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

    auto starts_with_ci = [&](const std::wstring& prefix) {
        if (prefix.empty()) return false;
        std::wstring pl = prefix;
        std::transform(pl.begin(), pl.end(), pl.begin(), ::towlower);
        return lower.starts_with(pl);
    };

    return starts_with_ci(g_config.vfs_root) || starts_with_ci(g_config.canary_root);
}

std::wstring RedirectPathToVfs(std::wstring_view host_path) {
    std::wstring norm = NormalizeWinPath(host_path);
    if (g_config.vfs_root.empty() || norm.empty()) return norm;
    if (IsInsideSandboxDir(norm)) return norm;

    std::wstring rel;
    if (norm.size() >= 2 && norm[1] == L':') {
        rel.push_back(norm[0]);
        rel += L"\\";
        size_t start = (norm.size() >= 3 && norm[2] == L'\\') ? 3 : 2;
        rel += norm.substr(start);
    } else {
        rel = L"UNC\\" + norm;
    }

    std::wstring redirected = g_config.vfs_root;
    if (!redirected.ends_with(L'\\')) redirected.push_back(L'\\');
    redirected += rel;

    size_t last_sep = redirected.find_last_of(L'\\');
    if (last_sep != std::wstring::npos) {
        EnsureDirectoryTree(redirected.substr(0, last_sep));
    }
    return redirected;
}

bool IsCanaryTargetPath(std::wstring_view lower_path, std::wstring& out_canary_subpath) {
    if (lower_path.find(L"login data") != std::wstring_view::npos) {
        out_canary_subpath = L"chrome\\Login Data";
        return true;
    }
    if (lower_path.find(L"local state") != std::wstring_view::npos &&
        (lower_path.find(L"chrome") != std::wstring_view::npos ||
         lower_path.find(L"edge") != std::wstring_view::npos ||
         lower_path.find(L"brave") != std::wstring_view::npos)) {
        out_canary_subpath = L"chrome\\Local State";
        return true;
    }
    if (lower_path.find(L"web data") != std::wstring_view::npos &&
        lower_path.find(L"user data") != std::wstring_view::npos) {
        out_canary_subpath = L"chrome\\Web Data";
        return true;
    }
    if (lower_path.find(L"cookies") != std::wstring_view::npos &&
        (lower_path.find(L"chrome") != std::wstring_view::npos ||
         lower_path.find(L"edge") != std::wstring_view::npos ||
         lower_path.find(L"mozilla") != std::wstring_view::npos)) {
        out_canary_subpath = L"chrome\\Cookies";
        return true;
    }
    if (lower_path.find(L"logins.json") != std::wstring_view::npos) {
        out_canary_subpath = L"firefox\\logins.json";
        return true;
    }
    if (lower_path.find(L"discord") != std::wstring_view::npos &&
        lower_path.find(L"leveldb") != std::wstring_view::npos) {
        out_canary_subpath = L"discord\\000005.ldb";
        return true;
    }
    if (lower_path.find(L"exodus.wallet") != std::wstring_view::npos ||
        lower_path.find(L"electrum\\wallets") != std::wstring_view::npos ||
        lower_path.find(L"nkbihfbeogaeaoehlefnkodbefgpgknn") != std::wstring_view::npos) {
        out_canary_subpath = L"wallets\\seed_vault.json";
        return true;
    }
    if (lower_path.ends_with(L"\\passwords.txt") ||
        lower_path.ends_with(L"\\id_rsa") ||
        lower_path.ends_with(L"\\.env")) {
        out_canary_subpath = L"docs\\passwords.txt";
        return true;
    }
    return false;
}

bool IsForbiddenRawDevice(std::wstring_view lower_path) {
    if (lower_path.find(L"physicaldrive") != std::wstring_view::npos) return true;
    if (lower_path.find(L"\\device\\physicalmemory") != std::wstring_view::npos) return true;
    if (lower_path.find(L"\\device\\harddisk") != std::wstring_view::npos) return true;
    if (lower_path == L"\\\\.\\c:" || lower_path == L"\\??\\c:") return true;
    // Known BYOVD vulnerable driver device paths
    const wchar_t* byovd[] = {
        L"rtcore64", L"dbutil_2_3", L"procexp152", L"gdrv", L"iqvw64e", L"eneio64", L"zemana"
    };
    for (const wchar_t* dev : byovd) {
        if (lower_path.find(dev) != std::wstring_view::npos) return true;
    }
    return false;
}

} // namespace clader

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        clader::HookGuard guard;
        if (clader::LoadConfigFromEnvironment()) {
            clader::InitTelemetryPipe();
            if (clader::HookEngine::Instance().Initialize()) {
                clader::InstallAntiEvasionHooks();
                clader::InstallFsHooks();
                clader::InstallRegHooks();
                clader::InstallProcMemHooks();
                clader::InstallNetHooks();
                clader::InstallSpyAmsiHooks();
                clader::ApplyIatHooksToAllModules();
                clader::EmitEvent(
                    "SYSTEM",
                    "INFO",
                    "MonitorAttach",
                    "Clader monitor DLL initialized (CoW VFS + Registry + FakeNet + API hooks active)"
                );
            }
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        clader::HookGuard guard;
        clader::EmitEvent("SYSTEM", "INFO", "MonitorDetach", "Process exiting containment monitor");
        clader::HookEngine::Instance().Shutdown();
        clader::ShutdownTelemetryPipe();
    }
    return TRUE;
}
