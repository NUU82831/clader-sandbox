#include "ipc_protocol.h"
#include "hook_engine.h"

#include <winternl.h>
#include <algorithm>

namespace clader {

namespace {

using RegCreateKeyExWFn = LSTATUS(WINAPI*)(
    HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD
);
using RegOpenKeyExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
using RegSetValueExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE*, DWORD);
using RegDeleteValueWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR);
using RegDeleteKeyWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR);

RegCreateKeyExWFn g_orig_RegCreateKeyExW = nullptr;
RegOpenKeyExWFn g_orig_RegOpenKeyExW = nullptr;
RegSetValueExWFn g_orig_RegSetValueExW = nullptr;
RegDeleteValueWFn g_orig_RegDeleteValueW = nullptr;
RegDeleteKeyWFn g_orig_RegDeleteKeyW = nullptr;

std::string RootKeyPrefix(HKEY root) {
    if (root == HKEY_CURRENT_USER) return "HKCU\\";
    if (root == HKEY_LOCAL_MACHINE) return "HKLM\\";
    if (root == HKEY_CLASSES_ROOT) return "HKCR\\";
    if (root == HKEY_USERS) return "HKU\\";
    return "HKEY\\";
}

std::string ClassifyPersistence(std::string_view lower_path, std::string& out_mitre) {
    if (lower_path.find("\\currentversion\\run") != std::string_view::npos) {
        out_mitre = "T1547.001";
        return "RUN_KEY_PERSISTENCE";
    }
    if (lower_path.find("winlogon") != std::string_view::npos) {
        out_mitre = "T1547.004";
        return "WINLOGON_PERSISTENCE";
    }
    if (lower_path.find("image file execution options") != std::string_view::npos) {
        out_mitre = "T1546.012";
        return "IFEO_HIJACK";
    }
    if (lower_path.find("\\services\\") != std::string_view::npos) {
        out_mitre = "T1543.003";
        return "SERVICE_PERSISTENCE";
    }
    if (lower_path.find("windows defender") != std::string_view::npos) {
        out_mitre = "T1562.001";
        return "DEFENDER_TAMPER";
    }
    return "";
}

std::wstring BuildEphemeralSubKey(HKEY root, LPCWSTR subkey) {
    std::wstring base = GetConfig().reg_root;
    if (base.empty()) {
        base = L"Software\\CladerSandbox\\Sessions\\" + GetConfig().session_id + L"\\Hive";
    }
    std::wstring root_tag = L"OTHER";
    if (root == HKEY_CURRENT_USER) root_tag = L"HKCU";
    else if (root == HKEY_LOCAL_MACHINE) root_tag = L"HKLM";
    else if (root == HKEY_CLASSES_ROOT) root_tag = L"HKCR";
    else if (root == HKEY_USERS) root_tag = L"HKU";

    std::wstring out = base + L"\\" + root_tag;
    if (subkey && *subkey) {
        out += L"\\";
        out += subkey;
    }
    return out;
}

LSTATUS WINAPI HookedRegCreateKeyExW(
    HKEY hKey,
    LPCWSTR lpSubKey,
    DWORD Reserved,
    LPWSTR lpClass,
    DWORD dwOptions,
    REGSAM samDesired,
    const LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    PHKEY phkResult,
    LPDWORD lpdwDisposition
) {
    if (IsInHook() || !g_orig_RegCreateKeyExW) {
        return g_orig_RegCreateKeyExW(hKey, lpSubKey, Reserved, lpClass, dwOptions,
                                      samDesired, lpSecurityAttributes, phkResult, lpdwDisposition);
    }
    HookGuard guard;

    std::string logical = RootKeyPrefix(hKey) + (lpSubKey ? WideToUtf8(lpSubKey) : "");
    std::string lower = logical;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    std::string mitre;
    std::string ptag = ClassifyPersistence(lower, mitre);
    std::string sev = ptag.empty() ? "LOW" : "HIGH";

    EmitEvent(
        "REGISTRY",
        sev,
        "RegCreateKeyExW",
        "Virtualized registry key create (host untouched): " + logical,
        mitre,
        false,
        "\"op\":\"CREATE_KEY\",\"key_path\":\"" + JsonEscape(logical) +
        "\",\"persistence_tag\":\"" + JsonEscape(ptag) + "\""
    );

    // Redirect ALL registry key creation to private ephemeral HKCU hive
    std::wstring virt_sub = BuildEphemeralSubKey(hKey, lpSubKey);
    return g_orig_RegCreateKeyExW(
        HKEY_CURRENT_USER,
        virt_sub.c_str(),
        Reserved,
        lpClass,
        dwOptions,
        KEY_ALL_ACCESS,
        lpSecurityAttributes,
        phkResult,
        lpdwDisposition
    );
}

LSTATUS WINAPI HookedRegOpenKeyExW(
    HKEY hKey,
    LPCWSTR lpSubKey,
    DWORD ulOptions,
    REGSAM samDesired,
    PHKEY phkResult
) {
    if (IsInHook() || !g_orig_RegOpenKeyExW) {
        return g_orig_RegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
    }
    HookGuard guard;

    bool wants_write = (samDesired & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WRITE | KEY_ALL_ACCESS | DELETE)) != 0;
    if (wants_write) {
        std::string logical = RootKeyPrefix(hKey) + (lpSubKey ? WideToUtf8(lpSubKey) : "");
        std::string lower = logical;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::string mitre;
        std::string ptag = ClassifyPersistence(lower, mitre);

        EmitEvent(
            "REGISTRY",
            ptag.empty() ? "LOW" : "HIGH",
            "RegOpenKeyExW",
            "Redirected writable registry open to ephemeral hive: " + logical,
            mitre,
            false,
            "\"op\":\"OPEN_WRITE\",\"key_path\":\"" + JsonEscape(logical) +
            "\",\"persistence_tag\":\"" + JsonEscape(ptag) + "\""
        );

        std::wstring virt_sub = BuildEphemeralSubKey(hKey, lpSubKey);
        DWORD disp = 0;
        if (g_orig_RegCreateKeyExW) {
            return g_orig_RegCreateKeyExW(
                HKEY_CURRENT_USER, virt_sub.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, phkResult, &disp
            );
        }
    }

    return g_orig_RegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
}

LSTATUS WINAPI HookedRegSetValueExW(
    HKEY hKey,
    LPCWSTR lpValueName,
    DWORD Reserved,
    DWORD dwType,
    const BYTE* lpData,
    DWORD cbData
) {
    if (IsInHook() || !g_orig_RegSetValueExW) {
        return g_orig_RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData);
    }
    HookGuard guard;

    std::string val_name = lpValueName ? WideToUtf8(lpValueName) : "(Default)";
    std::string val_preview;
    if ((dwType == REG_SZ || dwType == REG_EXPAND_SZ) && lpData && cbData >= 2) {
        size_t chars = std::min<size_t>(cbData / sizeof(wchar_t), 256);
        std::wstring ws(reinterpret_cast<const wchar_t*>(lpData), chars);
        while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
        val_preview = WideToUtf8(ws);
    } else {
        val_preview = "<binary:" + std::to_string(cbData) + " bytes>";
    }

    EmitEvent(
        "REGISTRY",
        "HIGH",
        "RegSetValueExW",
        "Virtualized registry value write: " + val_name + " = " + val_preview,
        "T1547.001",
        false,
        "\"op\":\"SET_VALUE\",\"value_name\":\"" + JsonEscape(val_name) +
        "\",\"value_preview\":\"" + JsonEscape(val_preview) + "\""
    );

    return g_orig_RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData);
}

LSTATUS WINAPI HookedRegDeleteValueW(HKEY hKey, LPCWSTR lpValueName) {
    if (IsInHook() || !g_orig_RegDeleteValueW) {
        return g_orig_RegDeleteValueW(hKey, lpValueName);
    }
    HookGuard guard;
    std::string val_name = lpValueName ? WideToUtf8(lpValueName) : "(Default)";
    EmitEvent("REGISTRY", "MEDIUM", "RegDeleteValueW", "Virtualized registry value delete: " + val_name, "", true);
    return ERROR_SUCCESS;
}

LSTATUS WINAPI HookedRegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey) {
    if (IsInHook() || !g_orig_RegDeleteKeyW) {
        return g_orig_RegDeleteKeyW(hKey, lpSubKey);
    }
    HookGuard guard;
    std::string key_name = lpSubKey ? WideToUtf8(lpSubKey) : "";
    EmitEvent("REGISTRY", "MEDIUM", "RegDeleteKeyW", "Virtualized registry key delete: " + key_name, "", true);
    return ERROR_SUCCESS;
}

} // namespace

bool InstallRegHooks() {
    auto& eng = HookEngine::Instance();
    const char* reg_dlls[] = { "advapi32.dll", "kernelbase.dll", "api-ms-win-core-registry-l1-1-0.dll" };
    for (const char* dll : reg_dlls) {
        eng.RegisterIatHook(dll, "RegCreateKeyExW", &HookedRegCreateKeyExW, reinterpret_cast<void**>(&g_orig_RegCreateKeyExW));
        eng.RegisterIatHook(dll, "RegOpenKeyExW", &HookedRegOpenKeyExW, reinterpret_cast<void**>(&g_orig_RegOpenKeyExW));
        eng.RegisterIatHook(dll, "RegSetValueExW", &HookedRegSetValueExW, reinterpret_cast<void**>(&g_orig_RegSetValueExW));
        eng.RegisterIatHook(dll, "RegDeleteValueW", &HookedRegDeleteValueW, reinterpret_cast<void**>(&g_orig_RegDeleteValueW));
        eng.RegisterIatHook(dll, "RegDeleteKeyW", &HookedRegDeleteKeyW, reinterpret_cast<void**>(&g_orig_RegDeleteKeyW));
    }
    return true;
}

} // namespace clader
