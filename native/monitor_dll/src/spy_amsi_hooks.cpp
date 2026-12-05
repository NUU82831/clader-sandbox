#include "ipc_protocol.h"
#include "hook_engine.h"

#include <wincrypt.h>
#include <algorithm>
#include <cstring>

namespace clader {

namespace {

using CryptUnprotectDataFn = BOOL(WINAPI*)(
    DATA_BLOB*, LPWSTR*, DATA_BLOB*, PVOID, CRYPTPROTECT_PROMPTSTRUCT*, DWORD, DATA_BLOB*
);
using SetWindowsHookExWFn = HHOOK(WINAPI*)(int, HOOKPROC, HINSTANCE, DWORD);
using SetWindowsHookExAFn = HHOOK(WINAPI*)(int, HOOKPROC, HINSTANCE, DWORD);
using OpenClipboardFn = BOOL(WINAPI*)(HWND);
using CloseClipboardFn = BOOL(WINAPI*)();
using GetClipboardDataFn = HANDLE(WINAPI*)(UINT);
using SetClipboardDataFn = HANDLE(WINAPI*)(UINT, HANDLE);
using BitBltFn = BOOL(WINAPI*)(HDC, int, int, int, int, HDC, int, int, DWORD);
using AmsiScanBufferFn = HRESULT(WINAPI*)(PVOID, PVOID, ULONG, LPCWSTR, PVOID, ULONG*);

CryptUnprotectDataFn g_orig_CryptUnprotectData = nullptr;
SetWindowsHookExWFn g_orig_SetWindowsHookExW = nullptr;
SetWindowsHookExAFn g_orig_SetWindowsHookExA = nullptr;
OpenClipboardFn g_orig_OpenClipboard = nullptr;
CloseClipboardFn g_orig_CloseClipboard = nullptr;
GetClipboardDataFn g_orig_GetClipboardData = nullptr;
SetClipboardDataFn g_orig_SetClipboardData = nullptr;
BitBltFn g_orig_BitBlt = nullptr;
AmsiScanBufferFn g_orig_AmsiScanBuffer = nullptr;

// Canary BTC address injected when sandboxed code reads clipboard
constexpr wchar_t kCanaryBtcClipboard[] = L"bc1qclader9canary7stealer0trap8842x";

BOOL WINAPI HookedOpenClipboard(HWND) {
    // Virtualize clipboard open so Job Object UI limits protect host clipboard while canary trap fires
    return TRUE;
}

BOOL WINAPI HookedCloseClipboard() {
    return TRUE;
}

BOOL WINAPI HookedCryptUnprotectData(
    DATA_BLOB* pDataIn,
    LPWSTR* ppszDataDescr,
    DATA_BLOB* pOptionalEntropy,
    PVOID pvReserved,
    CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct,
    DWORD dwFlags,
    DATA_BLOB* pDataOut
) {
    if (!IsInHook()) {
        HookGuard guard;
        EmitEvent(
            "CANARY",
            "CRITICAL",
            "CryptUnprotectData",
            "DPAPI secret decryption attempted (credential/cookie harvesting indicator)",
            "T1555.003",
            false,
            "\"is_canary\":true,\"input_bytes\":" + std::to_string(pDataIn ? pDataIn->cbData : 0)
        );
    }
    return g_orig_CryptUnprotectData(pDataIn, ppszDataDescr, pOptionalEntropy, pvReserved, pPromptStruct, dwFlags, pDataOut);
}

HHOOK WINAPI HookedSetWindowsHookExW(int idHook, HOOKPROC lpfn, HINSTANCE hmod, DWORD dwThreadId) {
    if (!IsInHook() && (idHook == WH_KEYBOARD_LL || idHook == WH_KEYBOARD || idHook == WH_MOUSE_LL)) {
        HookGuard guard;
        EmitEvent(
            "SURVEILLANCE",
            "CRITICAL",
            "SetWindowsHookExW",
            "KEYLOGGER DETECTED: Attempted global input hook (idHook=" + std::to_string(idHook) + ")",
            "T1056.001",
            true
        );
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return g_orig_SetWindowsHookExW(idHook, lpfn, hmod, dwThreadId);
}

HHOOK WINAPI HookedSetWindowsHookExA(int idHook, HOOKPROC lpfn, HINSTANCE hmod, DWORD dwThreadId) {
    if (!IsInHook() && (idHook == WH_KEYBOARD_LL || idHook == WH_KEYBOARD || idHook == WH_MOUSE_LL)) {
        HookGuard guard;
        EmitEvent(
            "SURVEILLANCE",
            "CRITICAL",
            "SetWindowsHookExA",
            "KEYLOGGER DETECTED: Attempted global ANSI input hook (idHook=" + std::to_string(idHook) + ")",
            "T1056.001",
            true
        );
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return g_orig_SetWindowsHookExA(idHook, lpfn, hmod, dwThreadId);
}

HANDLE WINAPI HookedGetClipboardData(UINT uFormat) {
    if (!IsInHook()) {
        HookGuard guard;
        EmitEvent(
            "CANARY",
            "CRITICAL",
            "GetClipboardData",
            "CLIPBOARD CANARY READ: Process read clipboard (crypto-clipper/stealer trap triggered)",
            "T1115",
            false,
            "\"is_canary\":true,\"format\":" + std::to_string(uFormat) + ",\"canary_token\":\"bc1qclader9canary7stealer0trap8842x\""
        );
        if (uFormat == CF_UNICODETEXT) {
            HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, sizeof(kCanaryBtcClipboard));
            if (mem) {
                void* ptr = GlobalLock(mem);
                if (ptr) {
                    std::memcpy(ptr, kCanaryBtcClipboard, sizeof(kCanaryBtcClipboard));
                    GlobalUnlock(mem);
                }
                return mem;
            }
        }
    }
    return g_orig_GetClipboardData ? g_orig_GetClipboardData(uFormat) : nullptr;
}

HANDLE WINAPI HookedSetClipboardData(UINT uFormat, HANDLE hMem) {
    if (!IsInHook()) {
        HookGuard guard;
        EmitEvent(
            "CANARY",
            "CRITICAL",
            "SetClipboardData",
            "CRYPTO CLIPPER DETECTED: Attempted to overwrite clipboard contents",
            "T1115",
            true,
            "\"is_canary\":true"
        );
        return nullptr;
    }
    return g_orig_SetClipboardData ? g_orig_SetClipboardData(uFormat, hMem) : nullptr;
}

BOOL WINAPI HookedBitBlt(
    HDC hdc, int x, int y, int cx, int cy, HDC hdcSrc, int x1, int y1, DWORD rop
) {
    if (!IsInHook() && hdcSrc != nullptr) {
        HookGuard guard;
        // Detect desktop DC capture (WindowFromDC returns nullptr for full screen DC)
        if (WindowFromDC(hdcSrc) == nullptr && cx >= 320 && cy >= 200) {
            EmitEvent(
                "SURVEILLANCE",
                "HIGH",
                "BitBlt",
                "SCREEN CAPTURE DETECTED: BitBlt from desktop DC (" + std::to_string(cx) + "x" + std::to_string(cy) + ")",
                "T1113",
                false
            );
        }
    }
    return g_orig_BitBlt(hdc, x, y, cx, cy, hdcSrc, x1, y1, rop);
}

HRESULT WINAPI HookedAmsiScanBuffer(
    PVOID amsiContext,
    PVOID buffer,
    ULONG length,
    LPCWSTR contentName,
    PVOID amsiSession,
    ULONG* result
) {
    if (!IsInHook() && buffer && length > 0) {
        HookGuard guard;
        size_t cap = std::min<size_t>(length, 4096);
        std::string preview;
        // PowerShell passes UTF-16LE buffers to AmsiScanBuffer
        if (cap >= 4 && static_cast<const uint8_t*>(buffer)[1] == 0) {
            preview = WideToUtf8(std::wstring_view(static_cast<const wchar_t*>(buffer), cap / 2));
        } else {
            preview.assign(static_cast<const char*>(buffer), cap);
        }
        EmitEvent(
            "POWERSHELL",
            "HIGH",
            "AmsiScanBuffer",
            "Captured AMSI script buffer (" + std::to_string(length) + " bytes)",
            "T1059.001",
            false,
            "\"script_text\":\"" + JsonEscape(preview) + "\""
        );
    }
    return g_orig_AmsiScanBuffer ? g_orig_AmsiScanBuffer(amsiContext, buffer, length, contentName, amsiSession, result) : S_OK;
}

} // namespace

bool InstallSpyAmsiHooks() {
    auto& eng = HookEngine::Instance();
    eng.RegisterIatHook("crypt32.dll", "CryptUnprotectData", &HookedCryptUnprotectData, reinterpret_cast<void**>(&g_orig_CryptUnprotectData));
    eng.RegisterIatHook("user32.dll", "SetWindowsHookExW", &HookedSetWindowsHookExW, reinterpret_cast<void**>(&g_orig_SetWindowsHookExW));
    eng.RegisterIatHook("user32.dll", "SetWindowsHookExA", &HookedSetWindowsHookExA, reinterpret_cast<void**>(&g_orig_SetWindowsHookExA));
    eng.RegisterIatHook("user32.dll", "OpenClipboard", &HookedOpenClipboard, reinterpret_cast<void**>(&g_orig_OpenClipboard));
    eng.RegisterIatHook("user32.dll", "CloseClipboard", &HookedCloseClipboard, reinterpret_cast<void**>(&g_orig_CloseClipboard));
    eng.RegisterIatHook("user32.dll", "GetClipboardData", &HookedGetClipboardData, reinterpret_cast<void**>(&g_orig_GetClipboardData));
    eng.RegisterIatHook("user32.dll", "SetClipboardData", &HookedSetClipboardData, reinterpret_cast<void**>(&g_orig_SetClipboardData));
    eng.RegisterIatHook("gdi32.dll", "BitBlt", &HookedBitBlt, reinterpret_cast<void**>(&g_orig_BitBlt));
    eng.RegisterIatHook("amsi.dll", "AmsiScanBuffer", &HookedAmsiScanBuffer, reinterpret_cast<void**>(&g_orig_AmsiScanBuffer));
    return true;
}

} // namespace clader
