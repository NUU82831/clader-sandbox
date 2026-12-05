#include "ipc_protocol.h"
#include "hook_engine.h"

#include <winternl.h>
#include <algorithm>

namespace clader {

namespace {

using NtCreateFileFn = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG
);
using NtOpenFileFn = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG
);
using NtDeleteFileFn = NTSTATUS(NTAPI*)(POBJECT_ATTRIBUTES);
using NtSetInformationFileFn = NTSTATUS(NTAPI*)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS
);
using NtWriteFileFn = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, PLARGE_INTEGER, PULONG
);
using CreateFileWFn = HANDLE(WINAPI*)(
    LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE
);
using DeleteFileWFn = BOOL(WINAPI*)(LPCWSTR);
using MoveFileExWFn = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);

NtCreateFileFn g_orig_NtCreateFile = nullptr;
NtOpenFileFn g_orig_NtOpenFile = nullptr;
NtDeleteFileFn g_orig_NtDeleteFile = nullptr;
NtSetInformationFileFn g_orig_NtSetInformationFile = nullptr;
NtWriteFileFn g_orig_NtWriteFile = nullptr;
CreateFileWFn g_orig_CreateFileW = nullptr;
DeleteFileWFn g_orig_DeleteFileW = nullptr;
MoveFileExWFn g_orig_MoveFileExW = nullptr;

std::wstring ExtractObjectName(POBJECT_ATTRIBUTES oa) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer || oa->ObjectName->Length == 0) {
        return {};
    }
    return std::wstring(oa->ObjectName->Buffer, oa->ObjectName->Length / sizeof(wchar_t));
}

bool IsWriteDesired(ACCESS_MASK access, ULONG disposition) {
    constexpr ACCESS_MASK write_mask =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
        GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_DAC | WRITE_OWNER;
    if ((access & write_mask) != 0) return true;
    return disposition != FILE_OPEN;
}

bool IsPipeOrDevicePath(std::wstring_view path) {
    std::wstring lower(path);
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    if (lower.find(L"\\pipe\\") != std::wstring::npos) return true;
    if (lower.find(L"\\device\\con") != std::wstring::npos) return true;
    if (lower.find(L"\\device\\afd") != std::wstring::npos) return true;
    if (lower.find(L"\\device\\cng") != std::wstring::npos) return true;
    if (lower.starts_with(L"conin$") || lower.starts_with(L"conout$") || lower.starts_with(L"nul")) return true;
    return false;
}

bool ShouldRedirectWrite(std::wstring_view norm_path) {
    if (norm_path.size() < 3 || norm_path[1] != L':') return false;
    if (IsInsideSandboxDir(norm_path)) return false;
    return true;
}

NTSTATUS NTAPI HookedNtCreateFile(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength
) {
    if (IsInHook() || !g_orig_NtCreateFile) {
        return g_orig_NtCreateFile(
            FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
            FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength
        );
    }

    HookGuard guard;
    std::wstring raw = ExtractObjectName(ObjectAttributes);
    if (!raw.empty() && !IsPipeOrDevicePath(raw)) {
        std::wstring norm = NormalizeWinPath(raw);
        std::wstring lower = norm;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

        // 1. Hard-block raw disk / physical memory / BYOVD devices
        if (IsForbiddenRawDevice(lower)) {
            std::string u8 = WideToUtf8(norm);
            EmitEvent(
                "ROOTKIT",
                "CRITICAL",
                "NtCreateFile",
                "Blocked raw disk/kernel device handle request: " + u8,
                "T1014",
                true,
                "\"virtual_path\":\"" + JsonEscape(u8) + "\""
            );
            return static_cast<NTSTATUS>(0xC0000022L); // STATUS_ACCESS_DENIED
        }

        // 2. Check canary honeypot target access
        std::wstring canary_sub;
        if (IsCanaryTargetPath(lower, canary_sub)) {
            std::string u8 = WideToUtf8(norm);
            EmitEvent(
                "CANARY",
                "CRITICAL",
                "NtCreateFile",
                "INFOSTEALER ALERT: Attempted access to sensitive credential store: " + u8,
                "T1555.003",
                false,
                "\"virtual_path\":\"" + JsonEscape(u8) + "\",\"is_canary\":true"
            );
            if (!GetConfig().canary_root.empty()) {
                std::wstring nt_target = L"\\??\\" + GetConfig().canary_root + L"\\" + canary_sub;
                UNICODE_STRING ustr{};
                ustr.Buffer = nt_target.data();
                ustr.Length = static_cast<USHORT>(nt_target.size() * sizeof(wchar_t));
                ustr.MaximumLength = ustr.Length;
                OBJECT_ATTRIBUTES oa_copy = *ObjectAttributes;
                oa_copy.RootDirectory = nullptr;
                oa_copy.ObjectName = &ustr;
                return g_orig_NtCreateFile(
                    FileHandle, DesiredAccess, &oa_copy, IoStatusBlock, AllocationSize,
                    FileAttributes, ShareAccess, FILE_OPEN, CreateOptions, EaBuffer, EaLength
                );
            }
        }

        // 3. Copy-on-Write VFS Redirection for writes outside sandbox
        bool is_write = IsWriteDesired(DesiredAccess, CreateDisposition);
        if (is_write && ShouldRedirectWrite(norm)) {
            std::wstring vfs_path = RedirectPathToVfs(norm);
            std::string u8_virt = WideToUtf8(norm);
            std::string u8_vfs = WideToUtf8(vfs_path);

            std::string sev = "LOW";
            std::string mitre;
            if (lower.find(L"\\startup\\") != std::wstring::npos ||
                lower.ends_with(L".exe") || lower.ends_with(L".dll") ||
                lower.ends_with(L".sys") || lower.ends_with(L".ps1") ||
                lower.ends_with(L".bat") || lower.ends_with(L".vbs")) {
                sev = lower.ends_with(L".sys") ? "CRITICAL" : "HIGH";
                mitre = lower.ends_with(L".sys") ? "T1014" : "T1105";
            }

            EmitEvent(
                "FILE",
                sev,
                "NtCreateFile",
                "Virtualized write redirected to VFS overlay: " + u8_virt,
                mitre,
                false,
                "\"op\":\"WRITE\",\"virtual_path\":\"" + JsonEscape(u8_virt) +
                "\",\"overlay_path\":\"" + JsonEscape(u8_vfs) + "\""
            );

            std::wstring nt_vfs = L"\\??\\" + vfs_path;
            UNICODE_STRING ustr{};
            ustr.Buffer = nt_vfs.data();
            ustr.Length = static_cast<USHORT>(nt_vfs.size() * sizeof(wchar_t));
            ustr.MaximumLength = ustr.Length;
            OBJECT_ATTRIBUTES oa_copy = *ObjectAttributes;
            oa_copy.RootDirectory = nullptr;
            oa_copy.ObjectName = &ustr;
            return g_orig_NtCreateFile(
                FileHandle, DesiredAccess, &oa_copy, IoStatusBlock, AllocationSize,
                FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength
            );
        }
    }

    return g_orig_NtCreateFile(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
        FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength
    );
}

NTSTATUS NTAPI HookedNtOpenFile(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions
) {
    if (IsInHook() || !g_orig_NtOpenFile) {
        return g_orig_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
    }

    HookGuard guard;
    std::wstring raw = ExtractObjectName(ObjectAttributes);
    if (!raw.empty() && !IsPipeOrDevicePath(raw)) {
        std::wstring norm = NormalizeWinPath(raw);
        std::wstring lower = norm;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

        if (IsForbiddenRawDevice(lower)) {
            std::string u8 = WideToUtf8(norm);
            EmitEvent(
                "ROOTKIT",
                "CRITICAL",
                "NtOpenFile",
                "Blocked raw device/BYOVD open: " + u8,
                "T1068",
                true,
                "\"virtual_path\":\"" + JsonEscape(u8) + "\""
            );
            return static_cast<NTSTATUS>(0xC0000022L);
        }

        std::wstring canary_sub;
        if (IsCanaryTargetPath(lower, canary_sub)) {
            std::string u8 = WideToUtf8(norm);
            EmitEvent(
                "CANARY",
                "CRITICAL",
                "NtOpenFile",
                "INFOSTEALER ALERT: Opened decoy credential file: " + u8,
                "T1555.003",
                false,
                "\"virtual_path\":\"" + JsonEscape(u8) + "\",\"is_canary\":true"
            );
        }
    }

    return g_orig_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
}

NTSTATUS NTAPI HookedNtDeleteFile(POBJECT_ATTRIBUTES ObjectAttributes) {
    if (IsInHook() || !g_orig_NtDeleteFile) {
        return g_orig_NtDeleteFile(ObjectAttributes);
    }
    HookGuard guard;
    std::wstring raw = ExtractObjectName(ObjectAttributes);
    std::wstring norm = NormalizeWinPath(raw);
    if (ShouldRedirectWrite(norm)) {
        std::string u8 = WideToUtf8(norm);
        EmitEvent(
            "FILE",
            "MEDIUM",
            "NtDeleteFile",
            "Blocked host file deletion (virtualized): " + u8,
            "",
            true,
            "\"op\":\"DELETE\",\"virtual_path\":\"" + JsonEscape(u8) + "\""
        );
        return 0; // STATUS_SUCCESS without touching host file
    }
    return g_orig_NtDeleteFile(ObjectAttributes);
}

NTSTATUS NTAPI HookedNtSetInformationFile(
    HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass
) {
    if (IsInHook() || !g_orig_NtSetInformationFile) {
        return g_orig_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    }
    HookGuard guard;
    // FileDispositionInformation (13) or FileRenameInformation (10)
    if (FileInformationClass == static_cast<FILE_INFORMATION_CLASS>(13) ||
        FileInformationClass == static_cast<FILE_INFORMATION_CLASS>(10)) {
        wchar_t path_buf[MAX_PATH * 2]{};
        DWORD len = GetFinalPathNameByHandleW(FileHandle, path_buf, static_cast<DWORD>(std::size(path_buf)), FILE_NAME_NORMALIZED);
        if (len > 0) {
            std::wstring norm = NormalizeWinPath(std::wstring_view(path_buf, len));
            if (ShouldRedirectWrite(norm)) {
                std::string u8 = WideToUtf8(norm);
                EmitEvent(
                    "FILE",
                    "MEDIUM",
                    "NtSetInformationFile",
                    "Blocked host rename/delete attempt on: " + u8,
                    "",
                    true,
                    "\"op\":\"RENAME_OR_DELETE\",\"virtual_path\":\"" + JsonEscape(u8) + "\""
                );
                return 0; // Virtualized success
            }
        }
    }
    return g_orig_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
}

NTSTATUS NTAPI HookedNtWriteFile(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER ByteOffset,
    PULONG Key
) {
    return g_orig_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
}

HANDLE WINAPI HookedCreateFileW(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
) {
    if (IsInHook() || !g_orig_CreateFileW || !lpFileName) {
        return g_orig_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                                  dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }
    HookGuard guard;
    std::wstring norm = NormalizeWinPath(lpFileName);
    std::wstring lower = norm;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

    if (IsForbiddenRawDevice(lower)) {
        std::string u8 = WideToUtf8(norm);
        EmitEvent(
            "ROOTKIT",
            "CRITICAL",
            "CreateFileW",
            "Blocked raw disk/BYOVD device handle: " + u8,
            "T1014",
            true,
            "\"virtual_path\":\"" + JsonEscape(u8) + "\""
        );
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }

    std::wstring canary_sub;
    if (IsCanaryTargetPath(lower, canary_sub)) {
        std::string u8 = WideToUtf8(norm);
        EmitEvent(
            "CANARY",
            "CRITICAL",
            "CreateFileW",
            "INFOSTEALER ALERT: Read attempt on decoy browser/wallet file: " + u8,
            "T1555.003",
            false,
            "\"virtual_path\":\"" + JsonEscape(u8) + "\",\"is_canary\":true"
        );
        if (!GetConfig().canary_root.empty()) {
            std::wstring decoy = GetConfig().canary_root + L"\\" + canary_sub;
            return g_orig_CreateFileW(decoy.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                      lpSecurityAttributes, OPEN_EXISTING, dwFlagsAndAttributes, hTemplateFile);
        }
    }

    bool wants_write = ((dwDesiredAccess & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0) ||
                       (dwCreationDisposition != OPEN_EXISTING);
    if (wants_write && ShouldRedirectWrite(norm)) {
        std::wstring vfs = RedirectPathToVfs(norm);
        std::string u8_v = WideToUtf8(norm);
        std::string u8_o = WideToUtf8(vfs);
        EmitEvent(
            "FILE",
            "MEDIUM",
            "CreateFileW",
            "Redirected file write into VFS overlay: " + u8_v,
            "",
            false,
            "\"op\":\"WRITE\",\"virtual_path\":\"" + JsonEscape(u8_v) +
            "\",\"overlay_path\":\"" + JsonEscape(u8_o) + "\""
        );
        return g_orig_CreateFileW(vfs.c_str(), dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                                  dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }

    return g_orig_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                              dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

BOOL WINAPI HookedDeleteFileW(LPCWSTR lpFileName) {
    if (IsInHook() || !g_orig_DeleteFileW || !lpFileName) {
        return g_orig_DeleteFileW(lpFileName);
    }
    HookGuard guard;
    std::wstring norm = NormalizeWinPath(lpFileName);
    if (ShouldRedirectWrite(norm)) {
        std::string u8 = WideToUtf8(norm);
        EmitEvent(
            "FILE",
            "MEDIUM",
            "DeleteFileW",
            "Blocked host file deletion (virtualized): " + u8,
            "",
            true,
            "\"op\":\"DELETE\",\"virtual_path\":\"" + JsonEscape(u8) + "\""
        );
        return TRUE;
    }
    return g_orig_DeleteFileW(lpFileName);
}

BOOL WINAPI HookedMoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags) {
    if (IsInHook() || !g_orig_MoveFileExW || !lpExistingFileName || !lpNewFileName) {
        return g_orig_MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
    }
    HookGuard guard;
    std::wstring norm_new = NormalizeWinPath(lpNewFileName);
    if (ShouldRedirectWrite(norm_new)) {
        std::wstring vfs_new = RedirectPathToVfs(norm_new);
        std::string u8 = WideToUtf8(norm_new);
        EmitEvent(
            "FILE",
            "MEDIUM",
            "MoveFileExW",
            "Redirected move/rename into VFS overlay: " + u8,
            "",
            false,
            "\"op\":\"MOVE\",\"virtual_path\":\"" + JsonEscape(u8) + "\""
        );
        return CopyFileW(lpExistingFileName, vfs_new.c_str(), FALSE);
    }
    return g_orig_MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
}

} // namespace

bool InstallFsHooks() {
    auto& eng = HookEngine::Instance();
    eng.InstallInlineHook(L"ntdll.dll", "NtCreateFile", &HookedNtCreateFile, reinterpret_cast<void**>(&g_orig_NtCreateFile));
    eng.InstallInlineHook(L"ntdll.dll", "NtOpenFile", &HookedNtOpenFile, reinterpret_cast<void**>(&g_orig_NtOpenFile));
    eng.InstallInlineHook(L"ntdll.dll", "NtDeleteFile", &HookedNtDeleteFile, reinterpret_cast<void**>(&g_orig_NtDeleteFile));
    eng.InstallInlineHook(L"ntdll.dll", "NtSetInformationFile", &HookedNtSetInformationFile, reinterpret_cast<void**>(&g_orig_NtSetInformationFile));
    eng.InstallInlineHook(L"ntdll.dll", "NtWriteFile", &HookedNtWriteFile, reinterpret_cast<void**>(&g_orig_NtWriteFile));

    eng.RegisterIatHook("kernel32.dll", "CreateFileW", &HookedCreateFileW, reinterpret_cast<void**>(&g_orig_CreateFileW));
    eng.RegisterIatHook("kernel32.dll", "DeleteFileW", &HookedDeleteFileW, reinterpret_cast<void**>(&g_orig_DeleteFileW));
    eng.RegisterIatHook("kernel32.dll", "MoveFileExW", &HookedMoveFileExW, reinterpret_cast<void**>(&g_orig_MoveFileExW));
    return true;
}

} // namespace clader
