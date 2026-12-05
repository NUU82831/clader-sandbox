// Harmless synthetic Process Hollowing API sequence probe (terminates suspended child safely).
#include <windows.h>
#include <winternl.h>

using NtUnmapViewOfSectionFn = NTSTATUS(NTAPI*)(HANDLE, PVOID);

int main() {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"cmd.exe /c exit 0";
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                       nullptr, nullptr, &si, &pi)) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto unmap = reinterpret_cast<NtUnmapViewOfSectionFn>(GetProcAddress(ntdll, "NtUnmapViewOfSection"));
        if (unmap) {
            unmap(pi.hProcess, reinterpret_cast<PVOID>(0x140000000ULL));
        }
        void* remote = VirtualAllocEx(pi.hProcess, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (remote) {
            const char dummy[] = "SYNTHETIC_HOLLOW_PROBE";
            SIZE_T written = 0;
            WriteProcessMemory(pi.hProcess, remote, dummy, sizeof(dummy), &written);
        }
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    Sleep(120);
    return 0;
}
