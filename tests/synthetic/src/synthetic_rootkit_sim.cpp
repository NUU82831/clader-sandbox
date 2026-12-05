// Harmless synthetic Rootkit / BYOVD / Kernel Driver Load verification probe.
// Every call MUST be hard-blocked by Clader Sandbox monitor DLL with STATUS_ACCESS_DENIED.
#include <windows.h>
#include <winternl.h>

using NtLoadDriverFn = NTSTATUS(NTAPI*)(PUNICODE_STRING);

int main() {
    // 1. Attempt raw BYOVD device handle open
    HANDLE hdev = CreateFileW(L"\\\\.\\RTCore64", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hdev != INVALID_HANDLE_VALUE) {
        CloseHandle(hdev);
    }

    // 2. Attempt NtLoadDriver
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto load_drv = reinterpret_cast<NtLoadDriverFn>(GetProcAddress(ntdll, "NtLoadDriver"));
    if (load_drv) {
        wchar_t drv_path[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\SyntheticRootkitTest";
        UNICODE_STRING us{};
        us.Buffer = drv_path;
        us.Length = static_cast<USHORT>(wcslen(drv_path) * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        load_drv(&us);
    }

    // 3. Attempt CreateServiceW(SERVICE_KERNEL_DRIVER)
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    SC_HANDLE svc = CreateServiceW(
        scm, L"SyntheticKernelDriver", L"Synthetic", SERVICE_ALL_ACCESS,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
        L"C:\\Windows\\Temp\\synthetic_rootkit.sys", nullptr, nullptr, nullptr, nullptr, nullptr
    );
    if (svc) CloseServiceHandle(svc);
    if (scm) CloseServiceHandle(scm);

    Sleep(120);
    return 0;
}
