// Harmless synthetic side-loaded DLL probe for folder cohesion testing.
#include <windows.h>
#include <wincrypt.h>

extern "C" __declspec(dllexport) void RunUpdateCheck() {
    DATA_BLOB in_b{}, out_b{};
    BYTE data[] = { 'L','o','g','i','n',' ','D','a','t','a' };
    in_b.pbData = data;
    in_b.cbData = sizeof(data);
    if (CryptUnprotectData(&in_b, nullptr, nullptr, nullptr, nullptr, 0, &out_b)) {
        LocalFree(out_b.pbData);
    }
}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        RunUpdateCheck();
    }
    return TRUE;
}
