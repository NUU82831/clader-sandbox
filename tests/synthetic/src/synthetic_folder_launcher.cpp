// Harmless synthetic folder launcher loading side-loaded updater.dll from relative directory.
#include <windows.h>

int main() {
    HMODULE mod = LoadLibraryW(L"updater.dll");
    if (mod) {
        Sleep(150);
        FreeLibrary(mod);
    }
    return 0;
}
