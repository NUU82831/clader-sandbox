// Harmless synthetic clipboard crypto-clipper verification probe.
#include <windows.h>

int main() {
    if (OpenClipboard(nullptr)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        (void)h;
        SetClipboardData(CF_UNICODETEXT, nullptr);
        CloseClipboard();
    }
    Sleep(120);
    return 0;
}
