// Harmless synthetic RWX memory allocation + non-executed shellcode preamble verification probe.
#include <windows.h>
#include <cstring>

int main() {
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (mem) {
        // Non-executed benign bytes containing our synthetic shellcode preamble + marker URL
        const unsigned char pattern[] = {
            0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xC0, 0x00,
            0x00, 0x00, 0x41, 0x51, 0x41, 0x50, 0x52, 0x51,
            'h','t','t','p','s',':','/','/','c','2','.','s','y','n','t','h','e','t','i','c','.','l','o','c','a','l','/','b','e','a','c','o','n', 0
        };
        std::memcpy(mem, pattern, sizeof(pattern));
        DWORD old_prot = 0;
        VirtualProtect(mem, 4096, PAGE_EXECUTE_READWRITE, &old_prot);
        Sleep(250);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
    return 0;
}
