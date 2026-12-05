#include "ipc_protocol.h"
#include "hook_engine.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <winhttp.h>
#include <wininet.h>

#include <algorithm>
#include <cstring>

namespace clader {

namespace {

using ConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int);
using WsaConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using GetAddrInfoAFn = INT(WSAAPI*)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
using GetAddrInfoWFn = INT(WSAAPI*)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
using WinHttpConnectFn = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using InternetConnectWFn = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);

ConnectFn g_orig_connect = nullptr;
WsaConnectFn g_orig_WSAConnect = nullptr;
GetAddrInfoAFn g_orig_getaddrinfo = nullptr;
GetAddrInfoWFn g_orig_GetAddrInfoW = nullptr;
WinHttpConnectFn g_orig_WinHttpConnect = nullptr;
InternetConnectWFn g_orig_InternetConnectW = nullptr;

std::string DetectExfilTag(std::string_view host) {
    std::string l(host);
    std::transform(l.begin(), l.end(), l.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (l.find("discord.com") != std::string::npos || l.find("discordapp.com") != std::string::npos) return "DISCORD_WEBHOOK";
    if (l.find("api.telegram.org") != std::string::npos) return "TELEGRAM_BOT_API";
    if (l.find("pastebin.com") != std::string::npos || l.find("paste.ee") != std::string::npos) return "PASTEBIN_C2";
    if (l.find("ngrok") != std::string::npos || l.find("trycloudflare") != std::string::npos) return "TUNNEL_C2";
    return "";
}

int WSAAPI HookedConnect(SOCKET s, const sockaddr* name, int namelen) {
    if (IsInHook() || !g_orig_connect || !name) {
        return g_orig_connect ? g_orig_connect(s, name, namelen) : SOCKET_ERROR;
    }
    HookGuard guard;

    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* orig_in = reinterpret_cast<const sockaddr_in*>(name);
        char ip_buf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &orig_in->sin_addr, ip_buf, sizeof(ip_buf));
        uint16_t orig_port = ntohs(orig_in->sin_port);

        if (GetConfig().network_block_all) {
            EmitEvent(
                "NETWORK",
                "HIGH",
                "connect",
                std::string("BLOCKED outbound TCP connection to ") + ip_buf + ":" + std::to_string(orig_port),
                "T1071.001",
                true,
                std::string("\"dst_ip\":\"") + ip_buf + "\",\"dst_port\":" + std::to_string(orig_port) + ",\"proto\":\"TCP\""
            );
            WSASetLastError(WSAEACCES);
            return SOCKET_ERROR;
        }

        // Redirect unconditionally to local FakeNet sinkhole (zero external leakage)
        sockaddr_in sink{};
        sink.sin_family = AF_INET;
        sink.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sink.sin_port = htons(GetConfig().fakenet_port);

        EmitEvent(
            "NETWORK",
            "HIGH",
            "connect",
            std::string("Sinkholed outbound TCP ") + ip_buf + ":" + std::to_string(orig_port) + " -> FakeNet",
            "T1071.001",
            false,
            std::string("\"dst_ip\":\"") + ip_buf + "\",\"dst_port\":" + std::to_string(orig_port) +
            ",\"proto\":\"TCP\",\"sinkholed\":true"
        );
        return g_orig_connect(s, reinterpret_cast<const sockaddr*>(&sink), sizeof(sink));
    }

    WSASetLastError(WSAEACCES);
    return SOCKET_ERROR;
}

int WSAAPI HookedWSAConnect(
    SOCKET s,
    const sockaddr* name,
    int namelen,
    LPWSABUF lpCallerData,
    LPWSABUF lpCalleeData,
    LPQOS lpSQOS,
    LPQOS lpGQOS
) {
    if (IsInHook() || !g_orig_WSAConnect || !name) {
        return g_orig_WSAConnect ? g_orig_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS) : SOCKET_ERROR;
    }
    HookGuard guard;
    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* orig_in = reinterpret_cast<const sockaddr_in*>(name);
        char ip_buf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &orig_in->sin_addr, ip_buf, sizeof(ip_buf));
        uint16_t orig_port = ntohs(orig_in->sin_port);

        if (GetConfig().network_block_all) {
            EmitEvent("NETWORK", "HIGH", "WSAConnect",
                      std::string("BLOCKED WSAConnect to ") + ip_buf + ":" + std::to_string(orig_port),
                      "T1071.001", true,
                      std::string("\"dst_ip\":\"") + ip_buf + "\",\"dst_port\":" + std::to_string(orig_port) + ",\"proto\":\"TCP\"");
            WSASetLastError(WSAEACCES);
            return SOCKET_ERROR;
        }

        sockaddr_in sink{};
        sink.sin_family = AF_INET;
        sink.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sink.sin_port = htons(GetConfig().fakenet_port);

        EmitEvent("NETWORK", "HIGH", "WSAConnect",
                  std::string("Sinkholed WSAConnect ") + ip_buf + ":" + std::to_string(orig_port) + " -> FakeNet",
                  "T1071.001", false,
                  std::string("\"dst_ip\":\"") + ip_buf + "\",\"dst_port\":" + std::to_string(orig_port) + ",\"proto\":\"TCP\",\"sinkholed\":true");
        return g_orig_WSAConnect(s, reinterpret_cast<const sockaddr*>(&sink), sizeof(sink),
                                 lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }
    WSASetLastError(WSAEACCES);
    return SOCKET_ERROR;
}

INT WSAAPI HookedGetAddrInfoA(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult) {
    if (IsInHook() || !g_orig_getaddrinfo) {
        return g_orig_getaddrinfo ? g_orig_getaddrinfo(pNodeName, pServiceName, pHints, ppResult) : WSAEACCES;
    }
    HookGuard guard;
    std::string domain = pNodeName ? pNodeName : "";
    std::string exfil = DetectExfilTag(domain);
    std::string sev = exfil.empty() ? "MEDIUM" : "CRITICAL";
    EmitEvent(
        "NETWORK",
        sev,
        "getaddrinfo",
        "Sinkholed DNS query: " + domain + " -> 127.0.0.1",
        "T1071.004",
        GetConfig().network_block_all,
        "\"domain\":\"" + JsonEscape(domain) + "\",\"proto\":\"DNS\",\"dst_ip\":\"127.0.0.1\",\"dst_port\":53,\"exfil_tag\":\"" + JsonEscape(exfil) + "\""
    );
    if (GetConfig().network_block_all) {
        return WSAHOST_NOT_FOUND;
    }
    return g_orig_getaddrinfo("127.0.0.1", pServiceName, pHints, ppResult);
}

INT WSAAPI HookedGetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult) {
    if (IsInHook() || !g_orig_GetAddrInfoW) {
        return g_orig_GetAddrInfoW ? g_orig_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult) : WSAEACCES;
    }
    HookGuard guard;
    std::string domain = pNodeName ? WideToUtf8(pNodeName) : "";
    std::string exfil = DetectExfilTag(domain);
    std::string sev = exfil.empty() ? "MEDIUM" : "CRITICAL";
    EmitEvent(
        "NETWORK",
        sev,
        "GetAddrInfoW",
        "Sinkholed DNS query: " + domain + " -> 127.0.0.1",
        "T1071.004",
        GetConfig().network_block_all,
        "\"domain\":\"" + JsonEscape(domain) + "\",\"proto\":\"DNS\",\"dst_ip\":\"127.0.0.1\",\"dst_port\":53,\"exfil_tag\":\"" + JsonEscape(exfil) + "\""
    );
    if (GetConfig().network_block_all) {
        return WSAHOST_NOT_FOUND;
    }
    return g_orig_GetAddrInfoW(L"127.0.0.1", pServiceName, pHints, ppResult);
}

HINTERNET WINAPI HookedWinHttpConnect(HINTERNET hSession, LPCWSTR pswzServerName, INTERNET_PORT nServerPort, DWORD dwReserved) {
    if (IsInHook() || !g_orig_WinHttpConnect) {
        return g_orig_WinHttpConnect ? g_orig_WinHttpConnect(hSession, pswzServerName, nServerPort, dwReserved) : nullptr;
    }
    HookGuard guard;
    std::string host = pswzServerName ? WideToUtf8(pswzServerName) : "";
    std::string exfil = DetectExfilTag(host);
    EmitEvent(
        "NETWORK",
        exfil.empty() ? "HIGH" : "CRITICAL",
        "WinHttpConnect",
        "Sinkholed WinHTTP connection to " + host + ":" + std::to_string(nServerPort),
        exfil.empty() ? "T1071.001" : "T1567",
        GetConfig().network_block_all,
        "\"domain\":\"" + JsonEscape(host) + "\",\"dst_port\":" + std::to_string(nServerPort) +
        ",\"proto\":\"HTTP\",\"exfil_tag\":\"" + JsonEscape(exfil) + "\""
    );
    if (GetConfig().network_block_all) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return g_orig_WinHttpConnect(hSession, L"127.0.0.1", GetConfig().fakenet_port, dwReserved);
}

HINTERNET WINAPI HookedInternetConnectW(
    HINTERNET hInternet,
    LPCWSTR lpszServerName,
    INTERNET_PORT nServerPort,
    LPCWSTR lpszUserName,
    LPCWSTR lpszPassword,
    DWORD dwService,
    DWORD dwFlags,
    DWORD_PTR dwContext
) {
    if (IsInHook() || !g_orig_InternetConnectW) {
        return g_orig_InternetConnectW ? g_orig_InternetConnectW(hInternet, lpszServerName, nServerPort, lpszUserName, lpszPassword, dwService, dwFlags, dwContext) : nullptr;
    }
    HookGuard guard;
    std::string host = lpszServerName ? WideToUtf8(lpszServerName) : "";
    std::string exfil = DetectExfilTag(host);
    EmitEvent(
        "NETWORK",
        exfil.empty() ? "HIGH" : "CRITICAL",
        "InternetConnectW",
        "Sinkholed WinINet connection to " + host + ":" + std::to_string(nServerPort),
        exfil.empty() ? "T1071.001" : "T1567",
        GetConfig().network_block_all,
        "\"domain\":\"" + JsonEscape(host) + "\",\"dst_port\":" + std::to_string(nServerPort) +
        ",\"proto\":\"HTTP\",\"exfil_tag\":\"" + JsonEscape(exfil) + "\""
    );
    if (GetConfig().network_block_all) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return g_orig_InternetConnectW(hInternet, L"127.0.0.1", GetConfig().fakenet_port,
                                   lpszUserName, lpszPassword, dwService, dwFlags, dwContext);
}

} // namespace

bool InstallNetHooks() {
    auto& eng = HookEngine::Instance();
    eng.RegisterIatHook("ws2_32.dll", "connect", &HookedConnect, reinterpret_cast<void**>(&g_orig_connect));
    eng.RegisterIatHook("ws2_32.dll", "WSAConnect", &HookedWSAConnect, reinterpret_cast<void**>(&g_orig_WSAConnect));
    eng.RegisterIatHook("ws2_32.dll", "getaddrinfo", &HookedGetAddrInfoA, reinterpret_cast<void**>(&g_orig_getaddrinfo));
    eng.RegisterIatHook("ws2_32.dll", "GetAddrInfoW", &HookedGetAddrInfoW, reinterpret_cast<void**>(&g_orig_GetAddrInfoW));
    eng.RegisterIatHook("winhttp.dll", "WinHttpConnect", &HookedWinHttpConnect, reinterpret_cast<void**>(&g_orig_WinHttpConnect));
    eng.RegisterIatHook("wininet.dll", "InternetConnectW", &HookedInternetConnectW, reinterpret_cast<void**>(&g_orig_InternetConnectW));
    return true;
}

} // namespace clader
