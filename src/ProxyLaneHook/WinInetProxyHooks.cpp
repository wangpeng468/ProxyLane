#include "stdafx.h"
#include "DetourHooks.h"
#include "HookDispatch.h"
#include <wininet.h>

namespace
{
bool UsesSystemProxy(DWORD access)
{
    return access == INTERNET_OPEN_TYPE_PRECONFIG || access == INTERNET_OPEN_TYPE_PRECONFIG_WITH_NO_AUTOPROXY;
}

MyDetourProc(has_Return, HINTERNET, WINAPI, InternetOpenW,
    (LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags))
{
    if (UsesSystemProxy(access)) return Original_InternetOpenW(agent, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, flags);
    return Original_InternetOpenW(agent, access, proxy, bypass, flags);
}

MyDetourProc(has_Return, HINTERNET, WINAPI, InternetOpenA,
    (LPCSTR agent, DWORD access, LPCSTR proxy, LPCSTR bypass, DWORD flags))
{
    if (UsesSystemProxy(access)) return Original_InternetOpenA(agent, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, flags);
    return Original_InternetOpenA(agent, access, proxy, bypass, flags);
}

BOOL DirectProxyOption(LPVOID buffer, LPDWORD size)
{
    if (!size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    const DWORD capacity = *size;
    *size = sizeof(INTERNET_PROXY_INFO);
    if (!buffer || capacity < *size) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    INTERNET_PROXY_INFO direct = {INTERNET_OPEN_TYPE_DIRECT, NULL, NULL};
    memcpy(buffer, &direct, sizeof(direct));
    return TRUE;
}

MyDetourProc(has_Return, BOOL, WINAPI, InternetQueryOptionW,
    (HINTERNET handle, DWORD option, LPVOID buffer, LPDWORD size))
{
    return option == INTERNET_OPTION_PROXY ? DirectProxyOption(buffer, size) :
        Original_InternetQueryOptionW(handle, option, buffer, size);
}

MyDetourProc(has_Return, BOOL, WINAPI, InternetQueryOptionA,
    (HINTERNET handle, DWORD option, LPVOID buffer, LPDWORD size))
{
    return option == INTERNET_OPTION_PROXY ? DirectProxyOption(buffer, size) :
        Original_InternetQueryOptionA(handle, option, buffer, size);
}

}

#define PROXY_API(name) {reinterpret_cast<PVOID*>(&Original_##name), reinterpret_cast<PVOID>(hook_##name)}
extern const DetourHookBinding WinInetProxyBindings[4] = {
    PROXY_API(InternetOpenW), PROXY_API(InternetOpenA),
    PROXY_API(InternetQueryOptionW), PROXY_API(InternetQueryOptionA)
};
#undef PROXY_API
