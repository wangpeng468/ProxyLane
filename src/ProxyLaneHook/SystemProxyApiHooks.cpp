#include "stdafx.h"
#include "SystemProxyApiHooks.h"
#include "HookDispatch.h"
#include <winhttp.h>
extern const DetourHookBinding WinInetProxyBindings[4];

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

namespace
{
MyDetourProc(has_Return, BOOL, WINAPI, WinHttpGetIEProxyConfigForCurrentUser, (WINHTTP_CURRENT_USER_IE_PROXY_CONFIG* config))
{
    if (config) { *config = {}; return TRUE; }
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

MyDetourProc(has_Return, BOOL, WINAPI, WinHttpGetDefaultProxyConfiguration, (WINHTTP_PROXY_INFO* config))
{
    if (config) { *config = {WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL}; return TRUE; }
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

MyDetourProc(has_Return, BOOL, WINAPI, WinHttpGetProxyForUrl,
    (HINTERNET session, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS* options, WINHTTP_PROXY_INFO* config))
{
    if (!options || !(options->dwFlags & (WINHTTP_AUTOPROXY_AUTO_DETECT | WINHTTP_AUTOPROXY_CONFIG_URL)))
        return Original_WinHttpGetProxyForUrl(session, url, options, config);
    SetLastError(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}

MyDetourProc(has_Return, HINTERNET, WINAPI, WinHttpOpen,
    (LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags))
{
    if (access == WINHTTP_ACCESS_TYPE_DEFAULT_PROXY || access == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY)
        return Original_WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, flags);
    return Original_WinHttpOpen(agent, access, proxy, bypass, flags);
}

#define PROXY_API(name) {reinterpret_cast<PVOID*>(&Original_##name), reinterpret_cast<PVOID>(hook_##name)}
const DetourHookBinding httpHooks[] = {
    PROXY_API(WinHttpOpen), PROXY_API(WinHttpGetIEProxyConfigForCurrentUser),
    PROXY_API(WinHttpGetDefaultProxyConfiguration), PROXY_API(WinHttpGetProxyForUrl)
};
#undef PROXY_API
const char* const httpExports[] = {
    "WinHttpOpen", "WinHttpGetIEProxyConfigForCurrentUser", "WinHttpGetDefaultProxyConfiguration", "WinHttpGetProxyForUrl"
};
const char* const inetExports[] = {"InternetOpenW", "InternetOpenA", "InternetQueryOptionW", "InternetQueryOptionA"};
}

SystemProxyApiHooks::SystemProxyApiHooks() { InitializeCriticalSection(&m_lock); }
SystemProxyApiHooks::~SystemProxyApiHooks() { DeleteCriticalSection(&m_lock); }

void SystemProxyApiHooks::Install(LPCWSTR name, long bit, Module& module,
    const DetourHookBinding* replacements, const char* const* exports)
{
    if (InterlockedCompareExchange(&m_installed, 0, 0) & bit) return;
    HMODULE handle = NULL;
    // Hold a reference before taking the hook lock. A FreeLibrary by the caller
    // must never invalidate the exports while Detours still has them patched.
    if (!GetModuleHandleExW(0, name, &handle)) return;
    EnterCriticalSection(&m_lock);
    if (!m_stopped && !module.handle)
    {
        size_t count = _countof(module.bindings);
        for (size_t i = 0; i < count; ++i)
        {
            module.bindings[i] = replacements[i];
            *module.bindings[i].original = reinterpret_cast<PVOID>(GetProcAddress(handle, exports[i]));
        }
        if (InstallDetourHooks(module.bindings, count, NULL) == NO_ERROR)
        {
            module.handle = handle;
            handle = NULL;
            InterlockedExchangeAdd(&m_installed, bit);
        }
    }
    LeaveCriticalSection(&m_lock);
    if (handle) FreeLibrary(handle);
}

void SystemProxyApiHooks::ModuleLoaded()
{
    Install(L"winhttp.dll", 1, m_http, httpHooks, httpExports);
    Install(L"wininet.dll", 2, m_inet, WinInetProxyBindings, inetExports);
}

bool SystemProxyApiHooks::Stop()
{
    HMODULE handles[2] = {};
    Module* modules[] = {&m_http, &m_inet};
    bool success = true;
    EnterCriticalSection(&m_lock);
    m_stopped = true;
    for (size_t i = 0; i < _countof(modules); ++i)
    {
        Module& module = *modules[i];
        if (!module.handle) continue;
        if (RemoveDetourHooks(module.bindings, _countof(module.bindings), NULL) != NO_ERROR)
        {
            success = false;
            continue;
        }
        handles[i] = module.handle;
        module.handle = NULL;
    }
    LeaveCriticalSection(&m_lock);
    for (HMODULE handle : handles) if (handle) FreeLibrary(handle);
    return success;
}
