#pragma once

#include "DetourHooks.h"

class SystemProxyApiHooks
{
public:
    SystemProxyApiHooks();
    ~SystemProxyApiHooks();
    void ModuleLoaded();
    bool Stop();

private:
    struct Module
    {
        HMODULE handle;
        DetourHookBinding bindings[4];
    };
    void Install(LPCWSTR name, long bit, Module& module, const DetourHookBinding* replacements,
        const char* const* exports);

    CRITICAL_SECTION m_lock;
    volatile LONG m_installed = 0;
    bool m_stopped = false;
    Module m_http = {}, m_inet = {};
};
