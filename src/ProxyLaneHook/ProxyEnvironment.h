#pragma once

#include <windows.h>
#include <cwchar>
#include <vector>

namespace ProxyEnvironment
{
constexpr const wchar_t* Names[] = {
    L"HTTP_PROXY", L"HTTPS_PROXY", L"ALL_PROXY", L"FTP_PROXY", L"SOCKS_PROXY", L"NO_PROXY"
};

template<class Char>
bool IsProxyEntry(const Char* entry)
{
    for (const wchar_t* name : Names)
    {
        const Char* current = entry;
        while (*name && *current &&
            (*current == *name || (*current >= 'a' && *current <= 'z' && *current - 'a' + 'A' == *name)))
        {
            ++current;
            ++name;
        }
        if (!*name && *current == '=') return true;
    }
    return false;
}

inline bool CopyCurrent(std::vector<wchar_t>& output)
{
    LPWCH source = GetEnvironmentStringsW();
    if (!source) return false;
    for (const wchar_t* entry = source; *entry;)
    {
        const wchar_t* next = entry + std::wcslen(entry) + 1;
        if (!IsProxyEntry(entry)) output.insert(output.end(), entry, next);
        entry = next;
    }
    FreeEnvironmentStringsW(source);
    if (output.empty()) output.push_back(0);
    output.push_back(0);
    return true;
}

inline void ClearCurrent()
{
    for (const auto* name : Names) SetEnvironmentVariableW(name, NULL);
}
}
