#pragma once

#include <windows.h>
#include <cstring>
#include <cwchar>

namespace SystemProxyRegistry
{
constexpr DWORD Settings = 2;
constexpr DWORD Connections = 3;
constexpr wchar_t SettingsPath[] = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
constexpr wchar_t ConnectionsPath[] = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections";

enum class Value { Pass, Disabled, Missing, ConnectionFlags };

inline Value Classify(DWORD kind, const wchar_t* name)
{
    if (!name) return Value::Pass;
    if (kind == Settings)
    {
        if (!_wcsicmp(name, L"ProxyEnable") || !_wcsicmp(name, L"AutoDetect")) return Value::Disabled;
        if (!_wcsicmp(name, L"ProxyServer") || !_wcsicmp(name, L"ProxyOverride") ||
            !_wcsicmp(name, L"AutoConfigURL")) return Value::Missing;
    }
    if (kind == Connections && (!_wcsicmp(name, L"DefaultConnectionSettings") ||
        !_wcsicmp(name, L"SavedLegacySettings"))) return Value::ConnectionFlags;
    return Value::Pass;
}

inline void MaskConnectionFlags(DWORD type, void* data, DWORD size, DWORD capacity)
{
    if (type != REG_BINARY || !data || size < 12 || size > capacity) return;
    auto* bytes = static_cast<BYTE*>(data);
    DWORD version = 0;
    std::memcpy(&version, bytes, sizeof(version));
    if (version != 0x3c && version != 0x46) return;
    DWORD flags = 0;
    std::memcpy(&flags, bytes + 8, sizeof(flags));
    flags = (flags & ~0x0eu) | 1u;
    std::memcpy(bytes + 8, &flags, sizeof(flags));
}
}
