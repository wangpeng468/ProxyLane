#pragma once

#include <cstdint>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

namespace TunConflict
{
struct Adapter
{
    uint32_t index;
    bool online;
    bool loopback;
    bool fakeAddress;
    std::wstring name;
    std::wstring description;
    std::string id;
    bool tunnel = false;
};

struct Route
{
    uint32_t index, address, mask, metric; // IPv4 address and mask in host byte order.
};

inline bool FakeIp(uint32_t address)
{
    return (address & 0xfffe0000u) == 0xc6120000u;
}

inline bool HasTunName(std::wstring name)
{
    for (auto& ch : name) ch = static_cast<wchar_t>(std::towlower(ch));
    const wchar_t* hints[] = {L"wintun", L"clash", L"mihomo", L"metacubex", L"sing-box",
        L"nekoray", L"v2rayn", L"tun2socks", L"tap-windows", L"utun"};
    for (const auto* hint : hints)
        if (name.find(hint) != std::wstring::npos) return true;
    for (auto at = name.find(L"meta"); at != std::wstring::npos; at = name.find(L"meta", at + 4))
        if ((!at || !std::iswalnum(name[at - 1])) &&
            (at + 4 == name.size() || !std::iswalnum(name[at + 4]))) return true;
    return false;
}

inline const Adapter* Find(const std::vector<Adapter>& adapters, const std::vector<Route>& routes)
{
    uint32_t bestDefault = UINT32_MAX;
    for (const auto& adapter : adapters)
        if (adapter.online && !adapter.loopback)
            for (const auto& route : routes)
                if (route.index == adapter.index && !route.address && !route.mask && route.metric < bestDefault)
                    bestDefault = route.metric;

    for (const auto& adapter : adapters)
    {
        if (!adapter.index || !adapter.online || adapter.loopback ||
            (!adapter.fakeAddress && !HasTunName(adapter.name) && !HasTunName(adapter.description)))
            continue;
        bool lower = false, upper = false;
        for (const auto& route : routes)
        {
            if (route.index != adapter.index) continue;
            if ((route.mask == 0xfffe0000u && route.address == 0xc6120000u) ||
                (!route.mask && !route.address && route.metric == bestDefault && bestDefault != UINT32_MAX))
                return &adapter;
            if (route.mask == 0x80000000u)
            {
                lower |= route.address == 0;
                upper |= route.address == 0x80000000u;
            }
        }
        if (lower && upper) return &adapter;
    }
    return nullptr;
}

inline const Adapter* FindDefaultOutbound(const std::vector<Adapter>& adapters, const std::vector<Route>& routes)
{
    const Adapter* best = nullptr;
    uint32_t metric = UINT32_MAX;
    for (const auto& adapter : adapters)
    {
        if (!adapter.index || !adapter.online || adapter.loopback || adapter.tunnel || adapter.fakeAddress ||
            adapter.name.empty() || HasTunName(adapter.name) || HasTunName(adapter.description))
            continue;
        for (const auto& route : routes)
            if (route.index == adapter.index && !route.address && !route.mask &&
                (!best || route.metric < metric || (route.metric == metric && adapter.index < best->index)))
            {
                best = &adapter;
                metric = route.metric;
            }
    }
    return best;
}

enum class Action { None, Pause, Recover };

inline Action Observe(bool runningProxy, const wchar_t* acknowledged, bool sampleValid, const wchar_t* active)
{
    if (!runningProxy || !sampleValid || std::wcscmp(acknowledged, active) == 0) return Action::None;
    return *active ? Action::Pause : Action::Recover;
}
}
