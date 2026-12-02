#include "stdafx.h"
#include "../ProxyLaneHook/structinfo.h"
#include <iphlpapi.h>
#include <netioapi.h>
#include "TunConflict.h"
#include "TunConflictPolicy.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

namespace TunConflict
{
namespace
{
bool FakeAddress(const SOCKET_ADDRESS& address)
{
    if (!address.lpSockaddr || address.iSockaddrLength < sizeof(sockaddr_in) ||
        address.lpSockaddr->sa_family != AF_INET) return false;
    return FakeIp(ntohl(reinterpret_cast<const sockaddr_in*>(address.lpSockaddr)->sin_addr.s_addr));
}
}

bool Read(ActiveAdapter& active)
{
    active = {};
    ULONG capacity = 15000;
    std::vector<BYTE> adapterBytes;
    ULONG status = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; status == ERROR_BUFFER_OVERFLOW && attempt < 3; ++attempt)
    {
        adapterBytes.resize(capacity);
        status = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            NULL, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(adapterBytes.data()), &capacity);
    }
    if (status == ERROR_NO_DATA) return true;
    if (status != NO_ERROR) return false;

    std::vector<Adapter> adapters;
    for (auto row = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(adapterBytes.data()); row; row = row->Next)
    {
        bool fake = false;
        for (auto ip = row->FirstUnicastAddress; ip && !fake; ip = ip->Next)
            fake = FakeAddress(ip->Address);
        for (auto ip = row->FirstDnsServerAddress; ip && !fake; ip = ip->Next)
            fake = FakeAddress(ip->Address);
        adapters.push_back({row->IfIndex, row->OperStatus == IfOperStatusUp, row->IfType == IF_TYPE_SOFTWARE_LOOPBACK,
            fake, row->FriendlyName ? row->FriendlyName : L"", row->Description ? row->Description : L"",
            row->AdapterName ? row->AdapterName : "", row->IfType == IF_TYPE_TUNNEL});
    }

    ULONG bytes = 0;
    status = GetIpForwardTable(NULL, &bytes, FALSE);
    std::vector<BYTE> routeBytes;
    for (int attempt = 0; status == ERROR_INSUFFICIENT_BUFFER && attempt < 3; ++attempt)
    {
        routeBytes.resize(bytes);
        status = GetIpForwardTable(reinterpret_cast<PMIB_IPFORWARDTABLE>(routeBytes.data()), &bytes, FALSE);
    }
    if (status == ERROR_NO_DATA) return true;
    if (status != NO_ERROR || routeBytes.empty()) return false;

    const auto table = reinterpret_cast<const MIB_IPFORWARDTABLE*>(routeBytes.data());
    std::vector<Route> routes;
    for (DWORD i = 0; i < table->dwNumEntries; ++i)
    {
        const auto& row = table->table[i];
        if (row.dwForwardType != MIB_IPROUTE_TYPE_INVALID)
        {
            // Windows includes the interface metric in dwForwardMetric1.
            routes.push_back({row.dwForwardIfIndex, ntohl(row.dwForwardDest),
                ntohl(row.dwForwardMask), row.dwForwardMetric1});
        }
    }
    if (const auto* adapter = Find(adapters, routes))
    {
        active.id = CString(adapter->id.c_str());
        if (active.id.IsEmpty()) active.id.Format(L"#%lu", static_cast<unsigned long>(adapter->index));
        active.name = (adapter->name.empty() ? adapter->description : adapter->name).c_str();
        if (active.name.IsEmpty()) active.name = active.id;
        if (const auto* outbound = FindDefaultOutbound(adapters, routes))
            active.outboundInterface = outbound->name.c_str();
    }
    return true;
}

bool Watcher::Start(HWND owner)
{
    if (m_owner == owner) return m_route || m_interface;
    Stop();
    m_owner = owner;
    m_context = {owner, ++m_generation};
    const auto module = GetModuleHandleW(L"iphlpapi.dll");
    m_cancel = reinterpret_cast<decltype(m_cancel)>(GetProcAddress(module, "CancelMibChangeNotify2"));
    if (!m_cancel) return false;

    const auto notifyRoute = reinterpret_cast<decltype(&NotifyRouteChange2)>(
        GetProcAddress(module, "NotifyRouteChange2"));
    const auto notifyInterface = reinterpret_cast<decltype(&NotifyIpInterfaceChange)>(
        GetProcAddress(module, "NotifyIpInterfaceChange"));
    if (notifyRoute && notifyRoute(AF_INET,
        [](PVOID data, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
            const auto& context = *static_cast<const Context*>(data);
            ::PostMessage(context.owner, RouteChanged, context.generation, 0);
        }, &m_context, FALSE, &m_route) != NO_ERROR)
        m_route = NULL;
    if (notifyInterface && notifyInterface(AF_UNSPEC,
        [](PVOID data, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
            const auto& context = *static_cast<const Context*>(data);
            ::PostMessage(context.owner, RouteChanged, context.generation, 0);
        }, &m_context, FALSE, &m_interface) != NO_ERROR)
        m_interface = NULL;
    return m_route || m_interface;
}

void Watcher::Stop()
{
    if (m_route) m_cancel(m_route);
    if (m_interface) m_cancel(m_interface);
    m_route = m_interface = NULL;
    m_owner = NULL;
}
}
