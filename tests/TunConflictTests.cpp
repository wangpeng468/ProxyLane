#ifdef NDEBUG
#undef NDEBUG
#endif
#include "TunConflictPolicy.h"
#include <cassert>
#include <iostream>

int TunConflictTestsMain()
{
    using namespace TunConflict;
    std::vector<Adapter> adapters = {
        {1, true, false, false, L"Ethernet", L""},
        {2, true, false, false, L"vEthernet (WSL)", L"Hyper-V"},
        {3, true, false, false, L"VMware Network Adapter VMnet8", L""},
        {4, false, false, false, L"Wintun", L""},
        {5, true, false, false, L"Mihomo", L""},
        {6, true, true, true, L"Loopback", L""}
    };
    std::vector<Route> routes = {{1, 0, 0, 10}, {2, 0, 0, 20}, {3, 0, 0, 30},
        {4, 0, 0, 5}, {5, 0, 0, 80}, {6, 0xc6120000, 0xfffe0000, 1}};
    assert(!Find(adapters, routes));
    routes[4].metric = 9; // The disconnected interface cannot outrank the live TUN.
    assert(Find(adapters, routes)->index == 5);
    assert(FindDefaultOutbound(adapters, routes)->index == 1);
    adapters[0].online = false;
    assert(FindDefaultOutbound(adapters, routes)->index == 2);
    adapters[1].tunnel = true;
    assert(FindDefaultOutbound(adapters, routes)->index == 3);
    adapters[2].fakeAddress = true;
    assert(!FindDefaultOutbound(adapters, routes));
    adapters[0].online = true;
    adapters[1].tunnel = false;
    adapters[2].fakeAddress = false;
    routes[4].metric = 80;
    routes.push_back({5, 0, 0x80000000, 100});
    assert(!Find(adapters, routes));
    routes.push_back({2, 0x80000000, 0x80000000, 100});
    assert(!Find(adapters, routes));
    routes.push_back({5, 0x80000000, 0x80000000, 100});
    assert(Find(adapters, routes)->index == 5);
    routes.resize(6);

    adapters[4].name = L"Custom adapter";
    routes.push_back({5, 0xc6120000, 0xfffe0000, 12});
    assert(!Find(adapters, routes));
    adapters[4].fakeAddress = true;
    assert(Find(adapters, routes)->index == 5);
    adapters[4].online = false;
    assert(!Find(adapters, routes));
    assert(FakeIp(0xc6120000) && FakeIp(0xc613ffff) && !FakeIp(0xc6140000));
    assert(HasTunName(L"SiNg-BoX") && HasTunName(L"META Tunnel") && !HasTunName(L"Metaverse"));

    assert(Observe(false, L"", true, L"A") == Action::None);
    assert(Observe(true, L"", false, L"A") == Action::None);
    assert(Observe(true, L"A", false, L"") == Action::None);
    assert(Observe(true, L"", true, L"") == Action::None);
    assert(Observe(true, L"", true, L"A") == Action::Pause);
    assert(Observe(true, L"A", true, L"A") == Action::None);
    assert(Observe(true, L"A", true, L"B") == Action::Pause);
    assert(Observe(true, L"A", true, L"") == Action::Recover);
    std::cout << "Third-party TUN adapter, routing and lifecycle policy tests passed\n";
    return 0;
}
