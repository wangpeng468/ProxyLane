#pragma once

#include "../ProxyLaneHook/structinfo.h"

namespace ProxyOptionPreset
{

enum class ProtocolKind
{
    Direct = 0,
    Socks5,
    Vmess,
    Subscription,
    Http,
    Ssh,
    Chain
};

struct RecommendedOptions
{
    bool hookTcp = true;
    bool hookUdp = false;
    bool blockUdp = false;
    bool blockIpv6 = false;
    bool blockPing = false;
    bool hookChildProcess = true;
    int dnsOpt = PSI_DNSOPT_REMOTE;
    bool redirectPrivateDns = false;
};

inline ProtocolKind ClassifyProtocol(
    bool isChain,
    bool isVmess,
    bool isSubscription,
    int proxyType)
{
    if (isChain)
        return ProtocolKind::Chain;
    if (isVmess)
        return ProtocolKind::Vmess;
    if (isSubscription)
        return ProtocolKind::Subscription;
    if (proxyType == PROXYTYPE_SOCKS5)
        return ProtocolKind::Socks5;
    if (proxyType == PROXYTYPE_HTTP10 || proxyType == PROXYTYPE_HTTP11)
        return ProtocolKind::Http;
    if (proxyType == PROXYTYPE_SSH)
        return ProtocolKind::Ssh;
    return ProtocolKind::Direct;
}

inline RecommendedOptions ComputeRecommended(ProtocolKind kind, int currentDnsOpt)
{
    RecommendedOptions opts;
    opts.hookTcp = true;
    opts.hookChildProcess = true;

    if (kind == ProtocolKind::Direct)
    {
        opts.hookUdp = false;
        opts.blockUdp = false;
        opts.blockIpv6 = false;
        opts.blockPing = false;
        opts.dnsOpt = PSI_DNSOPT_LOCAL;
        opts.redirectPrivateDns = false;
        return opts;
    }

    // Only SOCKS5 and local core-backed modes (VMess / Subscription) forward UDP.
    // Non-UDP protocols (HTTP / SSH / Chain) must block UDP to prevent STUN WebRTC leaks.
    const bool supportsUdp =
        kind == ProtocolKind::Socks5 ||
        kind == ProtocolKind::Vmess ||
        kind == ProtocolKind::Subscription;

    opts.hookUdp = supportsUdp;
    opts.blockUdp = !supportsUdp;
    opts.blockIpv6 = true;
    opts.blockPing = true;
    opts.dnsOpt = (currentDnsOpt == PSI_DNSOPT_DOH) ? PSI_DNSOPT_DOH : PSI_DNSOPT_REMOTE;
    opts.redirectPrivateDns = (opts.dnsOpt == PSI_DNSOPT_REMOTE);
    return opts;
}

} // namespace ProxyOptionPreset
