#include <assert.h>
#include <iostream>

#include "ProxyTransportPolicy.h"
#include "ProxyOptionPreset.h"

int main()
{
	assert(!ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_NOPROXY));
	assert(!ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_SOCKS4));
	assert(!ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_SOCKS4A));
	assert(ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_SOCKS5));
	assert(ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_HTTP10));
	assert(ProxyTransportPolicy::SupportsGoncTlsPsk(PROXYTYPE_HTTP11));

	assert(ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_SOCKS5));
	assert(ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_NOPROXY));
	assert(!ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_SOCKS4));
	assert(!ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_SOCKS4A));
	assert(!ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_HTTP10));
	assert(!ProxyTransportPolicy::SupportsUdpProxy(PROXYTYPE_HTTP11));

	ProxyInfo profile = {};
	profile.strProxyType = TEXT("HTTP11");
	profile.reserved = PROXY_TRANSPORT_GONC_TLS_PSK;
	profile.strTransportPsk = TEXT("test-psk");
	assert(ProxyTransportPolicy::UsesGoncTlsPsk(&profile));
	profile.strProxyType = TEXT("HTTP");
	assert(profile.GetProxyType() == PROXYTYPE_HTTP11);
	assert(ProxyTransportPolicy::UsesGoncTlsPsk(&profile));
	assert(!ProxyTransportPolicy::SupportsUdpProxy(profile.GetProxyType()));
	ProxyInfo direct = profile;
	ProxyTransportPolicy::UseDirectConnection(direct);
	assert(direct.GetProxyType() == PROXYTYPE_NOPROXY);
	assert(direct.reserved == PROXY_TRANSPORT_PLAIN);
	for (size_t i = 0; i < sizeof(direct.strTransportPsk.szbuf); ++i)
		assert(direct.strTransportPsk.szbuf[i] == 0);
	assert(profile.reserved == PROXY_TRANSPORT_GONC_TLS_PSK);
	assert(strcmp(profile.strTransportPsk.szbuf, "test-psk") == 0);
	assert(ProxyTransportPolicy::UsesGoncTlsPsk(&profile));
	// A legacy/custom settings provider may leave TLS metadata on a direct route.
	direct.reserved = PROXY_TRANSPORT_GONC_TLS_PSK;
	assert(!ProxyTransportPolicy::UsesGoncTlsPsk(&direct));
	assert(!ProxyTransportPolicy::UsesGoncTlsPsk(NULL));
	profile.reserved = PROXY_TRANSPORT_PLAIN;
	assert(!ProxyTransportPolicy::UsesGoncTlsPsk(&profile));

	// Anti-WebRTC-leak option presets by protocol kind.
	using namespace ProxyOptionPreset;
	assert(ClassifyProtocol(true, true, true, PROXYTYPE_SOCKS5) == ProtocolKind::Chain);
	assert(ClassifyProtocol(false, true, false, PROXYTYPE_SOCKS5) == ProtocolKind::Vmess);
	assert(ClassifyProtocol(false, false, true, PROXYTYPE_SOCKS5) == ProtocolKind::Subscription);
	assert(ClassifyProtocol(false, false, false, PROXYTYPE_SOCKS5) == ProtocolKind::Socks5);
	assert(ClassifyProtocol(false, false, false, PROXYTYPE_HTTP11) == ProtocolKind::Http);
	assert(ClassifyProtocol(false, false, false, PROXYTYPE_SSH) == ProtocolKind::Ssh);
	assert(ClassifyProtocol(false, false, false, PROXYTYPE_NOPROXY) == ProtocolKind::Direct);

	for (ProtocolKind k : { ProtocolKind::Socks5, ProtocolKind::Vmess, ProtocolKind::Subscription })
	{
		const RecommendedOptions rec = ComputeRecommended(k, PSI_DNSOPT_LOCAL);
		assert(rec.hookTcp && rec.hookUdp && !rec.blockUdp && rec.blockIpv6 && rec.blockPing && rec.hookChildProcess);
		assert(rec.dnsOpt == PSI_DNSOPT_REMOTE && rec.redirectPrivateDns);
		const RecommendedOptions dohRec = ComputeRecommended(k, PSI_DNSOPT_DOH);
		assert(dohRec.dnsOpt == PSI_DNSOPT_DOH && !dohRec.redirectPrivateDns);
	}
	for (ProtocolKind k : { ProtocolKind::Http, ProtocolKind::Ssh, ProtocolKind::Chain })
	{
		const RecommendedOptions rec = ComputeRecommended(k, PSI_DNSOPT_LOCAL);
		assert(rec.hookTcp && !rec.hookUdp && rec.blockUdp && rec.blockIpv6 && rec.blockPing && rec.hookChildProcess);
		assert(rec.dnsOpt == PSI_DNSOPT_REMOTE && rec.redirectPrivateDns);
	}
	const RecommendedOptions directRec = ComputeRecommended(ProtocolKind::Direct, PSI_DNSOPT_REMOTE);
	assert(directRec.hookTcp && !directRec.hookUdp && !directRec.blockUdp && !directRec.blockIpv6 && !directRec.blockPing);
	assert(directRec.dnsOpt == PSI_DNSOPT_LOCAL && !directRec.redirectPrivateDns);

	std::cout << "Proxy transport policy tests passed" << std::endl;
	return 0;
}
