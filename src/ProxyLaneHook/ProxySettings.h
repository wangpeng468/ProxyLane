#pragma once

#include "ProxyModule.h"

class CProxySettings
	: public IProxySettings
{
public:
	CProxySettings(void);
	~CProxySettings(void);


	BOOL GetProxyInfo(const LPPRCClient pPRCC, LPProxyInfo lpPI);
	BOOL GetTcpProxyRoute(const LPPRCClient client, LPProxyInfo proxy, LPProxySettingsInfo settings,
		LPProxyInfo chain, INT capacity, INT* count) override;
	BOOL GetProxySettings(LPProxySettingsInfo lpPSI);
	BOOL GetProcessProfile(DWORD pid, ULONGLONG created, LPProxySettingsInfo settings,
		LPProxyTimezonePayload timezone, DWORD* language) override;
	INT GetProxyChain(const LPPRCClient pPRCC, LPProxyInfo lpHops, INT nCapacity);
	BOOL GetProxyTimezoneInfo(LPProxyTimezonePayload payload);
	DWORD GetProxyLanguage() override;
	BOOL IsSystemProxyIsolationEnabled() override;

};
