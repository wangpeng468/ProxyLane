#include "stdafx.h"
#include "ProxySettings.h"

CProxySettings::CProxySettings(void)
{
}

CProxySettings::~CProxySettings(void)
{
}

BOOL CProxySettings::GetProxyInfo(const LPPRCClient pPRCC, LPProxyInfo lpPI)
{
	IProxySettings *p = IProxySettings::m_pNext;
	while(p)
	{
		if(p->GetProxyInfo(pPRCC, lpPI))
			return TRUE;
		p = p->m_pNext;
	}

	return FALSE;
}

INT CProxySettings::GetProxyChain(const LPPRCClient pPRCC, LPProxyInfo lpHops, INT nCapacity)
{
	IProxySettings *p = IProxySettings::m_pNext;
	while(p)
	{
		const INT hops = p->GetProxyChain(pPRCC, lpHops, nCapacity);
		if(hops)
			return hops;
		p = p->m_pNext;
	}

	return 0;
}

BOOL CProxySettings::GetTcpProxyRoute(const LPPRCClient client, LPProxyInfo proxy, LPProxySettingsInfo settings,
	LPProxyInfo chain, INT capacity, INT* count)
{
	for (auto provider = m_pNext; provider; provider = provider->m_pNext)
		if (provider->GetTcpProxyRoute(client, proxy, settings, chain, capacity, count))
			return TRUE;
	return FALSE;
}

BOOL CProxySettings::GetProxyTimezoneInfo(LPProxyTimezonePayload payload)
{
	if (!payload)
		return FALSE;
	IProxySettings *p = IProxySettings::m_pNext;
	while (p)
	{
		if (p->GetProxyTimezoneInfo(payload))
			return TRUE;
		p = p->m_pNext;
	}
	return FALSE;
}

DWORD CProxySettings::GetProxyLanguage()
{
	for (auto provider = m_pNext; provider; provider = provider->m_pNext)
	{
		const DWORD language = provider->GetProxyLanguage();
		if (language != PROXY_LANGUAGE_SYSTEM) return language;
	}
	return PROXY_LANGUAGE_SYSTEM;
}

BOOL CProxySettings::GetProxySettings(LPProxySettingsInfo lpPSI)
{
	IProxySettings *p = IProxySettings::m_pNext;
	while(p)
	{
		if(p->GetProxySettings(lpPSI))
			return TRUE;
		p = p->m_pNext;
	}

	return FALSE;
}

BOOL CProxySettings::GetProcessProfile(DWORD pid, ULONGLONG created, LPProxySettingsInfo settings,
	LPProxyTimezonePayload timezone, DWORD* language)
{
	for (auto provider = m_pNext; provider; provider = provider->m_pNext)
		if (provider->GetProcessProfile(pid, created, settings, timezone, language)) return TRUE;
	return FALSE;
}

BOOL CProxySettings::IsSystemProxyIsolationEnabled()
{
	for (IProxySettings* p = m_pNext; p; p = p->m_pNext)
		if (p->IsSystemProxyIsolationEnabled()) return TRUE;
	return FALSE;
}
