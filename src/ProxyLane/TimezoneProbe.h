#pragma once

#include <afxwin.h>
#include "..\\ProxyLaneHook\\structinfo.h"
#include <vector>

namespace TimezoneProbe
{
	struct Result
	{
		ProxyTimezonePayload zone = {};
		CString iana;
		DWORD language = PROXY_LANGUAGE_SYSTEM;
	};
	Result QueryViaProxy(const ProxyInfo& proxy, const std::vector<ProxyInfo>* chain,
		bool wantZone, bool wantLanguage);
}
