#pragma once

#include "..\\ProxyLaneHook\\structinfo.h"

namespace TimezoneCatalog
{
	// Load one Windows time-zone registry key into the fixed IPC payload.
	// The payload is disabled when the key is missing or malformed.
	BOOL Load(LPCTSTR keyName, ProxyTimezonePayload& payload);
	BOOL LoadIana(LPCSTR ianaName, ProxyTimezonePayload& payload, CString& windowsKey);
	CString GetRepresentativeIana(LPCTSTR keyName);
	BOOL GetDisplay(LPCTSTR keyName, CString& display);
	BOOL LoadSystem(ProxyTimezonePayload& payload);
}
