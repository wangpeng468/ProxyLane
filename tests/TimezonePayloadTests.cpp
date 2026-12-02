#include <cassert>
#include <cstring>
#include <iostream>
#include "structinfo.h"

int TimezonePayloadTestsMain()
{
	static_assert(sizeof(ProxyTimezonePayload) == 441, "timezone payload ABI");
	static_assert(offsetof(ProxyTimezonePayload, timeZoneKeyName) == 184, "timezone key offset");
	ProxyTimezonePayload payload = {};
	payload.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
	payload.size = sizeof(payload);
	payload.enabled = 1;
	wcscpy_s(payload.timeZoneKeyName, L"Tokyo Standard Time");
	assert(payload.version == 1);
	assert(payload.size == sizeof(payload));
	assert(std::wcslen(payload.timeZoneKeyName) > 0);
	assert(PRCPD_GET_TIMEZONE_INFO == 20);
	assert(IsValidTimezonePayload(payload));
	auto malformed = payload;
	malformed.version++;
	assert(!IsValidTimezonePayload(malformed));
	malformed = payload;
	malformed.size--;
	assert(!IsValidTimezonePayload(malformed));
	malformed = payload;
	wmemset(malformed.timeZoneKeyName, L'A', _countof(malformed.timeZoneKeyName));
	assert(!IsValidTimezonePayload(malformed));
	malformed = payload;
	malformed.bias = 1441;
	assert(!IsValidTimezonePayload(malformed));
	malformed = payload;
	malformed.standardDate.wMonth = 13;
	assert(!IsValidTimezonePayload(malformed));
	std::cout << "Timezone payload ABI tests passed" << std::endl;
	return 0;
}
