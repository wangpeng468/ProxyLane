#pragma once

#include "DetourHooks.h"

#ifndef MUI_LANGUAGE_ID
#define MUI_LANGUAGE_ID 0x4
#endif
#ifndef MUI_LANGUAGE_NAME
#define MUI_LANGUAGE_NAME 0x8
#endif

namespace LanguageOverrideHooks {
namespace {

using DefaultLanguage = LANGID (WINAPI*)();
using LanguageList = BOOL (WINAPI*)(DWORD, PULONG, PWSTR, PULONG);
using SetLanguageList = BOOL (WINAPI*)(DWORD, PCWSTR, PULONG);

DefaultLanguage originalUserDefault;
DefaultLanguage originalSystemDefault;
LanguageList originalUserList;
LanguageList originalSystemList;
LanguageList getProcessList;
SetLanguageList setProcessList;
volatile LONG activeLanguage;
bool installed;
WCHAR previousList[5 * 85 + 1];

DWORD Current()
{
	return InterlockedCompareExchange(&activeLanguage, 0, 0);
}

LANGID WINAPI UserDefault()
{
	const DWORD language = Current();
	if (!language) return originalUserDefault();
	return language == PROXY_LANGUAGE_CHINESE ? 0x0804 : 0x0409;
}

LANGID WINAPI SystemDefault()
{
	const DWORD language = Current();
	if (!language) return originalSystemDefault();
	return language == PROXY_LANGUAGE_CHINESE ? 0x0804 : 0x0409;
}

BOOL ReadList(LanguageList original, DWORD flags, PULONG count, PWSTR text, PULONG length)
{
	const DWORD language = Current();
	if (!language || (flags != 0 && flags != MUI_LANGUAGE_NAME && flags != MUI_LANGUAGE_ID) ||
		!count || !length || (!text && *length))
		return original(flags, count, text, length);

	const LPCWSTR value = flags == MUI_LANGUAGE_ID ?
		(language == PROXY_LANGUAGE_CHINESE ? L"0804\0" : L"0409\0") :
		(language == PROXY_LANGUAGE_CHINESE ? L"zh-CN\0" : L"en-US\0");
	const ULONG required = flags == MUI_LANGUAGE_ID ? 6 : 7;
	if (text && *length < required)
	{
		*length = required;
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	if (text) memcpy(text, value, required * sizeof(WCHAR));
	*length = required;
	*count = 1;
	return TRUE;
}

BOOL WINAPI UserList(DWORD flags, PULONG count, PWSTR text, PULONG length)
{
	return ReadList(originalUserList, flags, count, text, length);
}

BOOL WINAPI SystemList(DWORD flags, PULONG count, PWSTR text, PULONG length)
{
	return ReadList(originalSystemList, flags, count, text, length);
}

const DetourHookBinding bindings[] = {
	{reinterpret_cast<PVOID*>(&originalUserDefault), reinterpret_cast<PVOID>(UserDefault)},
	{reinterpret_cast<PVOID*>(&originalSystemDefault), reinterpret_cast<PVOID>(SystemDefault)},
	{reinterpret_cast<PVOID*>(&originalUserList), reinterpret_cast<PVOID>(UserList)},
	{reinterpret_cast<PVOID*>(&originalSystemList), reinterpret_cast<PVOID>(SystemList)}
};

void Start(DWORD language)
{
	if (language == PROXY_LANGUAGE_SYSTEM || installed) return;
	HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
	originalUserDefault = reinterpret_cast<DefaultLanguage>(GetProcAddress(kernel, "GetUserDefaultUILanguage"));
	originalSystemDefault = reinterpret_cast<DefaultLanguage>(GetProcAddress(kernel, "GetSystemDefaultUILanguage"));
	originalUserList = reinterpret_cast<LanguageList>(GetProcAddress(kernel, "GetUserPreferredUILanguages"));
	originalSystemList = reinterpret_cast<LanguageList>(GetProcAddress(kernel, "GetSystemPreferredUILanguages"));
	getProcessList = reinterpret_cast<LanguageList>(GetProcAddress(kernel, "GetProcessPreferredUILanguages"));
	setProcessList = reinterpret_cast<SetLanguageList>(GetProcAddress(kernel, "SetProcessPreferredUILanguages"));
	if (!originalUserDefault || !originalSystemDefault || !originalUserList || !originalSystemList ||
		!getProcessList || !setProcessList) return;

	ULONG count = 0, length = _countof(previousList);
	if (!getProcessList(MUI_LANGUAGE_NAME, &count, previousList, &length)) return;
	if (InstallDetourHooks(bindings, _countof(bindings)) != NO_ERROR) return;
	installed = true;
	count = 0;
	const LPCWSTR requested = language == PROXY_LANGUAGE_CHINESE ? L"zh-CN\0" : L"en-US\0";
	if (setProcessList(MUI_LANGUAGE_NAME, requested, &count) && count == 1)
	{
		InterlockedExchange(&activeLanguage, language);
		return;
	}
	setProcessList(MUI_LANGUAGE_NAME, previousList[0] ? previousList : NULL, NULL);
	installed = RemoveDetourHooks(bindings, _countof(bindings)) != NO_ERROR;
}

BOOL Stop()
{
	if (!installed) return TRUE;
	if (RemoveDetourHooks(bindings, _countof(bindings)) != NO_ERROR) return FALSE;
	installed = false;
	const LONG language = InterlockedExchange(&activeLanguage, 0);
	if (language)
	{
		ULONG count = 0, length = 7;
		WCHAR current[7];
		const LPCWSTR requested = language == PROXY_LANGUAGE_CHINESE ? L"zh-CN" : L"en-US";
		if (getProcessList(MUI_LANGUAGE_NAME, &count, current, &length) &&
			count == 1 && wcscmp(current, requested) == 0)
			setProcessList(MUI_LANGUAGE_NAME, previousList[0] ? previousList : NULL, NULL);
	}
	return TRUE;
}

}
}
