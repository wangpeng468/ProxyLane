#include "stdafx.h"
#include "ProxyLane.h"
#include "ProxyProfileStore.h"
#include "ProfileIniSection.h"
#include "RecentApplications.h"
#include "ConfigStorage.h"
#include "SshProfile.h"
#include "SshKeyStore.h"
#include "vmess\CoreCrypto.h"
#include "vmess\VmessUiHelpers.h"
#include "../../third_party/nlohmann/json.hpp"
#include <algorithm>
#include <set>

namespace
{
	const wchar_t kChainGroupPrefix[] = L"chain_group_";

	bool ValidChainGroup(const CString& id)
	{
		return id.IsEmpty() || Vmess::IsValidSubscriptionId(VmessUi::ToUtf8(id));
	}

	CString EncodeChainRoute(const nlohmann::json& route)
	{
		const std::string bytes = route.dump();
		return VmessUi::FromUtf8(Vmess::EncodeBase64Standard(
			reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()));
	}
}

CProxyProfileStore::CProxyProfileStore(CIniFile& ini)
	: m_ini(ini)
{
}

CString CProxyProfileStore::EncodeFilter(const CString& multiLine)
{
	CString value = multiLine;
	value.Replace(_T("\r\n"), _T("\n"));
	value.Replace(_T("\r"), _T("\n"));
	value.Replace(_T("|"), _T("\\|"));
	value.Replace(_T("\n"), _T("|"));
	return value;
}

CString CProxyProfileStore::DecodeFilter(const CString& packed)
{
	CString value;
	for (int i = 0; i < packed.GetLength(); ++i)
	{
		TCHAR ch = packed[i];
		if (ch == _T('\\') && i + 1 < packed.GetLength() && packed[i + 1] == _T('|'))
		{
			value += _T('|');
			++i;
		}
		else if (ch == _T('|'))
		{
			value += _T("\r\n");
		}
		else
		{
			value += ch;
		}
	}
	return value;
}

BOOL CProxyProfileStore::Load(CfgProxyItem& item) const
{
	if (!ProfileIniSection::IsValidName(item.strName)) return FALSE;
	const CString section = ProfileIniSection::FromName(item.strName);
	item.bHookChildProcess = !!m_ini.GetDWORD(section, _T("HookChildProcess"), TRUE);
	item.bHookTCP = !!m_ini.GetDWORD(section, _T("HookTCP"), TRUE);
	item.bHookUDP = !!m_ini.GetDWORD(section, _T("HookUDP"), TRUE);
	item.bBlockUDP = !!m_ini.GetDWORD(section, _T("BlockUDP"), FALSE);
	item.bBlockIPv6 = !!m_ini.GetDWORD(section, _T("BlockIPv6"), FALSE);
	item.bBlockPing = !!m_ini.GetDWORD(section, _T("BlockPing"), FALSE);
	item.dnsOpt = m_ini.GetDWORD(section, _T("dnsOpt"), PSI_DNSOPT_REMOTE);
    if (item.dnsOpt < PSI_DNSOPT_LOCAL || item.dnsOpt > PSI_DNSOPT_DOH) return FALSE;
    // Older modes may prefill the editor; an incomplete DoH profile must not
    // silently select another resolver or bootstrap address.
    item.strDohUrl = m_ini.GetString(section, L"DohUrl",
        item.dnsOpt == PSI_DNSOPT_DOH ? L"" : L"https://dns.google/dns-query");
    item.strDohBootstrap = m_ini.GetString(section, L"DohBootstrap",
        item.dnsOpt == PSI_DNSOPT_DOH ? L"" : L"8.8.8.8, 8.8.4.4");
    item.pi.dohEnabled = 0; // The active profile, not its chain nodes, chooses DNS.
	item.bRedirectPrivateDNS = !!m_ini.GetDWORD(section,
		_T("RedirectPrivateDNS"), TRUE);
	item.strRedirectDNS = m_ini.GetString(section, _T("RedirectDNS"));
	if (item.strRedirectDNS.IsEmpty())
		item.strRedirectDNS = _T("8.8.8.8");
	item.strChildFilter = DecodeFilter(m_ini.GetString(section, _T("ChildFilter")));
	item.nChildFilterMode = (int)m_ini.GetDWORD(section, _T("ChildFilterMode"), CHILDFILTER_MODE_INCLUDE);
	item.strTargetFilter = DecodeFilter(m_ini.GetString(section, _T("TargetFilter")));
	item.nTargetFilterMode = (int)m_ini.GetDWORD(section, _T("TargetFilterMode"), TARGETFILTER_MODE_BYPASS);
	item.timezoneMode = (int)m_ini.GetDWORD(section, _T("TimezoneMode"), TIMEZONE_MODE_OFF);
	item.manualTimezoneKey = m_ini.GetString(section, _T("ManualTimezoneKey"));
	item.languageOverrideMode = (int)m_ini.GetDWORD(section, _T("LanguageOverrideMode"), 0);
	if (item.languageOverrideMode < 0 || item.languageOverrideMode > 2)
		item.languageOverrideMode = 0;
	item.manualLanguageTag = m_ini.GetString(section, _T("ManualLanguageTag"));
	if (item.manualLanguageTag != L"zh-CN" && item.manualLanguageTag != L"en-US")
		item.manualLanguageTag.Empty();
	if (item.timezoneMode < TIMEZONE_MODE_OFF || item.timezoneMode > TIMEZONE_MODE_MANUAL)
		return FALSE;
	if (item.manualTimezoneKey.GetLength() >= 128)
		return FALSE;

	item.pi.sshAuth = 0;
    item.pi.strSshKeyDigest.szbuf[0] = 0;
    SecureZeroMemory(item.pi.strSshKeyFile.szbuf, sizeof(item.pi.strSshKeyFile.szbuf));
	item.pi.szItemName = _T("myproxy");
	item.pi.strProxyType = m_ini.GetString(section, _T("Type"));
	// Legacy HTTP profiles now use HTTP/1.1 CONNECT; loading does not rewrite the INI.
	const int storedType = item.pi.GetProxyType();
	if (storedType == PROXYTYPE_HTTP10 || storedType == PROXYTYPE_HTTP11) item.pi.strProxyType = L"HTTP";
	item.pi.strProxyHost = m_ini.GetString(section, _T("Host"));
	item.pi.nProxyPort = m_ini.GetInt(section, _T("Port"));
	item.pi.strProxyUser = m_ini.GetString(section, _T("User"));
	item.pi.strProxyPass = m_ini.GetString(section, _T("Pass"));
	CString transport = m_ini.GetString(section, _T("Transport"));
	item.nTransportMode = transport.CompareNoCase(_T("GONC_TLS_PSK")) == 0
		? PROXY_TRANSPORT_GONC_TLS_PSK : PROXY_TRANSPORT_PLAIN;
	item.strTransportPsk = m_ini.GetString(section, storedType == PROXYTYPE_SSH ? L"SshHostKey" : L"PSK");
    if (storedType == PROXYTYPE_SSH) {
        const CString auth = m_ini.GetString(section, L"SshAuth", L"password");
        if (auth != L"password" && auth != L"private_key") return FALSE;
        item.pi.sshAuth = auth == L"private_key" ? 1 : 0;
        if (item.pi.sshAuth) {
            CString reference = m_ini.GetString(section, L"SshKeyFile");
            // Read the previous experimental inline format without dropping it;
            // the next explicit save removes the inline data from the INI.
            if (reference.IsEmpty()) {
                CString packed = m_ini.GetString(section, L"SshPrivateKey"); packed.Replace(L"|", L"\n");
                char legacy[SshPrivateKey::Capacity] = {};
                const bool imported = SshProfile::Encode(packed, legacy) && SshKeyStore::Import(legacy, reference);
                SecureZeroMemory(legacy, sizeof(legacy));
                if (!imported) return FALSE;
            }
            if (!SshKeyStore::ValidReference(reference) || !SshProfile::Encode(SshKeyStore::Path(reference), item.pi.strSshKeyFile.szbuf)) return FALSE;
        }
        if (item.nTransportMode != PROXY_TRANSPORT_PLAIN || m_ini.GetString(section, L"User").IsEmpty()) return FALSE;
        if (!SshProfile::Encode(m_ini.GetString(section, L"User"), item.pi.strProxyUser.szbuf) ||
            !SshProfile::Encode(m_ini.GetString(section, item.pi.sshAuth ? L"SshKeyPassphrase" : L"Pass"), item.pi.strProxyPass.szbuf) ||
            !SshProfile::ValidFingerprint(item.strTransportPsk)) return FALSE;
        item.bHookUDP = FALSE;
    }

	// Type=CHAIN marks a chain profile. Older versions do not know the type and
	// skip the profile instead of running it as something else.
	const CString storedProtocol(item.pi.strProxyType);
	const bool managedChain = storedProtocol.CompareNoCase(L"MIHOMO_CHAIN") == 0;
	item.bChain = managedChain || storedProtocol.CompareNoCase(L"CHAIN") == 0;
	item.bVmess = ((CString)item.pi.strProxyType).CompareNoCase(_T("VMESS")) == 0;
	item.bSubscription = ((CString)item.pi.strProxyType).CompareNoCase(_T("SUBSCRIPTION")) == 0;
	item.vmess = Vmess::VmessNode();
	item.subscription = Vmess::SubscriptionConfig();
	item.chainHops.clear();
	item.chainNodes.clear();
	item.chainGroup.Empty();
	if (item.bSubscription)
	{
		const CString encrypted = m_ini.GetString(section, _T("SubscriptionData"));
		std::string plainJson;
		if (encrypted.IsEmpty() ||
			!Vmess::DpapiUnprotectBase64(VmessUi::ToUtf8(encrypted), plainJson) ||
			!Vmess::DeserializeSubscriptionJson(plainJson, item.subscription) ||
			!Vmess::IsValidSubscriptionId(item.subscription.id))
		{
			if (!plainJson.empty())
				SecureZeroMemory(&plainJson[0], plainJson.size());
			return FALSE;
		}
		if (!plainJson.empty())
			SecureZeroMemory(&plainJson[0], plainJson.size());
		ZeroMemory(&item.pi, sizeof(item.pi));
		item.pi.szItemName = _T("myproxy");
		item.pi.strProxyType = _T("SUBSCRIPTION");
		item.nTransportMode = PROXY_TRANSPORT_PLAIN;
		item.strTransportPsk.Empty();
		return TRUE;
	}
	if (item.bVmess)
	{
		const CString encrypted = m_ini.GetString(section, _T("VmessData"));
		std::string plainJson;
		Vmess::ValidationError err;
		if (encrypted.IsEmpty() ||
			!Vmess::DpapiUnprotectBase64(VmessUi::ToUtf8(encrypted), plainJson) ||
			!Vmess::DeserializeNodeJson(plainJson, item.vmess) ||
			!Vmess::ValidateNode(item.vmess, err))
		{
			if (!plainJson.empty())
				SecureZeroMemory(&plainJson[0], plainJson.size());
			return FALSE;
		}
		if (!plainJson.empty())
			SecureZeroMemory(&plainJson[0], plainJson.size());
		// Host-side display summary only; never passed directly to Hook DLL as VMESS.
		ZeroMemory(&item.pi, sizeof(item.pi));
		item.pi.szItemName = _T("myproxy");
		item.pi.strProxyType = _T("VMESS");
		item.pi.strProxyHost = VmessUi::FromUtf8(item.vmess.address);
		item.pi.nProxyPort = item.vmess.port;
		item.nTransportMode = PROXY_TRANSPORT_PLAIN;
		item.strTransportPsk.Empty();
		return TRUE;
	}
	if (item.bChain)
	{
		item.chainGroup = m_ini.GetString(section, L"ChainGroup");
		if (!ValidChainGroup(item.chainGroup))
			return FALSE;
		if (managedChain)
		{
			using nlohmann::json;
			std::string bytes;
			if (!Vmess::DecodeBase64Flexible(VmessUi::ToUtf8(m_ini.GetString(section, L"ChainRouteV1")), bytes))
				return FALSE;
			const json route = json::parse(bytes, nullptr, false);
			if (!route.is_array()) return FALSE;
			for (const auto& hop : route)
			{
				if (!hop.is_array() || hop.size() != 2 || !hop[0].is_string() || !hop[1].is_string())
					return FALSE;
				item.chainHops.push_back(VmessUi::FromUtf8(hop[0].get<std::string>()));
				item.chainNodes.push_back(VmessUi::FromUtf8(hop[1].get<std::string>()));
				if (!ProfileIniSection::IsValidName(item.chainHops.back())) return FALSE;
			}
		}
		else for (int i = 1; ; ++i)
		{
			CString key;
			key.Format(_T("Hop%d"), i);
			const CString hop = m_ini.GetString(section, key);
			if (hop.IsEmpty())
				break;
			item.chainHops.push_back(ProfileIniSection::FromReference(hop));
		}
		// A chain has no server of its own.
		ZeroMemory(&item.pi, sizeof(item.pi));
		item.pi.szItemName = _T("myproxy");
		item.pi.strProxyType = _T("NOPROXY");
		item.nTransportMode = PROXY_TRANSPORT_PLAIN;
		item.strTransportPsk.Empty();
		return TRUE;
	}

	const CString proxyType = (CString)item.pi.strProxyType;
	if (proxyType.CompareNoCase(_T("NOPROXY")) == 0)
		return TRUE; // Direct profiles have no upstream proxy endpoint.
	const BOOL supportedType = item.pi.GetProxyType() != PROXYTYPE_NOPROXY;

	return supportedType
		&& item.pi.nProxyPort != 0
		&& item.pi.strProxyHost.szbuf[0] != 0
		&& item.pi.strProxyType.szbuf[0] != 0;
}

int CProxyProfileStore::LoadAll(std::list<CfgProxyItem>& items, CString& lastSelectedName) const
{
	lastSelectedName = ProfileIniSection::FromReference(m_ini.GetString(L"options", L"lastselected"));
	std::vector<CString> names;
	if (!ListNames(names))
		return -1;

	for (const CString& name : names)
	{
		CfgProxyItem item;
		item.strName = name;
		if (Load(item))
			items.push_back(item);
	}

	return (int)items.size();
}

BOOL CProxyProfileStore::ListNames(std::vector<CString>& names) const
{
	std::list<CString> sections;
	if (m_ini.GetSectionList(sections) < 0)
		return FALSE;
	std::vector<CString> loaded;
	// Older saves can leave multiple sections with the same readable name.
	std::set<CString, CIniFile::KeyLess> seen;
	for (const CString& section : sections)
	{
		const CString name = ProfileIniSection::ToName(section);
		if (!name.IsEmpty() && seen.insert(name).second)
			loaded.push_back(name);
	}
	names.swap(loaded);
	return TRUE;
}


namespace
{
	bool WriteConnection(CIniFile& ini, const CString& section, CfgProxyItem& item)
	{
		const int proxyType = item.pi.GetProxyType();
		const CString type = (proxyType == PROXYTYPE_HTTP10 || proxyType == PROXYTYPE_HTTP11)
			? CString(L"HTTP") : (CString)item.pi.strProxyType;
		if (!ini.SetString(section, _T("Type"), type)) return false;
		if (!ini.SetString(section, _T("Host"), (CString)item.pi.strProxyHost)) return false;
		if (!ini.SetInt(section, _T("Port"), item.pi.nProxyPort)) return false;
		if (!ini.SetString(section, _T("User"), (proxyType == PROXYTYPE_SSH ? SshProfile::Decode(item.pi.strProxyUser.szbuf) : (CString)item.pi.strProxyUser))) return false;
		const bool keyAuth = proxyType == PROXYTYPE_SSH && item.pi.sshAuth == 1;
        if (!ini.SetString(section, L"Pass", keyAuth ? CString() : (proxyType == PROXYTYPE_SSH ? SshProfile::Decode(item.pi.strProxyPass.szbuf) : (CString)item.pi.strProxyPass))) return false;
        if (proxyType == PROXYTYPE_SSH) {
            if (item.pi.sshAuth > 1 || (keyAuth && SshKeyStore::Reference(item.pi.strSshKeyFile.szbuf).IsEmpty())) return false;
            if (!ini.SetString(section, L"SshAuth", keyAuth ? L"private_key" : L"password")) return false;
        } else if (!ini.DeleteKeyName(section, L"SshAuth")) return false;
        if (keyAuth) {
            if (!ini.SetString(section, L"SshKeyFile", SshKeyStore::Reference(item.pi.strSshKeyFile.szbuf)) ||
                !ini.SetString(section, L"SshKeyPassphrase", SshProfile::Decode(item.pi.strProxyPass.szbuf))) return false;
        } else if (!ini.DeleteKeyName(section, L"SshKeyFile") || !ini.DeleteKeyName(section, L"SshKeyPassphrase")) return false;
        if (!ini.DeleteKeyName(section, L"SshPrivateKey")) return false;
		if (!ini.SetString(section, _T("Transport"), item.nTransportMode ==
			PROXY_TRANSPORT_GONC_TLS_PSK ? _T("GONC_TLS_PSK") : _T("PLAIN"))) return false;
		// Initial secure-transport format intentionally stores the PSK directly
		// in the profile, as selected by the user.
		if (!ini.SetString(section, proxyType == PROXYTYPE_SSH ? L"SshHostKey" : L"PSK", item.strTransportPsk)) return false;
        if (!ini.DeleteKeyName(section, proxyType == PROXYTYPE_SSH ? L"PSK" : L"SshHostKey")) return false;
		return true;
	}
}

BOOL CProxyProfileStore::Save(CfgProxyItem& item, bool createOnly)
{
	if (!ProfileIniSection::IsValidName(item.strName))
	{
		SetLastError(ERROR_INVALID_NAME);
		return FALSE;
	}
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
	CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
	const CString section = ProfileIniSection::FromName(item.strName);
	if (createOnly)
	{
		CIniFile::Section existing;
		if (!ini.ReadSection(section, existing)) return false;
		if (!existing.empty())
		{
			SetLastError(ERROR_ALREADY_EXISTS);
			return false;
		}
	}
	const CString previousGroup = ini.GetString(section, L"ChainGroup");
	bool managedChain = false;
	if (!ini.SetDWORD(section, _T("HookChildProcess"), item.bHookChildProcess)) return false;
	if (!ini.SetDWORD(section, _T("HookTCP"), item.bHookTCP)) return false;
	if (!ini.SetDWORD(section, _T("HookUDP"), item.bHookUDP)) return false;
	if (!ini.SetDWORD(section, _T("BlockUDP"), item.bBlockUDP)) return false;
	if (!ini.SetDWORD(section, _T("BlockIPv6"), item.bBlockIPv6)) return false;
	if (!ini.SetDWORD(section, _T("BlockPing"), item.bBlockPing)) return false;
	if (!ini.DeleteKeyName(section, _T("UDPAddr"))) return false;
	if (!ini.SetDWORD(section, _T("dnsOpt"), item.dnsOpt)) return false;
    if (!ini.SetString(section, L"DohUrl", item.strDohUrl)) return false;
    if (!ini.SetString(section, L"DohBootstrap", item.strDohBootstrap)) return false;
	if (!ini.SetDWORD(section, _T("RedirectPrivateDNS"), item.bRedirectPrivateDNS)) return false;
	if (!ini.SetString(section, _T("RedirectDNS"), item.strRedirectDNS)) return false;
	if (!ini.SetString(section, _T("ChildFilter"), EncodeFilter(item.strChildFilter))) return false;
	if (!ini.SetDWORD(section, _T("ChildFilterMode"), item.nChildFilterMode)) return false;
	if (!ini.SetString(section, _T("TargetFilter"), EncodeFilter(item.strTargetFilter))) return false;
	if (!ini.SetDWORD(section, _T("TargetFilterMode"), item.nTargetFilterMode)) return false;
	if (!ini.SetDWORD(section, _T("TimezoneMode"), item.timezoneMode)) return false;
	if (!ini.SetString(section, _T("ManualTimezoneKey"), item.manualTimezoneKey)) return false;
	if (!ini.SetDWORD(section, _T("LanguageOverrideMode"), item.languageOverrideMode)) return false;
	if (!ini.SetString(section, _T("ManualLanguageTag"), item.manualLanguageTag)) return false;
	if (item.bChain)
	{
		if (!ValidChainGroup(item.chainGroup) || (!item.chainNodes.empty() && item.chainNodes.size() != item.chainHops.size()))
			return false;
		CProxyProfileStore staged(ini);
		for (size_t i = 0; i < item.chainHops.size(); ++i)
		{
			CfgProxyItem hop;
			hop.strName = item.chainHops[i];
			managedChain = managedChain || (!item.chainNodes.empty() && !item.chainNodes[i].IsEmpty()) ||
				(staged.Load(hop) && (hop.bVmess || hop.bSubscription));
		}
		if (!ini.SetString(section, L"Type", managedChain ? L"MIHOMO_CHAIN" : L"CHAIN") ||
			!ini.SetString(section, L"ChainGroup", item.chainGroup))
			return false;
		if (managedChain)
		{
			auto route = nlohmann::json::array();
			for (size_t i = 0; i < item.chainHops.size(); ++i)
				route.push_back({ VmessUi::ToUtf8(item.chainHops[i]),
					item.chainNodes.empty() ? std::string() : VmessUi::ToUtf8(item.chainNodes[i]) });
			if (!ini.SetString(section, L"ChainRouteV1", EncodeChainRoute(route)))
				return false;
		}
		if (ValidChainGroup(previousGroup) && previousGroup != item.chainGroup)
		{
			const CString groupSection = kChainGroupPrefix + previousGroup;
			const CString remembered = ProfileIniSection::FromReference(ini.GetString(groupSection, L"Last"));
			if (remembered.CompareNoCase(item.strName) == 0 && !ini.DeleteKeyName(groupSection, L"Last"))
				return false;
		}
		const LPCTSTR serverKeys[] = { _T("Host"), _T("Port"), _T("User"), _T("Pass"), _T("Transport"), _T("PSK"), L"SshHostKey", L"SshAuth", L"SshPrivateKey", L"SshKeyFile", L"SshKeyPassphrase", L"VmessData", L"SubscriptionData" };
		for (LPCTSTR key : serverKeys)
			if (!ini.DeleteKeyName(section, key)) return false;
	}
	else if (item.bSubscription)
	{
		if (!ini.SetString(section, _T("Type"), _T("SUBSCRIPTION"))) return false;
		if (!Vmess::IsValidSubscriptionId(item.subscription.id))
		{
			if (!Vmess::GenerateRandomHex(16, item.subscription.id))
				return false;
		}
		std::string plainJson = Vmess::SerializeSubscriptionJson(item.subscription);
		std::string protectedB64;
		const bool ok = Vmess::DpapiProtectBase64(plainJson, protectedB64);
		if (!plainJson.empty())
			SecureZeroMemory(&plainJson[0], plainJson.size());
		if (!ok || !ini.SetString(section, _T("SubscriptionData"), VmessUi::FromUtf8(protectedB64)))
			return false;
		const LPCTSTR serverKeys[] = { _T("Host"), _T("Port"), _T("User"), _T("Pass"), _T("Transport"), _T("PSK"), L"SshHostKey", L"SshAuth", L"SshPrivateKey", L"SshKeyFile", L"SshKeyPassphrase", L"VmessData" };
		for (LPCTSTR key : serverKeys)
			if (!ini.DeleteKeyName(section, key)) return false;
	}
	else if (item.bVmess)
	{
		// Persist sensitive VMess fields encrypted via DPAPI (current user scope), never in plaintext.
		if (!ini.SetString(section, _T("Type"), _T("VMESS"))) return false;
		std::string plainJson = Vmess::SerializeNodeJson(item.vmess);
		std::string protectedB64;
		const bool ok = Vmess::DpapiProtectBase64(plainJson, protectedB64);
		if (!plainJson.empty())
			SecureZeroMemory(&plainJson[0], plainJson.size());
		if (!ok || !ini.SetString(section, _T("VmessData"), VmessUi::FromUtf8(protectedB64)))
			return false;
		const LPCTSTR serverKeys[] = { _T("Host"), _T("Port"), _T("User"), _T("Pass"), _T("Transport"), _T("PSK"), L"SshHostKey", L"SshAuth", L"SshPrivateKey", L"SshKeyFile", L"SshKeyPassphrase", L"SubscriptionData" };
		for (LPCTSTR key : serverKeys)
			if (!ini.DeleteKeyName(section, key)) return false;
	}
	else
	{
		if (!ini.DeleteKeyName(section, L"VmessData")) return false;
		if (!ini.DeleteKeyName(section, L"SubscriptionData")) return false;
		if (!WriteConnection(ini, section, item)) return false;
	}
	// Write the hops, then drop the keys a longer chain (or a chain this profile
	// never was) may have left behind.
	if (!managedChain && !ini.DeleteKeyName(section, L"ChainRouteV1")) return false;
	const int hopCount = item.bChain && !managedChain ? (int)item.chainHops.size() : 0;
	for (int i = 1; ; ++i)
	{
		CString key;
		key.Format(_T("Hop%d"), i);
		if (i <= hopCount)
		{
			if (!ini.SetString(section, key, ProfileIniSection::ToReference(item.chainHops[i - 1]))) return false;
		}
		else if (ini.GetString(section, key).IsEmpty())
			break;
		else if (!ini.DeleteKeyName(section, key)) return false;
	}
	return true;
	});
}

BOOL CProxyProfileStore::SaveConnection(CfgProxyItem& item)
{
    if (!ProfileIniSection::IsValidName(item.strName)) { SetLastError(ERROR_INVALID_NAME); return FALSE; }
    if (!IsChainHop(item)) { SetLastError(ERROR_INVALID_DATA); return FALSE; }
    return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
        CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
        CProxyProfileStore current(ini);
        CfgProxyItem existing; existing.strName = item.strName;
        // Do not recreate a deleted profile or overwrite a different profile kind.
        if (!current.Load(existing) || !IsChainHop(existing)) {
            SetLastError(ERROR_NOT_FOUND); return false;
        }
        return WriteConnection(ini, ProfileIniSection::FromName(item.strName), item);
    });
}

BOOL CProxyProfileStore::SaveTimezoneSettings(LPCTSTR name, int timezoneMode, LPCTSTR manualTimezoneKey)
{
	if (!name || !ProfileIniSection::IsValidName(name) ||
		timezoneMode < TIMEZONE_MODE_OFF || timezoneMode > TIMEZONE_MODE_MANUAL ||
		(manualTimezoneKey && _tcslen(manualTimezoneKey) >= 128))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		CProxyProfileStore current(ini);
		CfgProxyItem existing; existing.strName = name;
		if (!current.Load(existing))
		{
			SetLastError(ERROR_NOT_FOUND);
			return false;
		}
		const CString section = ProfileIniSection::FromName(name);
		return ini.SetDWORD(section, _T("TimezoneMode"), static_cast<DWORD>(timezoneMode)) &&
			ini.SetString(section, _T("ManualTimezoneKey"), manualTimezoneKey ? manualTimezoneKey : _T(""));
	});
}

BOOL CProxyProfileStore::SaveLanguageSettings(LPCTSTR name, int mode, const CString& tag)
{
	if (!name || !ProfileIniSection::IsValidName(name) || mode < 0 || mode > 2 ||
		(!tag.IsEmpty() && tag != L"zh-CN" && tag != L"en-US"))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		CProxyProfileStore current(ini);
		CfgProxyItem existing; existing.strName = name;
		if (!current.Load(existing))
		{
			SetLastError(ERROR_NOT_FOUND);
			return false;
		}
		const CString section = ProfileIniSection::FromName(name);
		return ini.SetDWORD(section, _T("LanguageOverrideMode"), mode) &&
			ini.SetString(section, _T("ManualLanguageTag"), tag);
	});
}

BOOL CProxyProfileStore::SaveSubscriptionData(LPCTSTR name, const Vmess::SubscriptionConfig& sub)
{
	if (!name || !ProfileIniSection::IsValidName(name))
	{
		SetLastError(ERROR_INVALID_NAME);
		return FALSE;
	}
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		CProxyProfileStore current(ini);
		CfgProxyItem existing; existing.strName = name;
		if (!current.Load(existing) || !existing.bSubscription)
		{
			SetLastError(ERROR_NOT_FOUND);
			return false;
		}
		Vmess::SubscriptionConfig updated = sub;
		if (!Vmess::IsValidSubscriptionId(updated.id))
			updated.id = existing.subscription.id;
		std::string plainJson = Vmess::SerializeSubscriptionJson(updated);
		std::string protectedB64;
		const bool ok = Vmess::DpapiProtectBase64(plainJson, protectedB64);
		if (!plainJson.empty())
			SecureZeroMemory(&plainJson[0], plainJson.size());
		if (!ok)
			return false;
		return ini.SetString(ProfileIniSection::FromName(name), _T("SubscriptionData"), VmessUi::FromUtf8(protectedB64)) != FALSE;
	});
}

BOOL CProxyProfileStore::Rename(const CString& oldName, const CString& newName)
{
	if (!ProfileIniSection::IsValidName(oldName) || !ProfileIniSection::IsValidName(newName))
	{
		SetLastError(ERROR_INVALID_NAME);
		return FALSE;
	}
	const CString oldSection = ProfileIniSection::FromName(oldName);
	const CString newSection = ProfileIniSection::FromName(newName);
	const CString newReference = ProfileIniSection::ToReference(newName);
	return RecentApplications::UpdateProfileBinding(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		CIniFile::Section values;
		std::list<CString> sections;
		if (!ini.ReadSection(oldSection, values) || ini.GetSectionList(sections) < 0) return false;
		if (values.empty()) { SetLastError(ERROR_NOT_FOUND); return false; }
		if (oldSection.CompareNoCase(newSection) != 0 &&
			std::any_of(sections.begin(), sections.end(), [&](const CString& section) {
				return section.CompareNoCase(newSection) == 0;
			}))
		{
			SetLastError(ERROR_ALREADY_EXISTS);
			return false;
		}
		if (!ini.DeleteSection(oldSection) || !ini.WriteSection(newSection, values)) return false;

		const auto updateReference = [&](const CString& section, LPCTSTR key) {
			const CString saved = ProfileIniSection::FromReference(ini.GetString(section, key));
			return saved.CompareNoCase(oldName) != 0 || ini.SetString(section, key, newReference);
		};
		if (!updateReference(L"options", L"lastselected")) return false;
		const CString groupPrefix(kChainGroupPrefix);
		for (const CString& section : sections)
		{
			if (section.Left(groupPrefix.GetLength()).CompareNoCase(groupPrefix) == 0 &&
				!updateReference(section, L"Last"))
				return false;
			if (!ProfileIniSection::IsProfileSection(section) || section.CompareNoCase(oldSection) == 0)
				continue;
			const CString type = ini.GetString(section, L"Type");
			if (type.CompareNoCase(L"CHAIN") == 0)
			{
				for (int i = 1; ; ++i)
				{
					CString key; key.Format(L"Hop%d", i);
					if (ini.GetString(section, key).IsEmpty()) break;
					if (!updateReference(section, key)) return false;
				}
			}
			else if (type.CompareNoCase(L"MIHOMO_CHAIN") == 0)
			{
				std::string bytes;
				if (!Vmess::DecodeBase64Flexible(VmessUi::ToUtf8(ini.GetString(section, L"ChainRouteV1")), bytes))
					continue;
				auto route = nlohmann::json::parse(bytes, nullptr, false);
				if (!route.is_array()) continue;
				bool changed = false;
				for (auto& hop : route)
					if (hop.is_array() && hop.size() == 2 && hop[0].is_string() &&
						VmessUi::FromUtf8(hop[0].get<std::string>()).CompareNoCase(oldName) == 0)
					{
						hop[0] = VmessUi::ToUtf8(newName);
						changed = true;
					}
				if (changed && !ini.SetString(section, L"ChainRouteV1", EncodeChainRoute(route))) return false;
			}
		}
		return true;
	});
}

BOOL CProxyProfileStore::Delete(LPCTSTR name)
{
	std::string subIdToDelete;
	if (name && name[0])
	{
		CfgProxyItem item;
		item.strName = name;
		if (Load(item) && item.bSubscription && !item.subscription.id.empty())
			subIdToDelete = item.subscription.id;
	}
	const BOOL deleted = RecentApplications::DeleteProfile(name, m_ini.GetIniFileName());
	if (deleted && !subIdToDelete.empty())
	{
		const CString dir = ConfigStorage::Directory(m_ini.GetIniFileName());
		if (!dir.IsEmpty())
			Vmess::DeleteSubscriptionCache(std::wstring(static_cast<LPCWSTR>(dir)), subIdToDelete);
	}
	return deleted;
}

void CProxyProfileStore::SetLastSelected(LPCTSTR name)
{
	m_ini.SetString(L"options", L"lastselected", ProfileIniSection::ToReference(CString(name)));
}

BOOL CProxyProfileStore::IsChainHop(const CfgProxyItem& item)
{
	if (item.bChain || item.bVmess || item.bSubscription)
		return FALSE;
	ProxyInfo pi = item.pi;
	const int type = pi.GetProxyType();
	return (type == PROXYTYPE_SOCKS5 ||
		type == PROXYTYPE_HTTP10 || type == PROXYTYPE_HTTP11 || type == PROXYTYPE_SSH);
}

BOOL CProxyProfileStore::ListChainUsers(LPCTSTR name, std::vector<CString>& users) const
{
	users.clear();
	std::vector<CString> names;
	if (!name || !ListNames(names))
		return FALSE;
	for (const CString& candidate : names)
	{
		CfgProxyItem item;
		item.strName = candidate;
		if (!Load(item) || !item.bChain)
			continue;
		for (const CString& hop : item.chainHops)
		{
			if (hop.CompareNoCase(name) == 0)
			{
				users.push_back(candidate);
				break;
			}
		}
	}
	return TRUE;
}

void CProxyProfileStore::ListChainGroups(std::vector<ChainProfileGroup>& groups) const
{
	groups.clear();
	const auto addGroup = [&](const CString& id) {
		const CString section = kChainGroupPrefix + id;
		ChainProfileGroup group;
		group.id = id;
		group.name = m_ini.GetString(section, L"Name");
		group.last = ProfileIniSection::FromReference(m_ini.GetString(section, L"Last"));
		if (id.IsEmpty() || !group.name.IsEmpty())
			groups.push_back(std::move(group));
	};
	addGroup(CString());
	std::list<CString> sections;
	m_ini.GetSectionList(sections);
	for (const CString& section : sections)
	{
		const int length = _countof(kChainGroupPrefix) - 1;
		if (section.Left(length).CompareNoCase(kChainGroupPrefix) != 0) continue;
		const CString id = section.Mid(length);
		if (!id.IsEmpty() && ValidChainGroup(id)) addGroup(id);
	}
}

BOOL CProxyProfileStore::SaveChainGroup(ChainProfileGroup& group)
{
	if (!ValidChainGroup(group.id) || !ProfileIniSection::IsValidName(group.name))
		return FALSE;
	const CString section = kChainGroupPrefix + group.id;
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		std::vector<ChainProfileGroup> groups;
		CProxyProfileStore(ini).ListChainGroups(groups);
		for (const auto& other : groups)
			if (other.id != group.id && other.name.CompareNoCase(group.name) == 0)
			{
				SetLastError(ERROR_ALREADY_EXISTS);
				return false;
			}
		return ini.SetString(section, L"Name", group.name) != FALSE;
	});
}

BOOL CProxyProfileStore::MoveChainToGroup(const CString& profile, const CString& groupId)
{
	if (!ValidChainGroup(groupId)) return FALSE;
	return ConfigStorage::Update(m_ini.GetIniFileName(), [&](const CString& path) {
		CIniFile ini; ini.SetIniFileName(path); ini.staging = true;
		CProxyProfileStore store(ini);
		CfgProxyItem item{};
		item.strName = profile;
		std::vector<ChainProfileGroup> groups;
		store.ListChainGroups(groups);
		if (!store.Load(item) || !item.bChain || std::none_of(groups.begin(), groups.end(),
			[&](const ChainProfileGroup& group) { return group.id == groupId; })) return false;
		if (item.chainGroup == groupId) return true;
		const CString old = kChainGroupPrefix + item.chainGroup;
		if (ProfileIniSection::FromReference(ini.GetString(old, L"Last")).CompareNoCase(profile) == 0 &&
			!ini.SetString(old, L"Last", L"")) return false;
		return ini.SetString(ProfileIniSection::FromName(profile), L"ChainGroup", groupId) != FALSE;
	});
}

void CProxyProfileStore::RememberChain(LPCTSTR profile)
{
	CfgProxyItem item;
	item.strName = profile;
	if (!Load(item) || !item.bChain) return;
	const CString section = kChainGroupPrefix + item.chainGroup;
	const CString reference = ProfileIniSection::ToReference(item.strName);
	if (m_ini.GetString(section, L"Last") != reference)
		m_ini.SetString(section, L"Last", reference);
}

BOOL CProxyProfileStore::ResolveProfileChain(const CfgProxyItem& chain, ResolvedProxyChain& route,
	CString& errorKey, CString& errorName) const
{
	route = {};
	errorName.Empty();
	if (chain.chainHops.size() < 2)
	{
		errorKey = L"profile.chain_too_short";
		return FALSE;
	}
	std::vector<CfgProxyItem> items(chain.chainHops.size());
	bool managed = false;
	for (size_t i = 0; i < items.size(); ++i)
	{
		auto& item = items[i];
		item.strName = chain.chainHops[i];
		const CString node = i < chain.chainNodes.size() ? chain.chainNodes[i] : CString();
		errorName = node.IsEmpty() ? item.strName : node;
		for (size_t j = 0; j < i; ++j)
			if (chain.chainHops[j].CompareNoCase(item.strName) == 0 &&
				(j < chain.chainNodes.size() ? chain.chainNodes[j] : CString()) == node)
			{
				errorKey = L"profile.chain_duplicate";
				return FALSE;
			}
		if (!Load(item))
		{
			errorKey = L"profile.chain_missing";
			return FALSE;
		}
		if ((!!item.bSubscription != !node.IsEmpty()) || (!item.bSubscription && !item.bVmess && !IsChainHop(item)))
		{
			errorKey = L"profile.chain_invalid_hop";
			return FALSE;
		}
		managed = managed || item.bSubscription || item.bVmess;
	}
	ResolvedProxyChain resolved;
	if (!managed && !ResolveChain(chain.chainHops, resolved.native, errorKey, errorName))
		return FALSE;
	const CString dir = ConfigStorage::Directory(m_ini.GetIniFileName());
	for (size_t i = 0; i < items.size(); ++i)
	{
		auto& item = items[i];
		auto& pi = item.pi;
		const int type = pi.GetProxyType();
		errorName = item.strName;
		ResolvedChainNode info;
		info.name = item.strName;
		std::string host = VmessUi::ToUtf8(CString(pi.strProxyHost));
		unsigned port = pi.nProxyPort;
		info.protocol = (CString)pi.strProxyType;
		Vmess::MihomoChainHop hop;
		if (item.bSubscription)
		{
			info.name = chain.chainNodes[i];
			info.source = item.strName;
			errorName = info.name;
			hop.node = VmessUi::ToUtf8(info.name);
			const auto path = Vmess::GetSubscriptionCachePath((LPCTSTR)dir, item.subscription.id);
			std::vector<Vmess::SubscriptionNode> nodes;
			hop.subscription = Vmess::SnapshotChainSubscription(path, (LPCTSTR)(dir + L"\\core-runtime"), nodes);
			const auto match = [&](const Vmess::SubscriptionNode& n) { return n.name == hop.node; };
			const auto selected = std::find_if(nodes.begin(), nodes.end(), match);
			if (!hop.subscription || selected == nodes.end() || std::find_if(selected + 1, nodes.end(), match) != nodes.end() ||
				selected->type == "direct" || selected->type == "pass" || selected->type == "compatible" ||
				selected->type == "reject" || selected->type == "reject-drop")
			{
				errorKey = L"profile.chain_node_unavailable";
				return FALSE;
			}
			info.protocol = VmessUi::FromUtf8(selected->type);
			host = selected->server;
			port = selected->port;
		}
		else if (managed)
		{
			if (item.bVmess)
			{
				hop.proxy.type = Vmess::CustomMihomoProbeEntry::VMESS;
				hop.proxy.vmess = item.vmess;
			}
			else
			{
				if (type == PROXYTYPE_SSH || item.nTransportMode != PROXY_TRANSPORT_PLAIN)
				{
					errorKey = L"profile.chain_mixed_unsupported";
					return FALSE;
				}
				hop.proxy.type = type == PROXYTYPE_SOCKS5 ? Vmess::CustomMihomoProbeEntry::SOCKS5 : Vmess::CustomMihomoProbeEntry::HTTP;
				hop.proxy.host = host;
				hop.proxy.port = static_cast<uint16_t>(port);
				hop.proxy.username = VmessUi::ToUtf8(CString(pi.strProxyUser));
				hop.proxy.password = VmessUi::ToUtf8(CString(pi.strProxyPass));
			}
		}
		if (managed) resolved.managed.push_back(std::move(hop));
		info.protocol.MakeUpper();
		if (!host.empty() && port)
		{
			CString address = VmessUi::FromUtf8(host);
			if (address.Find(L':') >= 0 && address.Left(1) != L"[") address = L"[" + address + L"]";
			info.host.Format(L"%s:%u", (LPCTSTR)address, port);
		}
		resolved.nodes.push_back(std::move(info));
	}
	route = std::move(resolved);
	errorName.Empty();
	return TRUE;
}

BOOL CProxyProfileStore::ResolveChain(const std::vector<CString>& hops, ProxyChain& chain,
	CString& errorKey, CString& errorName) const
{
	chain.clear();
	errorName.Empty();
	if (hops.size() < 2)
	{
		errorKey = _T("profile.chain_too_short");
		return FALSE;
	}
	ProxyChain resolved(hops.size());
	for (size_t i = 0; i < hops.size(); ++i)
	{
		errorName = hops[i];
		for (size_t j = 0; j < i; ++j)
		{
			if (hops[j].CompareNoCase(hops[i]) == 0)
			{
				errorKey = _T("profile.chain_duplicate");
				return FALSE;
			}
		}
		CfgProxyItem item;
		item.strName = hops[i];
		if (!Load(item))
		{
			errorKey = _T("profile.chain_missing");
			return FALSE;
		}
		if (!IsChainHop(item))
		{
			errorKey = _T("profile.chain_invalid_hop");
			return FALSE;
		}

		ProxyInfo& hop = resolved[i];
		hop = item.pi;
		hop.szItemName = hops[i];
		hop.reserved = item.nTransportMode == PROXY_TRANSPORT_GONC_TLS_PSK
			? PROXY_TRANSPORT_GONC_TLS_PSK : PROXY_TRANSPORT_PLAIN;
		SecureZeroMemory(hop.strTransportPsk.szbuf, sizeof(hop.strTransportPsk.szbuf));
		if (hop.GetProxyType() == PROXYTYPE_SSH) {
            if (hop.reserved != PROXY_TRANSPORT_PLAIN || !hop.strProxyUser.szbuf[0] ||
                !SshProfile::ValidFingerprint(item.strTransportPsk) ||
                !SshProfile::Encode(item.strTransportPsk, hop.strTransportPsk.szbuf)) {
                errorKey = L"profile.ssh_invalid"; return FALSE;
            }
        }
        else if (hop.reserved == PROXY_TRANSPORT_GONC_TLS_PSK)
		{
			// Same UTF-8 encoding as the Profiles page uses for a single server.
			const int required = WideCharToMultiByte(CP_UTF8, 0, item.strTransportPsk,
				item.strTransportPsk.GetLength(), NULL, 0, NULL, NULL);
			if (required <= 0 || required >= (int)sizeof(hop.strTransportPsk.szbuf))
			{
				errorKey = _T("profile.psk_required");
				return FALSE;
			}
			WideCharToMultiByte(CP_UTF8, 0, item.strTransportPsk, item.strTransportPsk.GetLength(),
				hop.strTransportPsk.szbuf, required, NULL, NULL);
			hop.strTransportPsk.szbuf[required] = '\0';
		}
	}
	chain.swap(resolved);
	errorName.Empty();
	return TRUE;
}
