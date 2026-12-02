#pragma once

#include "IniFile.h"
#include "..\ProxyLaneHook\ProxyModule.h"
#include "vmess\SubscriptionStore.h"
#include "vmess\VmessConfig.h"
#include <list>
#include <vector>

#define CHILDFILTER_MODE_EXCLUDE  0
#define CHILDFILTER_MODE_INCLUDE  1
#define TARGETFILTER_MODE_BYPASS  0
#define TARGETFILTER_MODE_PROXY   1

#define TIMEZONE_MODE_OFF 0
#define TIMEZONE_MODE_AUTO 1
#define TIMEZONE_MODE_MANUAL 2

struct CfgProxyItem
{
	CString strName;
	ProxyInfo pi;
	BOOL bHookTCP;
	BOOL bHookUDP;
	BOOL bBlockUDP;
	BOOL bBlockIPv6;
	BOOL bBlockPing = FALSE;
	BOOL bHookChildProcess;
	int dnsOpt;
    CString strDohUrl;
    CString strDohBootstrap;
	BOOL bRedirectPrivateDNS;
	CString strRedirectDNS;
	CString strChildFilter;
	int nChildFilterMode;
	CString strTargetFilter;
	int nTargetFilterMode;
	int nTransportMode;
	CString strTransportPsk;
	int timezoneMode = TIMEZONE_MODE_OFF;
	CString manualTimezoneKey;
	int languageOverrideMode = 0;
	CString manualLanguageTag;
	// A chain profile (fixed when created) routes through the saved server
	// profiles in chainHops, in order; its pi is a direct placeholder.
	BOOL bChain = FALSE;
	std::vector<CString> chainHops;
	std::vector<CString> chainNodes; // Optional subscription node, indexed by hop.
	CString chainGroup;
	BOOL bVmess = FALSE;
	Vmess::VmessNode vmess;
	BOOL bSubscription = FALSE;
	Vmess::SubscriptionConfig subscription;
};

struct ChainProfileGroup
{
	CString id;
	CString name;
	CString last;
};

struct ResolvedChainNode
{
	CString name;
	CString protocol;
	CString source;
	CString host;
};

struct ResolvedProxyChain
{
	ProxyChain native;
	std::vector<Vmess::MihomoChainHop> managed;
	std::vector<ResolvedChainNode> nodes;
};

class CProxyProfileStore
{
public:
	explicit CProxyProfileStore(CIniFile& ini);

	BOOL Load(CfgProxyItem& item) const;
	int LoadAll(std::list<CfgProxyItem>& items, CString& lastSelectedName) const;
	BOOL ListNames(std::vector<CString>& names) const;
	BOOL Save(CfgProxyItem& item, bool createOnly = false);
	// Update only an existing node's connection fields; keep rules and last selection.
	BOOL SaveConnection(CfgProxyItem& item);
	// Update only the timezone fields without touching the editor's other draft.
	BOOL SaveTimezoneSettings(LPCTSTR name, int timezoneMode, LPCTSTR manualTimezoneKey);
	BOOL SaveLanguageSettings(LPCTSTR name, int mode, const CString& tag);
	// Atomically updates only SubscriptionData of an existing SUBSCRIPTION profile.
	BOOL SaveSubscriptionData(LPCTSTR name, const Vmess::SubscriptionConfig& sub);
	BOOL Rename(const CString& oldName, const CString& newName);
	BOOL Delete(LPCTSTR name);
	void SetLastSelected(LPCTSTR name);

	// A saved Server-mode SOCKS5, HTTP or SSH profile, the only kind a chain can use.
	static BOOL IsChainHop(const CfgProxyItem& item);
	// Chain profiles that list `name` as a hop.
	BOOL ListChainUsers(LPCTSTR name, std::vector<CString>& users) const;
	void ListChainGroups(std::vector<ChainProfileGroup>& groups) const;
	BOOL SaveChainGroup(ChainProfileGroup& group);
	BOOL MoveChainToGroup(const CString& profile, const CString& groupId);
	void RememberChain(LPCTSTR profile);
	BOOL ResolveProfileChain(const CfgProxyItem& chain, ResolvedProxyChain& route,
		CString& errorKey, CString& errorName) const;
	// Builds the route of a chain from its saved hop profiles. On failure,
	// errorKey is a localization key and errorName the offending hop, if any.
	BOOL ResolveChain(const std::vector<CString>& hops, ProxyChain& chain,
		CString& errorKey, CString& errorName) const;

private:
	static CString EncodeFilter(const CString& multiLine);
	static CString DecodeFilter(const CString& packed);

	CIniFile& m_ini;
};
