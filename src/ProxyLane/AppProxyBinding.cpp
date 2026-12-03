#include "stdafx.h"
#include "AppProxyBinding.h"
#include "Base64.h"
#include "ConfigStorage.h"
#include "ProfileIniSection.h"
#include "ProxyProfileStore.h"
#include "RecentApplications.h"
#include "vmess/VmessUiHelpers.h"

namespace
{
	const wchar_t kUnifiedSection[] = L"last_unified_proxy";

	CString AppIdentity(const InstalledApplications::Application& app)
	{
		CString identity;
		if (app.IsPackaged())
			identity = L"aumid:" + app.aumid;
		else if (!app.path.IsEmpty())
		{
			WCHAR full[32768];
			const DWORD length = GetFullPathName(app.path, _countof(full), full, NULL);
			if (!length || length >= _countof(full)) return CString();
			WCHAR longPath[32768];
			const DWORD expanded = GetLongPathName(full, longPath, _countof(longPath));
			identity = L"path:" + CString(expanded && expanded < _countof(longPath) ? longPath : full);
			identity.Replace(L'/', L'\\');
		}
		identity.MakeLower();
		return identity;
	}

	CString AppSection(const CString& identity)
	{
		ULONGLONG hash = 14695981039346656037ULL;
		for (int i = 0; i < identity.GetLength(); ++i)
		{
			hash ^= static_cast<WORD>(identity[i]);
			hash *= 1099511628211ULL;
		}
		CString section;
		section.Format(L"app_proxy_%016I64x", hash);
		return section;
	}

	bool WriteTarget(CIniFile::Section& values, const LaunchProxyTarget& target, const CString& prefix = CString())
	{
		if (!target.IsValid()) return false;
		values[prefix + L"ProfileId"] = target.profileId;
		if (target.node.IsEmpty()) return true;
		const std::string node = VmessUi::ToUtf8(target.node);
		if (node.empty()) return false;
		CBase64 codec;
		int size = codec.EncodeGetRequiredLength(static_cast<int>(node.size()), BASE64_FLAG_NOCRLF);
		std::vector<char> bytes(size);
		if (!codec.Encode(reinterpret_cast<const BYTE*>(node.data()), static_cast<int>(node.size()),
			bytes.data(), &size, BASE64_FLAG_NOCRLF)) return false;
		values[prefix + L"SubscriptionId"] = target.subscriptionId;
		values[prefix + L"NodeUtf8Base64"] = CString(CStringA(bytes.data(), size));
		return true;
	}

	AppProxyBinding::Lookup ReadTarget(CIniFile::Section& values, LaunchProxyTarget& target, const CString& prefix = CString())
	{
		using AppProxyBinding::Lookup;
		target = {};
		if (values.empty()) return Lookup::Missing;
		target.profileId = values[prefix + L"ProfileId"];
		target.subscriptionId = values[prefix + L"SubscriptionId"];
		const CString encoded = values[prefix + L"NodeUtf8Base64"];
		if (!encoded.IsEmpty())
		{
			std::string node(encoded.GetLength(), '\0');
			int size = encoded.GetLength();
			CBase64 codec;
			if (!codec.DecodeW(encoded, encoded.GetLength(), reinterpret_cast<BYTE*>(&node[0]), &size) || !size)
				return Lookup::Invalid;
			node.resize(size);
			if (node.find('\0') != std::string::npos) return Lookup::Invalid;
			target.node = VmessUi::FromUtf8(node);
			if (target.node.IsEmpty()) return Lookup::Invalid;
		}
		return target.IsValid() ? Lookup::Found : Lookup::Invalid;
	}

	CString FindProfile(CIniFile& ini, const CString& id)
	{
		std::list<CString> sections;
		if (id.IsEmpty() || ini.GetSectionList(sections) < 0) return CString();
		CString found;
		for (const auto& section : sections)
		{
			const CString profile = ProfileIniSection::ToName(section);
			if (profile.IsEmpty() || ini.GetString(section, L"RecentAppsId") != id) continue;
			if (!found.IsEmpty()) return CString();
			found = profile;
		}
		return found;
	}
}

AppProxyBinding::Lookup AppProxyBinding::Read(const InstalledApplications::Application& app, LaunchProxyTarget& target,
	std::vector<LaunchProxyTarget>* owners)
{
	target = {};
	if (owners) owners->clear();
	const CString identity = AppIdentity(app);
	if (identity.IsEmpty()) return Lookup::Missing;
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	CIniFile::Section values;
	if (!ini.ReadSection(AppSection(identity), values)) return Lookup::Invalid;
	if (values.empty()) return Lookup::Missing;
	if (values[L"Application"] != identity) return Lookup::Invalid;
	if (owners)
	{
		const int count = min(32, _ttoi(values[L"RuntimeOwnerCount"]));
		for (int index = 0; index < count; ++index)
		{
			CString prefix;
			prefix.Format(L"Owner%d", index);
			LaunchProxyTarget owner;
			if (ReadTarget(values, owner, prefix) == Lookup::Found) owners->push_back(owner);
			else if (values[prefix + L"Unified"] == L"1") owners->push_back({});
		}
	}
	return ReadTarget(values, target);
}

bool AppProxyBinding::Save(const InstalledApplications::Application& app, const LaunchProxyTarget* target,
	const std::vector<LaunchProxyTarget>& owners)
{
	const CString identity = AppIdentity(app);
	if (identity.IsEmpty()) return false;
	const CString section = AppSection(identity);
	CIniFile::Section values;
	if (target)
	{
		if (!WriteTarget(values, *target)) return false;
		values[L"Application"] = identity;
		if (owners.size() > 32) return false;
		if (!owners.empty())
		{
			CString count;
			count.Format(L"%d", static_cast<int>(owners.size()));
			values[L"RuntimeOwnerCount"] = count;
			for (size_t index = 0; index < owners.size(); ++index)
			{
				CString prefix;
				prefix.Format(L"Owner%d", static_cast<int>(index));
				if (owners[index].profileId.IsEmpty()) values[prefix + L"Unified"] = L"1";
				else if (!WriteTarget(values, owners[index], prefix)) return false;
			}
		}
	}
	return ConfigStorage::Update(ConfigStorage::Path(), [&](const CString& stage) {
		CIniFile ini;
		ini.SetIniFileName(stage);
		ini.staging = true;
		CIniFile::Section current;
		if (!ini.ReadSection(section, current) || (!current.empty() && current[L"Application"] != identity))
			return false;
		return target ? ini.WriteSection(section, values) != FALSE : ini.DeleteSection(section) != FALSE;
	});
}

bool AppProxyBinding::MakeTarget(const CString& profile, const CString& node, LaunchProxyTarget& target)
{
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	CfgProxyItem item{};
	item.strName = profile;
	target = {};
	if (!CProxyProfileStore(ini).Load(item) || !RecentApplications::EnsureProfileId(profile, target.profileId))
		return false;
	if (item.bSubscription)
	{
		target.subscriptionId = VmessUi::FromUtf8(item.subscription.id);
		if (node.IsEmpty() || target.subscriptionId.IsEmpty()) return false;
		target.node = node;
	}
	else if (!node.IsEmpty())
		return false;
	return target.IsValid();
}

bool AppProxyBinding::LoadProfile(const LaunchProxyTarget& target, CfgProxyItem& item)
{
	if (!target.IsValid()) return false;
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	item.strName = FindProfile(ini, target.profileId);
	if (item.strName.IsEmpty() || !CProxyProfileStore(ini).Load(item)) return false;
	if (!item.bSubscription) return target.node.IsEmpty();
	if (target.node.IsEmpty() || VmessUi::FromUtf8(item.subscription.id) != target.subscriptionId) return false;
	item.subscription.selectedNode = VmessUi::ToUtf8(target.node);
	return !item.subscription.selectedNode.empty();
}

CString AppProxyBinding::ProfileName(const CString& profileId)
{
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	return FindProfile(ini, profileId);
}

CString AppProxyBinding::Description(const LaunchProxyTarget& target, LPCTSTR separator)
{
	CString name = ProfileName(target.profileId);
	if (name.IsEmpty()) return target.node;
	if (!target.node.IsEmpty()) name += CString(separator) + target.node;
	return name;
}

AppProxyBinding::Lookup AppProxyBinding::ReadUnified(LaunchProxyTarget& target)
{
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	CIniFile::Section values;
	return ini.ReadSection(kUnifiedSection, values) ? ReadTarget(values, target) : Lookup::Invalid;
}

bool AppProxyBinding::SaveUnified(const LaunchProxyTarget& target)
{
	CIniFile ini;
	ini.SetIniFileName(ConfigStorage::Path());
	CIniFile::Section values;
	return WriteTarget(values, target) && ini.WriteSection(kUnifiedSection, values);
}
