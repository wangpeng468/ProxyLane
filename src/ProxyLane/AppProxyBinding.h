#pragma once

#include "AutomationOptions.h"
#include "InstalledApplications.h"

struct CfgProxyItem;

namespace AppProxyBinding
{
	enum class Lookup { Missing, Found, Invalid };

	Lookup Read(const InstalledApplications::Application& app, LaunchProxyTarget& target,
		std::vector<LaunchProxyTarget>* owners = nullptr);
	bool Save(const InstalledApplications::Application& app, const LaunchProxyTarget* target,
		const std::vector<LaunchProxyTarget>& owners = {});
	bool MakeTarget(const CString& profile, const CString& node, LaunchProxyTarget& target);
	bool LoadProfile(const LaunchProxyTarget& target, CfgProxyItem& item);
	CString ProfileName(const CString& profileId);
	CString Description(const LaunchProxyTarget& target, LPCTSTR separator = L" / ");

	Lookup ReadUnified(LaunchProxyTarget& target);
	bool SaveUnified(const LaunchProxyTarget& target);
}
