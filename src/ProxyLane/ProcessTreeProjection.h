#pragma once

#include <windows.h>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace ProcessTreeProjection
{
	template<class ProcessInfo, class IncludedPredicate>
	bool IsVisibleInSubset(DWORD pid, const std::map<DWORD, ProcessInfo>& processes,
		const std::map<DWORD, ULONGLONG>& collapsed, IncludedPredicate isIncluded)
	{
		std::set<DWORD> visited;
		visited.insert(pid);
		std::vector<std::pair<DWORD, ULONGLONG>> ancestors;
		auto current = processes.find(pid);
		while (current != processes.end() && current->second.parentPid)
		{
			const DWORD parentPid = current->second.parentPid;
			if (!visited.insert(parentPid).second) return true;
			const auto parent = processes.find(parentPid);
			if (parent == processes.end()) break;
			if (parent->second.hasStartTime && current->second.hasStartTime &&
				parent->second.startTimeValue > current->second.startTimeValue) break;
			if (isIncluded(parent->second))
				ancestors.push_back(std::make_pair(parentPid, parent->second.startTimeValue));
			current = parent;
		}
		for (const auto& ancestor : ancestors)
		{
			const auto state = collapsed.find(ancestor.first);
			if (state != collapsed.end() && state->second == ancestor.second) return false;
		}
		return true;
	}

	template<class ProcessInfo>
	bool IsVisible(DWORD pid, const std::map<DWORD, ProcessInfo>& processes,
		const std::map<DWORD, ULONGLONG>& collapsed)
	{
		return IsVisibleInSubset(pid, processes, collapsed, [](const ProcessInfo&) { return true; });
	}
}
