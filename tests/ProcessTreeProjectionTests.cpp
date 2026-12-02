#include "../src/ProxyLane/ProcessTreeProjection.h"
#include <iostream>

int ProcessTreeProjectionTestsMain()
{
	struct Node
	{
		DWORD parentPid;
		ULONGLONG startTimeValue;
		BOOL hasStartTime;
	};
	const auto check = [](bool passed, int line) {
		if (!passed) std::cerr << "Process tree projection failed at " << line << std::endl;
		return passed;
	};
#define VERIFY(x) if (!check((x), __LINE__)) return 1
	std::map<DWORD, Node> processes = {
		{ 1, { 0, 100, TRUE } },
		{ 2, { 1, 200, TRUE } },
		{ 3, { 2, 300, TRUE } },
		{ 4, { 0, 150, TRUE } }
	};
	std::map<DWORD, ULONGLONG> collapsed = { { 1, 100 }, { 2, 200 } };
	VERIFY(ProcessTreeProjection::IsVisible(1, processes, collapsed));
	VERIFY(!ProcessTreeProjection::IsVisible(2, processes, collapsed));
	VERIFY(!ProcessTreeProjection::IsVisible(3, processes, collapsed));
	VERIFY(ProcessTreeProjection::IsVisible(4, processes, collapsed));
	collapsed.erase(1);
	VERIFY(ProcessTreeProjection::IsVisible(2, processes, collapsed));
	VERIFY(!ProcessTreeProjection::IsVisible(3, processes, collapsed));
	collapsed.erase(2);
	VERIFY(ProcessTreeProjection::IsVisible(3, processes, collapsed));
	collapsed[1] = 99; // A collapsed state never applies to a reused PID.
	VERIFY(ProcessTreeProjection::IsVisible(2, processes, collapsed));
	processes[1].parentPid = 2;
	processes[2].parentPid = 1; // Malformed cycles terminate without hiding the rows.
	collapsed[1] = 100;
	collapsed[2] = 200;
	VERIFY(ProcessTreeProjection::IsVisible(1, processes, collapsed));
	VERIFY(ProcessTreeProjection::IsVisible(2, processes, collapsed));

	// Regression: hooked processes whose unhooked ancestors (e.g. explorer -> ProxyLane) are collapsed
	// must remain visible when filtering to hooked processes only.
	struct HookedNode
	{
		DWORD pid;
		DWORD parentPid;
		ULONGLONG startTimeValue;
		BOOL hasStartTime;
		bool hooked;
	};
	std::map<DWORD, HookedNode> hookedTree = {
		{ 10, { 10, 0,  100, TRUE, false } }, // explorer.exe (unhooked)
		{ 20, { 20, 10, 200, TRUE, false } }, // ProxyLane64.exe (unhooked)
		{ 30, { 30, 20, 300, TRUE, true  } }, // chrome.exe root (hooked)
		{ 40, { 40, 30, 400, TRUE, true  } }  // chrome.exe child (hooked)
	};
	std::map<DWORD, ULONGLONG> hookedCollapsed = { { 10, 100 }, { 20, 200 }, { 30, 300 } };
	auto onlyHooked = [](const HookedNode& n) { return n.hooked; };
	VERIFY(ProcessTreeProjection::IsVisibleInSubset(30, hookedTree, hookedCollapsed, onlyHooked));
	VERIFY(!ProcessTreeProjection::IsVisibleInSubset(40, hookedTree, hookedCollapsed, onlyHooked));
	hookedCollapsed.erase(30);
	VERIFY(ProcessTreeProjection::IsVisibleInSubset(40, hookedTree, hookedCollapsed, onlyHooked));
#undef VERIFY
	std::cout << "Process tree projection tests passed" << std::endl;
	return 0;
}
