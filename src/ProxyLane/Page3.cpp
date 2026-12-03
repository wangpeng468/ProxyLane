// Page3.cpp : 实现文件
//

#include "stdafx.h"
#include "../ProxyLaneHook/RundllHost.h"
#include "ProxyLane.h"
#include "Page3.h"
#include "MainTab.h"
#include "Page2.h"
#include "AutomationOptions.h"
#include "LaunchShortcut.h"
#include "AppProxyBinding.h"
#include "Localization.h"
#include "..\ProxyLaneHook\token.h"
#include "..\ProxyLaneHook\ElevatedLaunchProtocol.h"
#include "PackagedAppSupport.h"
#include "ApplicationPicker.h"
#include "ProcessActions.h"
#include "ProcessImagePath.h"
#include "ProcessCommandLine.h"
#include "BrowserReuseDialog.h"
#include "ProxyLaneDlg.h"
#include "../ProxyLaneHook/ProcessCreationRecording.h"
#include "../ProxyLaneHook/ProcessCreationSnapshot.h"
#include "ScopedProcessSuspension.h"
#include "ProcessTreeProjection.h"
#include "ConfigStorage.h"
#include "../ProxyLaneHook/ProxyEnvironment.h"

#ifndef PROXYLANE_TIMEZONE_CACHE_LIFETIME_MS
#define PROXYLANE_TIMEZONE_CACHE_LIFETIME_MS (30UL * 60 * 1000)
#endif
#include "vmess\CoreSidecar.h"
#include "vmess\LatencyProbe.h"

#include "..\ProxyLaneHook\ProxyModule.h"

#include <list>

using namespace std;

#include <windows.h>
#include <Dbghelp.h>
#include <psapi.h>
#include <atlfile.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <shlwapi.h>
#include <Dbghelp.h>
#include <shlobj.h>
#include <shellapi.h>

#pragma comment (lib,"Advapi32.lib")
#pragma comment (lib,"shlwapi.lib")
#pragma comment (lib, "psapi.lib")
#pragma comment(lib, "Dbghelp.lib")

#include <vector>
#include <algorithm>
#include "Page1.h"
#include "TimezoneCatalog.h"
#include "ExperienceDialog.h"
#include <tuple>

// 由 Page1.cpp 定义的子进程注入过滤运行时快照
struct ChildInjectFilterSnapshot
{
	BOOL bEnabled;
	int  nMode;
	std::vector<CString> patterns;
};
extern ChildInjectFilterSnapshot g_ChildInjectFilter;
extern CCriticalSection g_childFilterLock;

struct TimezoneProbeCompletion
{
	DWORD language = PROXY_LANGUAGE_SYSTEM;
	ULONG generation = 0;
	ULONGLONG routeRevision = 0;
	ProxyTimezonePayload payload = {};
	CString display;
	CString routeKey;
};

static CString TimezoneRouteKey(const CString& profile, const CString& node, const ProxyInfo& proxy, const ProxyChain& chain)
{
	CString key;
	key.Format(L"%d:%s%d:%s", profile.GetLength(), static_cast<LPCTSTR>(profile),
		node.GetLength(), static_cast<LPCTSTR>(node));
	if (!node.IsEmpty()) return key; // Managed core identity already includes the selected node and its configuration.
	auto appendHop = [&key](const ProxyInfo& hop) {
		const char* fields[] = {hop.strProxyType.szbuf, hop.strProxyHost.szbuf,
			hop.strProxyUser.szbuf, hop.strProxyPass.szbuf, hop.strTransportPsk.szbuf,
			hop.strSshKeyFile.szbuf, hop.strSshKeyDigest.szbuf, hop.dohUrl.szbuf, hop.dohBootstrap.szbuf};
		CString part;
		part.Format(L"|%d|%lu|%lu|%lu|%d", hop.nProxyPort, hop.reserved,
			hop.sshAuth, hop.dohEnabled, hop.dohBlockIPv6);
		key += part;
		for (const char* field : fields)
		{
			part.Format(L"%zu:%hs", strlen(field), field);
			key += part;
		}
	};
	if (chain.empty()) appendHop(proxy);
	else for (const ProxyInfo& hop : chain) appendHop(hop);
	return key;
}

using namespace ATL;

BEGIN_MESSAGE_MAP(CWindowFinderOverlay, CWnd)
	ON_WM_PAINT()
	ON_WM_ERASEBKGND()
	ON_WM_NCHITTEST()
END_MESSAGE_MAP()

CWindowFinderOverlay::CWindowFinderOverlay()
	: m_transparentColor(RGB(255, 0, 255))
{
}

BOOL CWindowFinderOverlay::ShowForWindow(HWND targetWindow, CWnd* ownerWindow)
{
	if (!targetWindow || !::IsWindow(targetWindow))
		return FALSE;

	CRect targetRect;
	if (!::GetWindowRect(targetWindow, &targetRect) || targetRect.IsRectEmpty())
		return FALSE;

	if (!GetSafeHwnd())
	{
		CString className = AfxRegisterWndClass(
			CS_HREDRAW | CS_VREDRAW,
			::LoadCursor(NULL, IDC_ARROW),
			NULL,
			NULL);
		CWnd* topLevelOwner = ownerWindow
			? ownerWindow->GetTopLevelParent()
			: NULL;
		CRect emptyRect(0, 0, 0, 0);
		if (!CreateEx(
			WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW |
				WS_EX_NOACTIVATE | WS_EX_TOPMOST,
			className,
			_T(""),
			WS_POPUP,
			emptyRect,
			topLevelOwner,
			0))
		{
			return FALSE;
		}
		::SetLayeredWindowAttributes(
			m_hWnd,
			m_transparentColor,
			255,
			LWA_COLORKEY);
		// WindowFromPoint 会忽略禁用窗口，确保覆盖层不会成为查找目标。
		EnableWindow(FALSE);
	}

	SetWindowPos(
		&wndTopMost,
		targetRect.left,
		targetRect.top,
		targetRect.Width(),
		targetRect.Height(),
		SWP_NOACTIVATE | SWP_SHOWWINDOW);
	Invalidate(FALSE);
	UpdateWindow();
	return TRUE;
}

void CWindowFinderOverlay::HideOverlay()
{
	if (GetSafeHwnd())
		ShowWindow(SW_HIDE);
}

void CWindowFinderOverlay::OnPaint()
{
	CPaintDC dc(this);
	CRect clientRect;
	GetClientRect(&clientRect);
	dc.FillSolidRect(clientRect, m_transparentColor);

	CBrush borderBrush(UiTheme::Accent());
	const int thickness = UiTheme::ScaleForWindow(m_hWnd, 3);
	CRect borderRect(clientRect);
	for (int index = 0; index < thickness && !borderRect.IsRectEmpty(); ++index)
	{
		dc.FrameRect(borderRect, &borderBrush);
		borderRect.DeflateRect(1, 1);
	}
}

BOOL CWindowFinderOverlay::OnEraseBkgnd(CDC*)
{
	return TRUE;
}

LRESULT CWindowFinderOverlay::OnNcHitTest(CPoint)
{
	return HTTRANSPARENT;
}

IMPLEMENT_DYNAMIC(CWindowFinderButton, CModernButton)

CWindowFinderButton::CWindowFinderButton()
	: m_tracking(FALSE)
{
}

BOOL CWindowFinderButton::IsTracking() const
{
	return m_tracking;
}

BEGIN_MESSAGE_MAP(CWindowFinderButton, CModernButton)
	ON_WM_LBUTTONDOWN()
	ON_WM_LBUTTONUP()
	ON_WM_MOUSEMOVE()
	ON_WM_CAPTURECHANGED()
	ON_WM_KEYDOWN()
	ON_WM_SETCURSOR()
END_MESSAGE_MAP()

BEGIN_MESSAGE_MAP(CProcessLoadingIndicator, CWnd)
	ON_WM_PAINT()
	ON_WM_ERASEBKGND()
END_MESSAGE_MAP()

BOOL CProcessLoadingIndicator::Create(CWnd* parent, UINT id)
{
	return CreateEx(0, AfxRegisterWndClass(CS_HREDRAW | CS_VREDRAW, ::LoadCursor(NULL, IDC_ARROW),
		static_cast<HBRUSH>(::GetStockObject(NULL_BRUSH)), NULL), _T(""),
		WS_CHILD | WS_CLIPSIBLINGS, CRect(0, 0, 0, 0), parent, id);
}

void CProcessLoadingIndicator::SetAngle(float angle)
{
	m_angle = angle;
}

BOOL CProcessLoadingIndicator::OnEraseBkgnd(CDC*)
{
	return TRUE;
}

void CProcessLoadingIndicator::OnPaint()
{
	CPaintDC dc(this);
	CRect client;
	GetClientRect(&client);
	CDC buffer;
	buffer.CreateCompatibleDC(&dc);
	CBitmap bitmap;
	bitmap.CreateCompatibleBitmap(&dc, client.Width(), client.Height());
	CBitmap* oldBitmap = buffer.SelectObject(&bitmap);
	buffer.FillSolidRect(client, UiTheme::PageBackground());
	const int side = min(client.Width(), client.Height());
	CRect spinner(0, 0, side, side);
	spinner.OffsetRect((client.Width() - side) / 2, (client.Height() - side) / 2);
	CPen trackPen(PS_SOLID, 1, RGB(205, 214, 226));
	CPen* oldPen = buffer.SelectObject(&trackPen);
	CBrush* oldBrush = static_cast<CBrush*>(buffer.SelectStockObject(NULL_BRUSH));
	buffer.Ellipse(spinner);
	buffer.SelectObject(oldPen);
	buffer.SelectObject(oldBrush);
	UiTheme::DrawSpinner(buffer.m_hDC, spinner, UiTheme::Accent(), m_angle, 2.0f);
	dc.BitBlt(client.left, client.top, client.Width(), client.Height(), &buffer, 0, 0, SRCCOPY);
	buffer.SelectObject(oldBitmap);
}

void CWindowFinderButton::DrawItem(LPDRAWITEMSTRUCT info)
{
	CModernButton::DrawItem(info);

	CDC dc;
	dc.Attach(info->hDC);
	CRect rect(info->rcItem);
	const int centerX = rect.CenterPoint().x;
	const int centerY = rect.CenterPoint().y;
	const int radius = UiTheme::ScaleForWindow(m_hWnd, 5);
	const int arm = UiTheme::ScaleForWindow(m_hWnd, 9);
	COLORREF color = IsWindowEnabled()
		? (m_tracking || m_hot ? UiTheme::Accent() : UiTheme::TextPrimary())
		: RGB(160, 166, 177);
	CPen pen(PS_SOLID, UiTheme::ScaleForWindow(m_hWnd, 1), color);
	CPen* oldPen = dc.SelectObject(&pen);
	CBrush* oldBrush = static_cast<CBrush*>(dc.SelectStockObject(NULL_BRUSH));
	dc.Ellipse(centerX - radius, centerY - radius,
		centerX + radius + 1, centerY + radius + 1);
	dc.MoveTo(centerX - arm, centerY);
	dc.LineTo(centerX + arm + 1, centerY);
	dc.MoveTo(centerX, centerY - arm);
	dc.LineTo(centerX, centerY + arm + 1);
	dc.SelectObject(oldBrush);
	dc.SelectObject(oldPen);
	dc.Detach();
}

void CWindowFinderButton::OnLButtonDown(UINT, CPoint)
{
	if (!IsWindowEnabled() || m_tracking)
		return;

	SetFocus();
	m_tracking = TRUE;
	SetCapture();
	::SetCursor(::LoadCursor(NULL, IDC_CROSS));
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(WM_WINDOW_FINDER_BEGIN);
}

void CWindowFinderButton::OnMouseMove(UINT flags, CPoint point)
{
	if (!m_tracking)
	{
		CModernButton::OnMouseMove(flags, point);
		return;
	}

	POINT cursorPoint = { 0 };
	::GetCursorPos(&cursorPoint);
	HWND targetWindow = ::WindowFromPoint(cursorPoint);
	::SetCursor(::LoadCursor(NULL, IDC_CROSS));
	if (GetParent())
		GetParent()->SendMessage(
			WM_WINDOW_FINDER_UPDATE,
			0,
			reinterpret_cast<LPARAM>(targetWindow));
}

void CWindowFinderButton::OnLButtonUp(UINT, CPoint)
{
	if (!m_tracking)
		return;

	POINT cursorPoint = { 0 };
	::GetCursorPos(&cursorPoint);
	HWND targetWindow = ::WindowFromPoint(cursorPoint);
	m_tracking = FALSE;
	if (GetCapture() == this)
		ReleaseCapture();
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(
			WM_WINDOW_FINDER_COMPLETE,
			0,
			reinterpret_cast<LPARAM>(targetWindow));
}

void CWindowFinderButton::CancelTracking()
{
	if (!m_tracking)
		return;
	m_tracking = FALSE;
	if (GetCapture() == this)
		ReleaseCapture();
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(WM_WINDOW_FINDER_CANCEL);
}

void CWindowFinderButton::OnCaptureChanged(CWnd* window)
{
	if (m_tracking)
	{
		m_tracking = FALSE;
		Invalidate(FALSE);
		if (GetParent())
			GetParent()->SendMessage(WM_WINDOW_FINDER_CANCEL);
	}
	CModernButton::OnCaptureChanged(window);
}

void CWindowFinderButton::OnKeyDown(UINT character, UINT repeatCount, UINT flags)
{
	if (character == VK_ESCAPE && m_tracking)
	{
		CancelTracking();
		return;
	}
	CModernButton::OnKeyDown(character, repeatCount, flags);
}

BOOL CWindowFinderButton::OnSetCursor(CWnd* window, UINT hitTest, UINT message)
{
	if (m_tracking)
	{
		::SetCursor(::LoadCursor(NULL, IDC_CROSS));
		return TRUE;
	}
	return CModernButton::OnSetCursor(window, hitTest, message);
}


BOOL DebugPrivilege(TCHAR *PName,BOOL bEnable)
{
	BOOL              bResult = TRUE;
	HANDLE            hToken;
	TOKEN_PRIVILEGES  TokenPrivileges;

	if(::OpenProcessToken(::GetCurrentProcess(),TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,&hToken) == 0)
	{
		//		printf("OpenProcessToken Error: %d\n",GetLastError());
		bResult = FALSE;
	}
	TokenPrivileges.PrivilegeCount           = 1;
	TokenPrivileges.Privileges[0].Attributes = bEnable ? SE_PRIVILEGE_ENABLED : 0;
	::LookupPrivilegeValue(NULL,PName,&TokenPrivileges.Privileges[0].Luid);
	bResult = ::AdjustTokenPrivileges(hToken,FALSE,&TokenPrivileges,sizeof(TOKEN_PRIVILEGES),NULL,NULL);
	if(!bResult)
	{
		bResult = FALSE;
	}
	CloseHandle(hToken);

	return bResult;
}

BOOL GetProcessFullPath(HANDLE hProc, LPTSTR buf, DWORD size)
{
	if (!hProc || !buf || size == 0)
		return FALSE;
	buf[0] = _T('\0');

	typedef
	BOOL WINAPI __QueryFullProcessImageName(
		HANDLE hProcess,
		DWORD dwFlags,
		LPTSTR lpExeName,
		PDWORD lpdwSize
		);

	static __QueryFullProcessImageName * QFIN = (__QueryFullProcessImageName*)-1;
	if (QFIN == (__QueryFullProcessImageName*)-1)
	{
		QFIN = (__QueryFullProcessImageName*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), 
#ifdef _UNICODE
			"QueryFullProcessImageNameW"
#else
			"QueryFullProcessImageNameA"
#endif
			);
	}

	if (QFIN)
	{
		DWORD pathSize = size;
		if (QFIN(hProc, 0, buf, &pathSize) && buf[0])
			return TRUE;
		buf[0] = _T('\0');
	}

	// XP 兼容回退；hModule 为 NULL 时直接查询目标进程的主程序路径。
	if (GetModuleFileNameEx(hProc, NULL, buf, size) > 0)
	{
		buf[size - 1] = _T('\0');
		return buf[0] != _T('\0');
	}
	buf[0] = _T('\0');
	return FALSE;
}

// 保存进程创建时间，并同时生成列表中的本地时间文本。
static BOOL SetProcessStartTime(ULONGLONG startTimeValue, _myPROCESSINFO& processInfo)
{
	ULARGE_INTEGER timeValue;
	timeValue.QuadPart = startTimeValue;
	FILETIME creationTime;
	creationTime.dwLowDateTime = timeValue.LowPart;
	creationTime.dwHighDateTime = timeValue.HighPart;

	FILETIME localTime;
	SYSTEMTIME systemTime;
	if (!FileTimeToLocalFileTime(&creationTime, &localTime)
		|| !FileTimeToSystemTime(&localTime, &systemTime))
	{
		return FALSE;
	}

	processInfo.hasStartTime = TRUE;
	processInfo.startTimeValue = startTimeValue;
	_sntprintf(processInfo.startTimeText, _countof(processInfo.startTimeText) - 1,
		_T("%04u-%02u-%02u %02u:%02u:%02u"),
		systemTime.wYear, systemTime.wMonth, systemTime.wDay,
		systemTime.wHour, systemTime.wMinute, systemTime.wSecond);
	processInfo.startTimeText[_countof(processInfo.startTimeText) - 1] = _T('\0');
	return TRUE;
}

int GetProcessList(list<_myPROCESSINFO> &ls, LPCTSTR unknownProcess = NULL)
{
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot)) return -1;
	const BOOL queryByPid = IsVistaOrLater();
	ProcessImagePath::Resolver pathResolver;
	if (queryByPid) pathResolver.Refresh();
	list<_myPROCESSINFO> rows;
	int count = 0;
	for (size_t i = 0; i < snapshot.processes.size(); ++i)
	{
		const ProxyProcessIdentity::Process& process = snapshot.processes[i];
		_myPROCESSINFO info = {};
		info.pid = process.pid;
		info.parentPid = process.parentPid;
		// Keep the previous insertion-at-head order using the native snapshot.
		info.defaultOrder = -count;
		info.treeOrder = -1;
		const CString name = !process.name.empty() ? CString(process.name.c_str()) :
			(process.pid == 0 ? CString(_T("[System Process]")) : (unknownProcess ? CString(unknownProcess) : Localization::Get(_T("page3.unknown_process"))));
		_tcsncpy_s(info.proname, _countof(info.proname), name, _TRUNCATE);
		if (process.creationTime) SetProcessStartTime(process.creationTime, info);

		if (queryByPid)
		{
			std::wstring nativePath;
			if (process.creationTime && ProcessImagePath::Query(process.pid, nativePath))
			{
				const CString path(pathResolver.Convert(nativePath).c_str());
				// Do not expose a truncated path as an actionable executable path.
				if (path.GetLength() < _countof(info.propath))
					_tcscpy_s(info.propath, _countof(info.propath), path);
			}
		}
		else
		{
			// XP/Server 2003 compatibility only. Modern path queries never open a process.
			HANDLE handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process.pid);
			if (!handle) handle = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, process.pid);
			if (handle)
			{
				if (process.creationTime && ProcessActions::CreationTime(handle) == process.creationTime)
					GetProcessFullPath(handle, info.propath, MAX_PATH);
				CloseHandle(handle);
			}
		}
		rows.push_back(info);
		++count;
	}
	if (queryByPid)
	{
		// One batch recheck after all PID-only queries, not a snapshot per row.
		// A failed recheck leaves names/times available but discards unverified paths.
		ProxyProcessIdentity::Snapshot after;
		ProxyProcessIdentity::QuerySnapshot(after);
		for (auto row = rows.begin(); row != rows.end(); ++row)
		{
			const auto found = after.creationTimes.find(row->pid);
			if (!after.complete || !row->startTimeValue || found == after.creationTimes.end() ||
				found->second != row->startTimeValue) row->propath[0] = _T('\0');
		}
	}
	ls.splice(ls.end(), rows);
	return count;
}

void CPage3::OnHookWsock(LPHookWSockResult)
{
	// The pipe server updates the shared registry before notifying observers.
}

BOOL CPage3::IsProcessHooked(DWORD dwPid) const
{
	if (!dwPid || !m_processRegistry)
		return FALSE;
	std::vector<HookProcessIdentityInfo> identities(64);
	for (int attempt = 0; attempt < 8; ++attempt)
	{
		const DWORD count = m_processRegistry->SnapshotHooked(&identities[0],
			static_cast<DWORD>(identities.size()));
		if (count <= identities.size())
		{
			identities.resize(count);
			for (size_t i = 0; i < identities.size(); ++i)
			{
				if (identities[i].dwProcessId == dwPid)
					return TRUE;
			}
			return FALSE;
		}
		identities.resize(static_cast<size_t>(count) + 64);
	}
	return FALSE;
}

BOOL CPage3::GetRunningHookedProcesses(std::vector<_myPROCESSINFO>& processes)
{
	processes.clear();
	if (!m_processRegistry) return FALSE;
	// Fetch anew every round so hooks registered while the dialog is open are
	// included. Retry a growing registry without accepting a truncated snapshot.
	std::vector<HookProcessIdentityInfo> identities(64);
	bool complete = false;
	for (int attempt = 0; attempt < 8; ++attempt)
	{
		const DWORD count = m_processRegistry->SnapshotHooked(&identities[0],
			static_cast<DWORD>(identities.size()));
		if (count <= identities.size())
		{
			identities.resize(count);
			complete = true;
			break;
		}
		identities.resize(static_cast<size_t>(count) + 64);
	}
	if (!complete) return FALSE;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!identities.empty() && !ProxyProcessIdentity::QuerySnapshot(snapshot)) return FALSE;
	for (size_t i = 0; i < identities.size(); ++i)
	{
		const HookProcessIdentityInfo& identity = identities[i];
		if (snapshot.HasExited(identity)) continue;
		_myPROCESSINFO process = {};
		process.pid = identity.dwProcessId;
		process.hasStartTime = TRUE;
		process.startTimeValue = identity.processCreateTime;
		_tcsncpy_s(process.propath, _countof(process.propath), identity.szAppPath, _TRUNCATE);
		const TCHAR* name = _tcsrchr(process.propath, _T('\\'));
		name = name ? name + 1 : process.propath;
		const CString displayName = *name ? CString(name) : Localization::Get(_T("page3.unknown_process"));
		_tcsncpy_s(process.proname, _countof(process.proname), displayName, _TRUNCATE);
		processes.push_back(process);
	}
	return TRUE;
}

BOOL InjectDll2(HANDLE hProc, DWORD dwPid, DWORD dwTid, LPCSTR lpszPipeName)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return FALSE;
	CString strProxyLaneHook = ChooseProxyLaneHookModule(hProc);
	CString strRundll = ChooseRundll32(hProc);
	if (strProxyLaneHook.IsEmpty() || strRundll.IsEmpty()) return FALSE;
	CStringW command;
	command.Format(L"\"%s\" \"%s\",AttachTo --pid=%lu --tid=%lu --pipe=%s",
		(LPCWSTR)CStringW(strRundll), (LPCWSTR)CStringW(strProxyLaneHook), dwPid, dwTid,
		(LPCWSTR)CStringW(lpszPipeName));
	RundllHost::Attributes attributes;
	if (!attributes.Initialize(target)) return FALSE;
	PROCESS_INFORMATION pi = {};
	BOOL created = RundllHost::Create(target, command.GetBuffer(), attributes, pi);
	command.ReleaseBuffer();
	if (!created) return FALSE;

	DWORD dwEC = 0;

	WaitForSingleObject(pi.hProcess, INFINITE);
	GetExitCodeProcess(pi.hProcess, &dwEC);

	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);

	if (dwEC == 0xFF01) return TRUE;
	SetLastError(ERROR_DLL_INIT_FAILED);
	return FALSE;
}

BOOL InjectDll(HANDLE hProc, DWORD dwPid, DWORD dwTid, LPCSTR lpszPipeName)
{
	IProxyReceptionCentre *prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
	if (!prc || !prc->AuthorizeProcessPipeAccess(hProc))
	{
		const DWORD error = prc ? GetLastError() : ERROR_PIPE_NOT_CONNECTED;
		CString text;
		text.Format(_T("Failed to authorize PRC pipe access: PID %lu, error %lu.\r\n"),
			dwPid, error);
		if (g_GlobalProxy) g_GlobalProxy->GetLogInstance()->LogText(text);
		SetLastError(error);
		return FALSE;
	}
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return FALSE;
	switch (ProcessArchitecture::Route(ProcessArchitecture::CurrentModule(), target))
	{
	case ProcessArchitecture::Direct:
		return AttachToI(dwPid, dwTid, lpszPipeName) == 0xFF01;
	case ProcessArchitecture::Helper:
		return InjectDll2(hProc, dwPid, dwTid, lpszPipeName);
	default:
		SetLastError(ERROR_NOT_SUPPORTED);
		return FALSE;
	}
}

BOOL HookProcess(DWORD pid, LPCSTR pipeName, ULONGLONG expectedCreationTime = 0)
{
	BOOL bOK = FALSE;
	HANDLE hRemoteProcess = NULL;

	hRemoteProcess = ::OpenProcess(
		PROCESS_ALL_ACCESS,	FALSE, pid);

	if(hRemoteProcess == NULL)
	{
		ATLTRACE("OpenProcess Error. %d\r\n", GetLastError());
		return 0;
	}

	do 
	{
		// Browser warning actions refer to the displayed lifetime, never a new
		// process that has since acquired its PID. Hold this handle through injection.
		if (expectedCreationTime && (ProcessActions::CreationTime(hRemoteProcess) != expectedCreationTime ||
			WaitForSingleObject(hRemoteProcess, 0) != WAIT_TIMEOUT))
		{
			SetLastError(ERROR_NOT_FOUND);
			break;
		}
		if (!InjectDll(hRemoteProcess, pid, 0, pipeName))
			break;

		bOK = TRUE;
	} while (FALSE);

	if (hRemoteProcess)
		CloseHandle(hRemoteProcess);
	
	return bOK;
}

static CString GetProxyLaneHookModulePath(ProcessArchitecture::Architecture arch)
{
	LPCTSTR fileName = ProcessArchitecture::HookFileName(arch);
	if (!fileName) { SetLastError(ERROR_NOT_SUPPORTED); return CString(); }
	TCHAR modulePath[MAX_PATH] = { 0 };
	DWORD length = GetModuleFileName(NULL, modulePath, _countof(modulePath));
	if (!length || length >= _countof(modulePath)) return CString();
	CString directory(modulePath);
	const int slash = directory.ReverseFind(_T('\\'));
	if (slash < 0) return CString();
	return directory.Left(slash + 1) + fileName;
}

BOOL myWow64DisableWow64FsRedirection(__out PVOID *OldValue)
{
	typedef BOOL WINAPI __Wow64DisableWow64FsRedirection(
		_Out_  PVOID *OldValue
		);

	static __Wow64DisableWow64FsRedirection *FN = NULL;
	if (!FN)
	{
		FN = (__Wow64DisableWow64FsRedirection*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), "Wow64DisableWow64FsRedirection");

		if (!FN)
			return FALSE;
	}

	return FN(OldValue);
}

BOOL myWow64RevertWow64FsRedirection( _In_  PVOID OldValue )
{
	typedef BOOL WINAPI __Wow64RevertWow64FsRedirection(
		_In_  PVOID OldValue
		);

	static __Wow64RevertWow64FsRedirection *FN = NULL;

	if (!FN)
	{
		FN = (__Wow64RevertWow64FsRedirection*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), "Wow64RevertWow64FsRedirection");

		if (!FN)
			return FALSE;
	}

	return FN(OldValue);
}

CString ChooseProxyLaneHookModule(HANDLE hProc)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return CString();
	return GetProxyLaneHookModulePath(target.process);
}

CString ChooseRundll32(HANDLE hProc)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return CString();
	LPCTSTR directory = ProcessArchitecture::SystemRundllDirectory(target);
	if (!directory) { SetLastError(ERROR_NOT_SUPPORTED); return CString(); }
	TCHAR windows[MAX_PATH] = { 0 };
	UINT length = GetWindowsDirectory(windows, _countof(windows));
	if (!length || length >= _countof(windows)) return CString();
	return CString(windows) + _T("\\") + directory + _T("\\rundll32.exe");
}


static BOOL ResolveChildAppPath(HANDLE hChildProc, LPWSTR szOut, DWORD cchOut)
{
	return GetProcessFullPath(hChildProc, szOut, cchOut);
}


// CPage3 对话框

IMPLEMENT_DYNAMIC(CPage3, CModernDialog)

CPage3::CPage3(CWnd* pParent /*=NULL*/)
	: CModernDialog(CPage3::IDD, pParent)
	, m_sortColumn(-1)
	, m_sortState(PROCESS_SORT_NONE)
	, m_processNameSearchTick(0)
	, m_finderTargetWindow(NULL)
	, m_terminating(FALSE)
	, m_launchedProcessId(0)
	, m_launchedProcessTime(0)
	, m_launchSelectionTick(0)
	, m_processRegistry(NULL)
	, m_processesExpanded(TRUE)
	, m_recentLoad(NULL)
	, m_recentConsumed(TRUE)
	, m_recentReadFailed(FALSE)
	, m_recentLaunching(FALSE)
{
	//m_pEdit = NULL;
	//m_pEdit = new CMyEdit;

}

CPage3::~CPage3()
{
	if (m_timezoneProbeThread.joinable())
		m_timezoneProbeThread.join();
	CancelLatencyProbe();
	if (m_latencyTestProxy)
	{
		ReleaseGlobalProxyInstance();
		m_latencyTestProxy = NULL;
	}
	ClearWindowFinderHighlight();
	if (m_recentLoad) m_recentLoad->Release();
	RecentApplications::ReleaseIcons(m_recentEntries);
}

void CPage3::DoDataExchange(CDataExchange* pDX)
{
	CDialog::DoDataExchange(pDX);
	DDX_Control(pDX, IDC_PSLIST, m_ListCtrl);
	DDX_Control(pDX, IDC_WINDOW_FINDER, m_btnWindowFinder);
	DDX_Control(pDX, IDC_INJECTDLL, m_btnInject);
	DDX_Control(pDX, IDC_SELECT_APP, m_btnSelectApp);
	DDX_Control(pDX, IDC_TERMINATE_PROCESS, m_btnTerminate);

	//DDX_Control(pDX, IDC_CHECK1, m_btnAuto);
}

BOOL CPage3::OnInitDialog()
{
	CModernDialog::OnInitDialog();
	// Acquire the module-lifetime registry once; never consult the transient
	// g_GlobalProxy pointer from cleanup workers or drawing after service stop.
	IGlobalProxy* proxy = GetGlobalProxyInstance();
	if (proxy)
	{
		m_processRegistry = proxy->GetProcessRegistry();
		ReleaseGlobalProxyInstance();
	}
	SetTimer(TIMER_PROCESS_REGISTRY, 30000, NULL);
	DragAcceptFiles(FALSE);
	m_ListCtrl.DragAcceptFiles(FALSE);
	m_btnWindowFinder.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnSelectApp.SetVisualStyle(CModernButton::STYLE_PRIMARY);
	m_btnSelectApp.SetBackdropColor(UiTheme::Surface());
	m_btnInject.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnTerminate.SetVisualStyle(CModernButton::STYLE_DANGER);
	m_btnTerminate.EnableWindow(FALSE);
	RestoreProcessPageSubtitle();

	// The launch panel paints itself; without this the page background erase
	// would wipe it whenever the page is invalidated after the panel painted.
	ModifyStyle(0, WS_CLIPCHILDREN);
	m_processToggle.Create(Localization::Get(_T("launch.processes_show")),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
		CRect(0, 0, 0, 0), this, IDC_PROCESS_TOGGLE);
	m_processToggle.SetFont(&m_uiFont, FALSE);
	m_processToggle.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	// Lets the user stop the proxy where they started it from.
	m_btnStopProxy.Create(Localization::Get(_T("action.stop_proxy")),
		WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(0, 0, 0, 0), this, IDC_STOP_PROXY_APP);
	m_btnStopProxy.SetFont(&m_uiFont, FALSE);
	m_btnStopProxy.SetVisualStyle(CModernButton::STYLE_DANGER);
	m_btnStopProxy.SetBackdropColor(UiTheme::Surface());
	// Lets the user check the selected profile before enabling it.
	m_btnTestProxy.Create(Localization::Get(_T("action.test_current")),
		WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(0, 0, 0, 0), this, IDC_TEST_PROXY_APP);
	m_btnTestProxy.SetFont(&m_uiFont, FALSE);
	m_btnTestProxy.SetVisualStyle(CModernButton::STYLE_SOFT);
	m_btnTestProxy.SetIcon(CModernButton::ICON_GAUGE);
	m_btnTestProxy.SetBackdropColor(UiTheme::Surface());
	if (m_launchPanel.Create(this, IDC_LAUNCH_PANEL))
		m_launchPanel.SetWindowPos(&wndBottom, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	SetTimer(TIMER_LAUNCH_PANEL, 500, NULL);
	RefreshLaunchPanel();
 m_processSearch.Create(WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, CRect(), this, 0x2410);
 m_processSearch.SetFont(&m_uiFont);
 m_processSearch.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)(LPCWSTR)Localization::Get(L"process.filter_short"));
 m_onlyHooked.Create(Localization::Get(L"process.only_hooked"), WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), this, 0x2411);
 m_onlyHooked.SetFont(&m_uiFont);
 m_onlyHooked.SetCheck(BST_CHECKED);
 m_filterEmpty.Create(Localization::Get(L"process.no_match"), WS_CHILD | SS_CENTER, CRect(), this, 0x2413);
 m_filterEmpty.SetFont(&m_uiFont);
	for (auto entry : {std::make_tuple(&m_showAllProcesses, L"experience.show_all", 0x2441),
		std::make_tuple(&m_launchEmpty, L"experience.launch", 0x2442),
		std::make_tuple(&m_btnExitCheck, L"experience.exit", 0x2443),
		std::make_tuple(&m_btnBrowseChains, L"experience.browse", 0x2444)})
	{
		auto* button = std::get<0>(entry);
		button->Create(Localization::Get(std::get<1>(entry)), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
			CRect(), this, std::get<2>(entry));
		button->SetFont(&m_uiFont, FALSE);
		button->SetVisualStyle(CModernButton::STYLE_SECONDARY);
		button->SetBackdropColor(UiTheme::Surface());
	}
 m_quickProfileLabel.Create(Localization::Get(L"page3.quick_profile"), WS_CHILD | WS_VISIBLE | SS_RIGHT | SS_CENTERIMAGE | SS_NOPREFIX, CRect(), this, 0x2414);
 m_quickProfileLabel.SetFont(&m_uiFont);
 m_quickProfileCombo.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, CRect(), this, 0x2415);
 m_quickProfileCombo.SetFont(&m_uiFont);
 m_quickNodeCombo.Create(WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS, CRect(), this, 0x2416);
 m_quickNodeCombo.SetFont(&m_uiFont);
 m_quickNodeCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 22));
 m_quickNodeCombo.SetItemHeight(0, UiTheme::ScaleForWindow(m_hWnd, 34));
 m_btnLatencyProbe.Create(_T(""), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x2417);
 m_btnLatencyProbe.SetFont(&m_uiFont, FALSE);
 m_btnLatencyProbe.SetVisualStyle(CModernButton::STYLE_GHOST);
 m_btnLatencyProbe.SetIcon(CModernButton::ICON_GAUGE);
 m_btnLatencyProbe.SetBackdropColor(UiTheme::Surface());
 m_timezoneStatus.Create(_T(""), WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX,
  CRect(), this, 0x2427);
 m_timezoneStatus.SetFont(&m_uiFont);
 m_timezoneModeCombo.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
  CRect(), this, 0x2428);
 m_timezoneModeCombo.SetFont(&m_uiFont);
 m_timezoneModeCombo.AddString(Localization::Get(L"timezone.mode_off"));
 m_timezoneModeCombo.AddString(Localization::Get(L"timezone.mode_auto"));
 m_timezoneModeCombo.AddString(Localization::Get(L"timezone.mode_manual"));
	m_timezoneKeyCombo.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
  CRect(), this, 0x2429);
 m_timezoneKeyCombo.SetFont(&m_uiFont);
 m_timezoneModeCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 20));
 m_timezoneKeyCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 20));
	m_btnTimezoneRefresh.Create(Localization::Get(L"timezone.refresh"),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x242A);
	m_btnTimezoneRefresh.SetFont(&m_uiFont, FALSE);
	m_btnTimezoneRefresh.SetVisualStyle(CModernButton::STYLE_GHOST);
	m_btnTimezoneRefresh.SetBackdropColor(UiTheme::Surface());
 m_languageStatus.Create(_T(""), WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX,
  CRect(), this, 0x2430);
 m_languageStatus.SetFont(&m_uiFont);
 const DWORD languageComboStyle = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL |
  CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS;
 m_languageModeCombo.Create(languageComboStyle, CRect(), this, 0x2431);
 m_languageTagCombo.Create(languageComboStyle, CRect(), this, 0x2432);
 for (CSoftCombo* combo : {&m_languageModeCombo, &m_languageTagCombo})
 {
  combo->SetFont(&m_uiFont);
  combo->SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 20));
 }
 m_languageModeCombo.AddString(Localization::Get(L"timezone.mode_off"));
 m_languageModeCombo.AddString(Localization::Get(L"process_language.mode_auto"));
 m_languageModeCombo.AddString(Localization::Get(L"process_language.mode_manual"));
 m_languageTagCombo.AddString(L"\x7B80\x4F53\x4E2D\x6587");
 m_languageTagCombo.AddString(L"English (US)");
 m_btnLanguageRefresh.Create(Localization::Get(L"timezone.refresh"),
  WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x2433);
 m_btnLanguageRefresh.SetFont(&m_uiFont, FALSE);
 m_btnLanguageRefresh.SetVisualStyle(CModernButton::STYLE_GHOST);
 m_btnLanguageRefresh.SetBackdropColor(UiTheme::Surface());
 PopulateTimezoneKeys();
 RefreshTimezoneControls();
 m_processLoadingIndicator.Create(this, 0x2418);
 m_processLoadingIndicator.SetAngle(0.0f);
 RefreshQuickProfileCombo();
	SetProcessesExpanded(TRUE);
	if (m_windowFinderToolTip.Create(this, TTS_ALWAYSTIP | TTS_NOPREFIX))
	{
		m_windowFinderToolTip.AddTool(
			&m_btnWindowFinder,
			Localization::Get(_T("page3.finder_tip")));
		m_windowFinderToolTip.SetMaxTipWidth(UiTheme::ScaleForWindow(m_hWnd, 320));
		m_windowFinderToolTip.AddTool(&m_processSearch, Localization::Get(L"process.filter"));
		m_windowFinderToolTip.AddTool(&m_btnLatencyProbe, _T("延迟测速"));
		m_windowFinderToolTip.AddTool(&m_languageModeCombo,
			Localization::Get(L"process_language.hint"));
		m_windowFinderToolTip.AddTool(&m_languageTagCombo,
			Localization::Get(L"process_language.hint"));
		m_windowFinderToolTip.AddTool(&m_timezoneModeCombo,
			Localization::Get(L"timezone.new_process_hint"));
		m_windowFinderToolTip.AddTool(&m_timezoneKeyCombo,
			Localization::Get(L"timezone.new_process_hint"));
		m_windowFinderToolTip.AddTool(&m_btnTimezoneRefresh,
			Localization::Get(L"timezone.new_process_hint"));
	}
	// 资源模板为兼容旧版本仍可能带有单选样式，初始化时统一启用多选。
	// Clip the list background against the overlaid empty-results label.
	m_ListCtrl.ModifyStyle(LVS_SINGLESEL, WS_CLIPSIBLINGS);
	m_ListCtrl.EnableSnapshotAccessibility();

	m_ListCtrl.InsertColumn(0, _T("PID"), 0, 50);
	m_ListCtrl.InsertColumn(1, Localization::Get(_T("page3.column_process")), 0, 180);
	m_ListCtrl.InsertColumn(2, Localization::Get(_T("page3.column_started")), 0, 150);
	m_ListCtrl.InsertColumn(3, Localization::Get(_T("page3.column_path")), 0, 200);

	DWORD dwStyle = m_ListCtrl.GetExtendedStyle();
	dwStyle |= LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER;
	m_ListCtrl.SetExtendedStyle(dwStyle);

	DebugPrivilege(SE_DEBUG_NAME, TRUE);

	SetTimer(TIMER_PSLIST, 2000, NULL);

	m_ListCtrl.ThrowUnhandledMessage(TRUE);

	// snapshot for adaptive layout
	CRect rcClient;
	GetClientRect(&rcClient);
	m_szInit = rcClient.Size();

	if (m_ListCtrl.GetSafeHwnd())
	{
		CRect rc;
		m_ListCtrl.GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcListInit = rc;
	}
	if (CWnd *pBtn = GetDlgItem(IDC_INJECTDLL))
	{
		CRect rc;
		pBtn->GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcBtnInjectInit = rc;
	}
	if (CWnd *pHint = GetDlgItem(IDC_HINT_DROPFILE))
	{
		CRect rc;
		pHint->GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcHintInit = rc;
	}

	// Do not call a message handler directly from WM_INITDIALOG: MFC's
	// OnSize base implementation calls Default() for the *current* message,
	// which would dispatch WM_INITDIALOG again and recurse until stack overflow.
	LayoutProcessPage();
	return TRUE;
}

static AppLaunchResult LaunchElevatedAndProxy(
	HWND ownerWindow,
	LPCTSTR targetPath,
	LPCTSTR commandLine,
	LPCTSTR workingDirectory,
	DWORD& launchedPid,
	ULONGLONG& launchedTime,
	bool fixedRoute)
{
	launchedPid = 0;
	launchedTime = 0;
	if (!targetPath || !commandLine ||
		_tcslen(targetPath) >= PROXYLANE_ELEVATED_TARGET_CCH ||
		_tcslen(commandLine) >= PROXYLANE_ELEVATED_COMMAND_CCH ||
		(workingDirectory &&
		 _tcslen(workingDirectory) >= PROXYLANE_ELEVATED_DIRECTORY_CCH))
	{
		return APP_LAUNCH_INVALID_TARGET;
	}
	std::wstring elevatedCommandLine(commandLine);
	if (!BrowserLaunchWatch::EnsureElevatedBrowserLaunchSwitch(targetPath, elevatedCommandLine) ||
		elevatedCommandLine.size() >= PROXYLANE_ELEVATED_COMMAND_CCH)
	{
		return APP_LAUNCH_INVALID_TARGET;
	}

	IProxyReceptionCentre* receptionCentre = NULL;
	char pipeName[PROXYLANE_ELEVATED_PIPE_CCH] = { 0 };
	if (!g_GlobalProxy ||
		!(receptionCentre = g_GlobalProxy->GetPRCInstance()) ||
		!receptionCentre->GetPRCPipeName(pipeName, _countof(pipeName)))
	{
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}

	const WCHAR* wideFields[] =
	{
		targetPath,
		elevatedCommandLine.c_str(),
		workingDirectory ? workingDirectory : L""
	};
	std::vector<BYTE> utf8Fields[_countof(wideFields)];
	const DWORD utf8ConversionFlags = IsVistaOrLater()
		? WC_ERR_INVALID_CHARS
		: 0;
	for (size_t index = 0; index < _countof(wideFields); ++index)
	{
		const int wideLength = static_cast<int>(wcslen(wideFields[index]));
		if (!wideLength)
			continue;
		const int utf8Length = WideCharToMultiByte(
			CP_UTF8,
			utf8ConversionFlags,
			wideFields[index],
			wideLength,
			NULL,
			0,
			NULL,
			NULL);
		if (utf8Length <= 0)
			return APP_LAUNCH_ELEVATED_HELPER_FAILED;
		utf8Fields[index].resize(utf8Length);
		if (WideCharToMultiByte(
			CP_UTF8,
			utf8ConversionFlags,
			wideFields[index],
			wideLength,
			reinterpret_cast<char*>(&utf8Fields[index][0]),
			utf8Length,
			NULL,
			NULL) != utf8Length)
		{
			return APP_LAUNCH_ELEVATED_HELPER_FAILED;
		}
	}

	const size_t pipeNameLength = strlen(pipeName);
	const size_t wireSize = sizeof(ProxyLaneElevatedLaunchWireHeader) +
		utf8Fields[0].size() + utf8Fields[1].size() + utf8Fields[2].size() +
		pipeNameLength;
	if (wireSize > PROXYLANE_ELEVATED_MAX_WIRE_BYTES || wireSize > MAXDWORD)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	ProxyLaneElevatedLaunchWireHeader header = { 0 };
	header.magic = PROXYLANE_ELEVATED_REQUEST_MAGIC;
	header.version = PROXYLANE_ELEVATED_REQUEST_VERSION;
	header.headerSize = sizeof(header);
	header.totalSize = static_cast<DWORD>(wireSize);
	header.targetPathBytes = static_cast<DWORD>(utf8Fields[0].size());
	header.commandLineBytes = static_cast<DWORD>(utf8Fields[1].size());
	header.workingDirectoryBytes = static_cast<DWORD>(utf8Fields[2].size());
	header.pipeNameBytes = static_cast<DWORD>(pipeNameLength);
	header.flags = fixedRoute ? PROXYLANE_ELEVATED_FIXED_ROUTE : 0;

	std::vector<BYTE> wireRequest(wireSize);
	size_t wireOffset = 0;
	memcpy(&wireRequest[wireOffset], &header, sizeof(header));
	wireOffset += sizeof(header);
	for (size_t index = 0; index < _countof(utf8Fields); ++index)
	{
		if (!utf8Fields[index].empty())
		{
			memcpy(&wireRequest[wireOffset], &utf8Fields[index][0], utf8Fields[index].size());
			wireOffset += utf8Fields[index].size();
		}
	}
	memcpy(&wireRequest[wireOffset], pipeName, pipeNameLength);

	const size_t encodedLength = ProxyLaneBase64UrlEncodedLength(wireRequest.size());
	CStringA encodedRequest;
	char* encodedBuffer = encodedRequest.GetBuffer(static_cast<int>(encodedLength));
	size_t actualEncodedLength = 0;
	if (!ProxyLaneBase64UrlEncode(
		&wireRequest[0],
		wireRequest.size(),
		encodedBuffer,
		encodedLength + 1,
		&actualEncodedLength) || actualEncodedLength != encodedLength)
	{
		encodedRequest.ReleaseBuffer(0);
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}
	encodedRequest.ReleaseBuffer(static_cast<int>(actualEncodedLength));

	CString hookPath = GetProxyLaneHookModulePath(ProcessArchitecture::CurrentModule());
	if (hookPath.IsEmpty()) return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	if (hookPath.Find(_T(',')) >= 0)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	const DWORD hookAttributes = GetFileAttributes(hookPath);
	if (hookAttributes == INVALID_FILE_ATTRIBUTES ||
		(hookAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}

	CString rundllPath = ChooseRundll32(GetCurrentProcess());
	if (rundllPath.IsEmpty()) return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	CString encodedRequestWide;
	WCHAR* encodedWideBuffer = encodedRequestWide.GetBuffer(encodedRequest.GetLength());
	const int convertedLength = MultiByteToWideChar(
		CP_ACP,
		0,
		encodedRequest,
		encodedRequest.GetLength(),
		encodedWideBuffer,
		encodedRequest.GetLength());
	encodedRequestWide.ReleaseBuffer(convertedLength > 0 ? convertedLength : 0);
	if (convertedLength <= 0)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	CString parameters;
	parameters.Format(
		_T("\"%s\",ElevatedLaunch --request=%s"),
		(LPCTSTR)hookPath,
		(LPCTSTR)encodedRequestWide);

	SHELLEXECUTEINFO shellInfo = { 0 };
	shellInfo.cbSize = sizeof(shellInfo);
	shellInfo.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
	shellInfo.hwnd = ownerWindow;
	shellInfo.lpVerb = _T("runas");
	shellInfo.lpFile = rundllPath;
	shellInfo.lpParameters = parameters;
	shellInfo.nShow = SW_HIDE;

	if (!ShellExecuteEx(&shellInfo))
	{
		return GetLastError() == ERROR_CANCELLED
			? APP_LAUNCH_UAC_CANCELLED
			: APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}
	if (!shellInfo.hProcess)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	const DWORD waitResult = WaitForSingleObject(shellInfo.hProcess, INFINITE);
	DWORD helperExitCode = PROXYLANE_ELEVATED_INTERNAL_ERROR;
	const BOOL gotExitCode = waitResult == WAIT_OBJECT_0 &&
		GetExitCodeProcess(shellInfo.hProcess, &helperExitCode);
	if (gotExitCode && helperExitCode == PROXYLANE_ELEVATED_SUCCESS)
	{
		// Keep the helper handle alive while matching its immediate child.
		// A process name alone is not a safe launch identity.
		const DWORD helperPid = GetProcessId(shellInfo.hProcess);
		const ULONGLONG helperTime = ProcessActions::CreationTime(shellInfo.hProcess);
		list<_myPROCESSINFO> processes;
		GetProcessList(processes);
		for (list<_myPROCESSINFO>::const_iterator it = processes.begin(); it != processes.end(); ++it)
		{
			if (helperPid && helperTime && it->parentPid == helperPid && it->hasStartTime &&
				it->startTimeValue >= helperTime && _tcsicmp(it->propath, targetPath) == 0)
			{
				launchedPid = it->pid;
				launchedTime = it->startTimeValue;
				break;
			}
		}
	}
	CloseHandle(shellInfo.hProcess);
	if (!gotExitCode)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	if (helperExitCode == PROXYLANE_ELEVATED_SUCCESS)
		return APP_LAUNCH_SUCCESS;
	if (helperExitCode == PROXYLANE_ELEVATED_INVALID_TARGET)
		return APP_LAUNCH_INVALID_TARGET;
	if (helperExitCode == PROXYLANE_ELEVATED_INJECTION_FAILED)
		return APP_LAUNCH_INJECTION_FAILED;
	if (helperExitCode == PROXYLANE_ELEVATED_CREATE_FAILED)
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	return APP_LAUNCH_ELEVATED_HELPER_FAILED;
}

BOOL CPage3::PreTranslateMessage(MSG* message)
{
	if (message && message->message == WM_LBUTTONDOWN && message->hwnd != m_launchPanel.GetSafeHwnd())
		m_launchPanel.FinishOrganizing();
	if (message && m_quickNodeCombo.HandleDropdownListMouseMessage(*message))
		return TRUE;
	if (message && m_windowFinderToolTip.GetSafeHwnd())
		m_windowFinderToolTip.RelayEvent(message);

	if (message && m_btnWindowFinder.IsTracking() &&
		(message->message == WM_KEYDOWN || message->message == WM_SYSKEYDOWN) &&
		message->wParam == VK_ESCAPE)
	{
		m_btnWindowFinder.CancelTracking();
		return TRUE;
	}

	if (!message || !m_ListCtrl.GetSafeHwnd() || message->hwnd != m_ListCtrl.m_hWnd)
		return CModernDialog::PreTranslateMessage(message);
	if (message->message == WM_LBUTTONDOWN || message->message == WM_RBUTTONDOWN ||
		message->message == WM_MBUTTONDOWN || message->message == WM_KEYDOWN)
		CancelLaunchSelection();

	if (message->message == WM_LBUTTONDOWN
		|| message->message == WM_RBUTTONDOWN
		|| message->message == WM_MBUTTONDOWN)
	{
		// 鼠标重新定位后，下一次字符输入应当开始新的搜索。
		m_processNameSearchText.Empty();
		m_processNameSearchTick = 0;
		return CModernDialog::PreTranslateMessage(message);
	}

	if (message->message != WM_CHAR)
		return CModernDialog::PreTranslateMessage(message);

	TCHAR inputCharacter = static_cast<TCHAR>(message->wParam);
	DWORD currentTick = GetTickCount();
	const DWORD searchTimeout = 1500;
	if (m_processNameSearchTick == 0
		|| currentTick - m_processNameSearchTick > searchTimeout)
	{
		m_processNameSearchText.Empty();
	}
	m_processNameSearchTick = currentTick;

	if (inputCharacter == VK_ESCAPE)
	{
		m_processNameSearchText.Empty();
		m_processNameSearchTick = 0;
		return TRUE;
	}

	if (inputCharacter == VK_BACK)
	{
		if (!m_processNameSearchText.IsEmpty())
			m_processNameSearchText.Delete(m_processNameSearchText.GetLength() - 1);
		if (!m_processNameSearchText.IsEmpty())
			SelectFirstProcessByNamePrefix(m_processNameSearchText);
		return TRUE;
	}

	if (inputCharacter < _T(' ')
		|| (GetKeyState(VK_CONTROL) & 0x8000) != 0
		|| (GetKeyState(VK_MENU) & 0x8000) != 0)
	{
		return CModernDialog::PreTranslateMessage(message);
	}

	m_processNameSearchText.AppendChar(inputCharacter);
	SelectFirstProcessByNamePrefix(m_processNameSearchText);
	// 阻止列表控件继续按第一列 PID 执行默认增量搜索。
	return TRUE;
}

BOOL CPage3::SelectFirstProcessByNamePrefix(const CString& prefix)
{
	if (prefix.IsEmpty())
		return FALSE;

	for (int item = 0; item < m_ListCtrl.GetItemCount(); ++item)
	{
		DWORD pid = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
		if (process == m_processSortData.end())
			continue;

		CString processName(process->second.proname);
		if (processName.GetLength() < prefix.GetLength()
			|| processName.Left(prefix.GetLength()).CompareNoCase(prefix) != 0)
		{
			continue;
		}

		// 键盘定位表示一次新的目标选择，不保留此前的多选状态。
		m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
		m_ListCtrl.SetItemState(
			item,
			LVIS_SELECTED | LVIS_FOCUSED,
			LVIS_SELECTED | LVIS_FOCUSED);
		m_ListCtrl.SetSelectionMark(item);
		m_ListCtrl.EnsureVisible(item, FALSE);
		return TRUE;
	}
	return FALSE;
}

BEGIN_MESSAGE_MAP(CPage3, CModernDialog)
 ON_EN_CHANGE(0x2410, &CPage3::OnProcessFilterChanged)
 ON_BN_CLICKED(0x2411, &CPage3::OnProcessFilterChanged)
 ON_CBN_DROPDOWN(0x2415, &CPage3::OnQuickProfileDropdown)
 ON_CBN_SELCHANGE(0x2415, &CPage3::OnQuickProfileSelChange)
 ON_CBN_DROPDOWN(0x2416, &CPage3::OnQuickNodeDropdown)
 ON_CBN_SELCHANGE(0x2416, &CPage3::OnQuickNodeSelChange)
 ON_BN_CLICKED(0x2417, &CPage3::OnLatencyProbeClicked)
	ON_BN_CLICKED(0x2441, &CPage3::OnShowAllProcesses)
	ON_BN_CLICKED(0x2442, &CPage3::OnLaunchFromEmpty)
	ON_BN_CLICKED(0x2443, &CPage3::OnExitCheck)
	ON_BN_CLICKED(0x2444, &CPage3::OnBrowseChains)
	ON_CBN_SELCHANGE(0x2428, &CPage3::OnTimezoneModeSelChange)
	ON_CBN_SELCHANGE(0x2429, &CPage3::OnTimezoneKeySelChange)
	ON_BN_CLICKED(0x242A, &CPage3::OnTimezoneRefreshClicked)
	ON_MESSAGE(WM_TIMEZONE_PROBE_RESULT, &CPage3::OnTimezoneProbeResult)
	ON_MESSAGE(WM_LANGUAGE_PROBE_EXPIRED, &CPage3::OnLanguageProbeExpired)
	ON_CBN_SELCHANGE(0x2431, &CPage3::OnLanguageSelectionChanged)
	ON_CBN_SELCHANGE(0x2432, &CPage3::OnLanguageSelectionChanged)
	ON_BN_CLICKED(0x2433, &CPage3::OnLanguageRefreshClicked)
	ON_WM_SHOWWINDOW()
	ON_WM_DESTROY()
	ON_MESSAGE(WM_PROCESS_LIST_REQUEST, &CPage3::OnProcessListRequest)
	ON_MESSAGE(ProcessListAccessibility::ChangedMessage, &CPage3::OnProcessAccessibilityChanged)
	ON_MESSAGE(ProcessListAccessibility::RequestMessage, &CPage3::OnProcessAccessibilityRequest)
	ON_WM_SIZE()
	ON_BN_CLICKED(IDC_INJECTDLL, &CPage3::OnBnClickedInjectdll)
	ON_BN_CLICKED(IDC_SELECT_APP, &CPage3::OnBnClickedSelectApp)
	ON_BN_CLICKED(IDC_TERMINATE_PROCESS, &CPage3::OnBnClickedTerminateProcess)
	ON_NOTIFY(LVN_ITEMCHANGED, IDC_PSLIST, &CPage3::OnProcessSelectionChanged)
	ON_NOTIFY(NM_CLICK, IDC_PSLIST, &CPage3::OnProcessListClick)
	ON_NOTIFY(LVN_COLUMNCLICK, IDC_PSLIST, &CPage3::OnLvnColumnClickProcessList)
	ON_NOTIFY(NM_CUSTOMDRAW, IDC_PSLIST, &CPage3::OnNMCustomdrawProcessList)
	ON_MESSAGE(WM_LAUNCH_PANEL_TILE, &CPage3::OnLaunchPanelTile)
	ON_MESSAGE(WM_LAUNCH_PANEL_PROFILE, &CPage3::OnLaunchPanelProfile)
	ON_MESSAGE(WM_LAUNCH_PANEL_EDIT, &CPage3::OnLaunchPanelEdit)
	ON_MESSAGE(WM_LAUNCH_PANEL_SHORTCUT, &CPage3::OnLaunchPanelShortcut)
	ON_MESSAGE(WM_LAUNCH_PANEL_BINDING, &CPage3::OnLaunchPanelBinding)
	ON_BN_CLICKED(IDC_PROCESS_TOGGLE, &CPage3::OnBnClickedProcessToggle)
	ON_BN_CLICKED(IDC_STOP_PROXY_APP, &CPage3::OnBnClickedStopProxy)
	ON_BN_CLICKED(IDC_TEST_PROXY_APP, &CPage3::OnBnClickedTestProxy)
	ON_MESSAGE(WM_RECENT_APPLICATIONS_CHANGED, &CPage3::OnRecentApplicationsChanged)
	ON_MESSAGE(WM_WINDOW_FINDER_BEGIN, &CPage3::OnWindowFinderBegin)
	ON_MESSAGE(WM_WINDOW_FINDER_UPDATE, &CPage3::OnWindowFinderUpdate)
	ON_MESSAGE(WM_WINDOW_FINDER_COMPLETE, &CPage3::OnWindowFinderComplete)
	ON_MESSAGE(WM_WINDOW_FINDER_CANCEL, &CPage3::OnWindowFinderCancel)
	ON_MESSAGE(WM_LATENCY_PROGRESS, &CPage3::OnLatencyProgress)
	ON_MESSAGE(WM_NODE_LATENCY_REFRESH, &CPage3::OnLatencyRefresh)
	ON_WM_TIMER()
END_MESSAGE_MAP()


// CPage3 消息处理程序

void CPage3::OnSize(UINT nType, int cx, int cy)
{
	CModernDialog::OnSize(nType, cx, cy);
	LayoutProcessPage();
}

void CPage3::LayoutQuickProfileControls()
{
	if (!GetSafeHwnd() || !m_quickProfileCombo.GetSafeHwnd())
		return;
	CRect rcClient;
	GetClientRect(&rcClient);
	if (rcClient.Width() <= 0 || rcClient.Height() <= 0)
		return;

	const int margin = UiTheme::ScaleForWindow(m_hWnd, 8);
	const int gap = UiTheme::ScaleForWindow(m_hWnd, 6);
	const int comboHeight = UiTheme::ScaleForWindow(m_hWnd, 28);
	const int comboTop = UiTheme::ScaleForWindow(m_hWnd, 8);
	const bool showNodeCombo = m_quickNodeCombo.GetSafeHwnd() && (m_quickNodeCombo.GetStyle() & WS_VISIBLE) != 0;
	const int latencyButtonSize = UiTheme::ScaleForWindow(m_hWnd, 28);
	const int selected = m_quickProfileCombo.GetCurSel();
	const bool chain = showNodeCombo && selected >= 0 && selected < (int)m_quickGroups.size() &&
		m_quickGroups[selected].kind == QuickGroupItem::CHAIN_GROUP;
	const bool canBrowse = std::any_of(m_quickGroups.begin(), m_quickGroups.end(),
		[](const QuickGroupItem& item) { return item.kind == QuickGroupItem::CHAIN_GROUP; });
	const int exitWidth = UiTheme::ScaleForWindow(m_hWnd, 88);
	const int browseWidth = UiTheme::ScaleForWindow(m_hWnd, 94);
	int comboRight = rcClient.right - margin - (showNodeCombo ? latencyButtonSize + gap : 0);
	if (canBrowse) comboRight -= browseWidth + gap;
	if (chain) comboRight -= exitWidth + gap;
	m_btnExitCheck.ShowWindow(chain ? SW_SHOWNA : SW_HIDE);
	m_btnBrowseChains.ShowWindow(canBrowse ? SW_SHOWNA : SW_HIDE);
	if (canBrowse) m_btnBrowseChains.MoveWindow(comboRight + gap, comboTop, browseWidth, comboHeight);
	if (chain)
		m_btnExitCheck.MoveWindow(comboRight + browseWidth + 2 * gap, comboTop, exitWidth, comboHeight);
	if (m_btnLatencyProbe.GetSafeHwnd())
	{
		m_btnLatencyProbe.ShowWindow(showNodeCombo ? SW_SHOWNA : SW_HIDE);
		m_btnLatencyProbe.EnableWindow(showNodeCombo && m_quickNodeCombo.IsWindowEnabled());
		if (showNodeCombo)
			m_btnLatencyProbe.MoveWindow(rcClient.right - margin - latencyButtonSize, comboTop, latencyButtonSize, comboHeight);
	}

	int leftmostControl = comboRight;
	if (showNodeCombo)
	{
		const int totalWidth = min(min(UiTheme::ScaleForWindow(m_hWnd, 480),
			max(UiTheme::ScaleForWindow(m_hWnd, 220), comboRight - UiTheme::ScaleForWindow(m_hWnd, 120))),
			max(UiTheme::ScaleForWindow(m_hWnd, 300), rcClient.Width() * 62 / 100));
		const int profileWidth = max(UiTheme::ScaleForWindow(m_hWnd, 88), (totalWidth - gap) / 3);
		const int nodeWidth = totalWidth - gap - profileWidth;
		const int nodeLeft = comboRight - nodeWidth;
		const int profileLeft = nodeLeft - gap - profileWidth;

		m_quickProfileCombo.MoveWindow(profileLeft, comboTop, profileWidth, UiTheme::ScaleForWindow(m_hWnd, 240));
		m_quickProfileCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 22));
		m_quickProfileCombo.SetDroppedWidth(max(profileWidth, UiTheme::ScaleForWindow(m_hWnd, 280)));

		CRect nodeScreen(nodeLeft, comboTop, nodeLeft + nodeWidth, comboTop + comboHeight);
		ClientToScreen(&nodeScreen);
		int maxDropHeight = UiTheme::ScaleForWindow(m_hWnd, 360);
		if (CWnd* root = GetAncestor(GA_ROOT))
		{
			CRect rootClient;
			root->GetClientRect(&rootClient);
			root->ClientToScreen(&rootClient);
			maxDropHeight = max(UiTheme::ScaleForWindow(m_hWnd, 100),
				static_cast<int>(rootClient.bottom - nodeScreen.bottom - margin));
		}

		const int rowHeight = UiTheme::ScaleForWindow(m_hWnd, 34);
		const int maxVisibleRows = max(3, (maxDropHeight - UiTheme::ScaleForWindow(m_hWnd, 4)) / max(1, rowHeight));
		m_quickNodeCombo.MoveWindow(nodeLeft, comboTop, nodeWidth, comboHeight + maxDropHeight);
		m_quickNodeCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 22));
		m_quickNodeCombo.SetItemHeight(0, rowHeight);
#ifndef CB_SETMINVISIBLE
#define CB_SETMINVISIBLE 0x1701
#endif
		m_quickNodeCombo.SendMessage(CB_SETMINVISIBLE, static_cast<WPARAM>(maxVisibleRows), 0);
		m_quickNodeCombo.SetDroppedWidth(max(nodeWidth, UiTheme::ScaleForWindow(m_hWnd, 340)));
		leftmostControl = profileLeft;
	}
	else
	{
		const int comboWidth = min(UiTheme::ScaleForWindow(m_hWnd, 230),
			max(UiTheme::ScaleForWindow(m_hWnd, 150), rcClient.Width() / 3));
		const int comboLeft = comboRight - comboWidth;
		m_quickProfileCombo.MoveWindow(comboLeft, comboTop, comboWidth, UiTheme::ScaleForWindow(m_hWnd, 240));
		m_quickProfileCombo.SetItemHeight(-1, UiTheme::ScaleForWindow(m_hWnd, 22));
		m_quickProfileCombo.SetDroppedWidth(max(comboWidth, UiTheme::ScaleForWindow(m_hWnd, 280)));
		leftmostControl = comboLeft;
	}

	int reservedLeft = leftmostControl - UiTheme::ScaleForWindow(m_hWnd, 10);
	if (m_quickProfileLabel.GetSafeHwnd())
	{
		CString labelText;
		m_quickProfileLabel.GetWindowText(labelText);
		CClientDC dc(&m_quickProfileLabel);
		CFont* oldFont = dc.SelectObject(&m_uiFont);
		const int labelWidth = dc.GetTextExtent(labelText).cx + UiTheme::ScaleForWindow(m_hWnd, 8);
		dc.SelectObject(oldFont);
		const int labelLeft = leftmostControl - gap - labelWidth;
		const BOOL showLabel = labelLeft > UiTheme::ScaleForWindow(m_hWnd, 160);
		m_quickProfileLabel.ShowWindow(showLabel ? SW_SHOWNA : SW_HIDE);
		if (showLabel)
		{
			m_quickProfileLabel.MoveWindow(labelLeft, comboTop, labelWidth, comboHeight);
			reservedLeft = labelLeft - UiTheme::ScaleForWindow(m_hWnd, 10);
		}
	}

	if (CWnd* title = GetDlgItem(IDC_STATIC_PAGE_TITLE))
	{
		CRect titleRect;
		title->GetWindowRect(&titleRect);
		ScreenToClient(&titleRect);
		const int maxTitleWidth = max(UiTheme::ScaleForWindow(m_hWnd, 80), reservedLeft - titleRect.left);
		if (titleRect.Width() > maxTitleWidth)
			title->MoveWindow(titleRect.left, titleRect.top, maxTitleWidth, titleRect.Height());
	}
}

void CPage3::PopulateTimezoneKeys()
{
	if (!m_timezoneKeyCombo.GetSafeHwnd())
		return;
	m_timezoneKeyCombo.ResetContent();
	m_timezoneKeys.clear();
	struct TimezoneItem
	{
		CString key;
		CString display;
		LONG bias = 0;
		DWORD registryOrder = 0;
	};
	std::vector<TimezoneItem> items;
	HKEY root = NULL;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
		L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones", 0,
		KEY_ENUMERATE_SUB_KEYS, &root) != ERROR_SUCCESS)
		return;
	using ConvertTime = BOOL (WINAPI*)(const DYNAMIC_TIME_ZONE_INFORMATION*, const SYSTEMTIME*, LPSYSTEMTIME);
	const auto convertTime = reinterpret_cast<ConvertTime>(
		GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SystemTimeToTzSpecificLocalTimeEx"));
	SYSTEMTIME utc = {};
	FILETIME utcFile = {};
	GetSystemTime(&utc);
	SystemTimeToFileTime(&utc, &utcFile);
	const ULONGLONG utcTicks = (static_cast<ULONGLONG>(utcFile.dwHighDateTime) << 32) | utcFile.dwLowDateTime;
	for (DWORD index = 0;; ++index)
	{
		WCHAR name[128] = {};
		DWORD length = _countof(name);
		if (RegEnumKeyExW(root, index, name, &length, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
			break;
		HKEY zone = NULL;
		CString path = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\";
		path += name;
		TimezoneItem item;
		item.key = name;
		item.display = name;
		item.registryOrder = index;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE, &zone) == ERROR_SUCCESS)
		{
			WCHAR value[256] = {};
			DWORD type = 0;
			DWORD bytes = sizeof(value);
			if (RegQueryValueExW(zone, L"Display", NULL, &type,
				reinterpret_cast<LPBYTE>(value), &bytes) == ERROR_SUCCESS &&
				type == REG_SZ && value[0])
				item.display = value;

			struct TziData
			{
				LONG bias;
				LONG standardBias;
				LONG daylightBias;
				SYSTEMTIME standardDate;
				SYSTEMTIME daylightDate;
			};
			TziData tzi = {};
			bytes = sizeof(tzi);
			if (RegQueryValueExW(zone, L"TZI", NULL, &type,
				reinterpret_cast<LPBYTE>(&tzi), &bytes) == ERROR_SUCCESS &&
				type == REG_BINARY && bytes >= sizeof(tzi))
			{
				item.bias = tzi.bias + tzi.standardBias;
				DYNAMIC_TIME_ZONE_INFORMATION zone = {};
				zone.Bias = tzi.bias;
				zone.StandardBias = tzi.standardBias;
				zone.DaylightBias = tzi.daylightBias;
				zone.StandardDate = tzi.standardDate;
				zone.DaylightDate = tzi.daylightDate;
				wcsncpy_s(zone.TimeZoneKeyName, name, _TRUNCATE);
				SYSTEMTIME local = {};
				FILETIME localFile = {};
				if (convertTime && convertTime(&zone, &utc, &local) && SystemTimeToFileTime(&local, &localFile))
				{
					const ULONGLONG localTicks = (static_cast<ULONGLONG>(localFile.dwHighDateTime) << 32) | localFile.dwLowDateTime;
					item.bias = static_cast<LONG>((static_cast<LONGLONG>(utcTicks) -
						static_cast<LONGLONG>(localTicks)) / (60LL * 10000000));
				}
			}
			RegCloseKey(zone);
		}
		items.push_back(item);
	}
	RegCloseKey(root);

	// Bias is minutes west of UTC. Sort by the offset currently in effect.
	std::sort(items.begin(), items.end(), [](const TimezoneItem& left, const TimezoneItem& right) {
		if (left.bias != right.bias)
			return left.bias > right.bias;
		const int displayOrder = left.display.CompareNoCase(right.display);
		if (displayOrder != 0)
			return displayOrder < 0;
		return left.registryOrder < right.registryOrder;
	});
	for (const TimezoneItem& item : items)
	{
		const CString iana = TimezoneCatalog::GetRepresentativeIana(item.key);
		m_timezoneKeyCombo.AddString(iana.IsEmpty() ? item.display : item.display + L" [" + iana + L"]");
		m_timezoneKeys.push_back(item.key);
	}
}

void CPage3::RefreshTimezoneControls()
{
	if (!m_timezoneModeCombo.GetSafeHwnd())
		return;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	int mode = TIMEZONE_MODE_OFF;
	CString key;
	if (!settings->GetTimezoneForProfile(profile, mode, key))
		mode = TIMEZONE_MODE_OFF;
	m_syncingTimezone = TRUE;
	m_timezoneModeCombo.SetCurSel(mode >= 0 && mode <= TIMEZONE_MODE_MANUAL ? mode : TIMEZONE_MODE_OFF);
	int keySel = CB_ERR;
	for (size_t i = 0; i < m_timezoneKeys.size(); ++i)
		if (m_timezoneKeys[i].CompareNoCase(key) == 0)
		{
			keySel = static_cast<int>(i);
			break;
		}
	m_timezoneKeyCombo.SetCurSel(keySel);
	const bool showKey = mode == TIMEZONE_MODE_MANUAL;
	const bool showRefresh = mode == TIMEZONE_MODE_AUTO && running;
	const bool layoutChanged = (m_timezoneKeyCombo.GetStyle() & WS_VISIBLE) != (showKey ? WS_VISIBLE : 0) ||
		(m_btnTimezoneRefresh.GetStyle() & WS_VISIBLE) != (showRefresh ? WS_VISIBLE : 0);
	m_timezoneKeyCombo.ShowWindow(showKey ? SW_SHOWNA : SW_HIDE);
	m_btnTimezoneRefresh.ShowWindow(showRefresh ? SW_SHOWNA : SW_HIDE);
	CString system = Localization::Get(L"timezone.status_off");
	ProxyTimezonePayload systemZone = {};
	CString systemDisplay;
	if (TimezoneCatalog::LoadSystem(systemZone) &&
		TimezoneCatalog::GetDisplay(systemZone.timeZoneKeyName, systemDisplay))
		system += L" (" + systemDisplay + L")";
	CString status = system;
	if (mode == TIMEZONE_MODE_MANUAL)
	{
		ProxyTimezonePayload manual = {};
		if (keySel != CB_ERR && TimezoneCatalog::Load(key, manual))
		{
			CString display;
			m_timezoneKeyCombo.GetLBText(keySel, display);
			status.Format(Localization::Get(L"timezone.status_manual"), static_cast<LPCTSTR>(display));
		}
		else if (!key.IsEmpty())
			status += Localization::Get(L"timezone.invalid_key");
	}
	else if (mode == TIMEZONE_MODE_AUTO)
	{
		if (!running)
			status += Localization::Get(L"timezone.waiting");
		else
		{
			if (!m_timezoneAutoStartedTick)
				StartTimezoneProbe();
			if (m_timezoneAutoReady)
				status.Format(Localization::Get(L"timezone.status_auto_ready"),
					static_cast<LPCTSTR>(m_timezoneAutoDisplay));
			if (m_timezoneAutoDirect)
				status += Localization::Get(L"timezone.direct");
			else if (m_timezoneAutoFailed)
				status += Localization::Get(L"timezone.status_auto_failed");
			else if ((m_timezoneProbeRunning || !m_timezoneAutoStartedTick))
				status += Localization::Get(L"timezone.status_auto");
		}
	}
	m_timezoneStatus.ShowWindow(SW_SHOWNA);
	m_timezoneStatus.SetWindowText(status);
	m_syncingTimezone = FALSE;
	RefreshLanguageControls();
	if (layoutChanged && m_processLoadingIndicator.GetSafeHwnd()) LayoutProcessPage();
}

void CPage3::RefreshLanguageControls()
{
	if (!m_languageModeCombo.GetSafeHwnd() || !g_MainTab) return;
	auto settings = g_MainTab->GetPage1();
	if (!settings) return;
	const bool running = g_MainTab->IsProxyRunning() != FALSE;
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	int mode = 0;
	CString tag;
	const BOOL available = settings->GetLanguageForProfile(profile, mode, tag);
	m_syncingLanguage = TRUE;
	m_languageModeCombo.EnableWindow(available);
	m_languageModeCombo.SetCurSel(mode);
	m_languageTagCombo.SetCurSel(tag == L"zh-CN" ? 0 : tag == L"en-US" ? 1 : -1);
	const bool showTag = mode == 2;
	const bool showRefresh = mode == 1 && running;
	const bool layoutChanged = ((m_languageTagCombo.GetStyle() & WS_VISIBLE) != 0) != showTag ||
		((m_btnLanguageRefresh.GetStyle() & WS_VISIBLE) != 0) != showRefresh;
	m_languageTagCombo.ShowWindow(showTag ? SW_SHOWNA : SW_HIDE);
	m_btnLanguageRefresh.ShowWindow(showRefresh ? SW_SHOWNA : SW_HIDE);
	if (running && mode == 1 && !m_timezoneAutoStartedTick)
		StartTimezoneProbe();
	m_btnLanguageRefresh.EnableWindow(!m_timezoneAutoDirect && !m_timezoneProbeRunning);
	const DWORD applied = running ? settings->GetProxyLanguage() : PROXY_LANGUAGE_SYSTEM;
	CString status = Localization::Get(L"process_language.system");
	if (applied || (mode == 2 && !tag.IsEmpty()))
	{
		CString name;
		m_languageTagCombo.GetLBText(applied ? static_cast<int>(applied) - 1 : m_languageTagCombo.GetCurSel(), name);
		status.Format(Localization::Get(mode == 1 ? L"process_language.status_auto" :
			L"process_language.status_manual"), static_cast<LPCTSTR>(name));
	}
	if (mode == 1)
	{
		if (!running) status += Localization::Get(L"timezone.waiting");
		else if (m_timezoneAutoDirect) status += Localization::Get(L"timezone.direct");
		else if (m_timezoneProbeRunning) status += Localization::Get(L"timezone.status_auto");
		else if (m_languageAutoFailed) status += Localization::Get(L"timezone.status_auto_failed");
	}
	else if (mode == 2 && tag.IsEmpty())
		status += Localization::Get(L"process_language.choose");
	m_languageStatus.SetWindowText(status);
	m_syncingLanguage = FALSE;
	if (layoutChanged && m_processLoadingIndicator.GetSafeHwnd()) LayoutProcessPage();
}

void CPage3::OnLanguageSelectionChanged()
{
	if (m_syncingLanguage || !g_MainTab) return;
	auto settings = g_MainTab->GetPage1();
	if (!settings) return;
	const CString profile = g_MainTab->IsProxyRunning() ?
		g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	int previous = 0;
	CString tag;
	if (!settings->GetLanguageForProfile(profile, previous, tag)) return;
	const int mode = m_languageModeCombo.GetCurSel();
	if (mode == 2)
	{
		const int selected = m_languageTagCombo.GetCurSel();
		if (selected == 0) tag = L"zh-CN";
		else if (selected == 1) tag = L"en-US";
		else if (previous == 1 && tag.IsEmpty())
		{
			const DWORD applied = settings->GetProxyLanguage();
			if (applied == PROXY_LANGUAGE_CHINESE) tag = L"zh-CN";
			else if (applied == PROXY_LANGUAGE_ENGLISH) tag = L"en-US";
		}
	}
	if (settings->SetLanguageForProfile(profile, mode, tag))
		OnTimezoneRouteChanged();
	else
		RefreshLanguageControls();
}

void CPage3::OnLanguageRefreshClicked()
{
	if (m_languageModeCombo.GetCurSel() == 1) OnTimezoneRouteChanged(TRUE);
}

LRESULT CPage3::OnLanguageProbeExpired(WPARAM, LPARAM)
{
	if (m_languageModeCombo.GetCurSel() == 1 && !m_timezoneProbeRunning)
	{
		m_timezoneAutoStartedTick = 0;
		RefreshTimezoneControls();
	}
	return 0;
}

void CPage3::OnTimezoneRouteChanged(BOOL forceProbe)
{
	++m_timezoneProbeGeneration;
	m_timezoneForceProbe = forceProbe;
	m_timezoneAutoStartedTick = 0;
	m_timezoneAutoFailed = FALSE;
	m_languageAutoFailed = FALSE;
	m_timezoneAutoDirect = FALSE;
	m_timezoneAutoReady = FALSE;
	m_timezoneAutoDisplay.Empty();
	RefreshTimezoneControls();
}

void CPage3::StartTimezoneProbe()
{
	if (!m_timezoneModeCombo.GetSafeHwnd()) return;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings) return;
	ProxyInfo routeProxy = {};
	ProxyChain routeChain;
	ULONGLONG routeRevision = 0;
	if (!settings->GetRuntimeTimezoneRoute(routeProxy, routeChain, routeRevision)) return;
	const CString profile = g_MainTab->GetRunningProfileName();
	int timezoneMode = 0, languageMode = 0;
	CString value;
	settings->GetTimezoneForProfile(profile, timezoneMode, value);
	settings->GetLanguageForProfile(profile, languageMode, value);
	const bool wantZone = timezoneMode == TIMEZONE_MODE_AUTO;
	const bool wantLanguage = languageMode == 1;
	if (!wantZone && !wantLanguage) return;

	const DWORD now = GetTickCount();
	const CString routeKey = TimezoneRouteKey(g_MainTab->GetRunningRecentProfileId(),
		settings->GetRunningTimezoneNode(), routeProxy, routeChain);
	auto live = [now](DWORD until) { return static_cast<LONG>(until - now) > 0; };
	m_timezoneProbeCache.erase(std::remove_if(m_timezoneProbeCache.begin(),
		m_timezoneProbeCache.end(), [&](const TimezoneProbeCacheEntry& entry) {
			return (!entry.payload.enabled || !live(entry.expiresTick)) &&
				(!entry.language || !live(entry.languageExpiresTick));
		}), m_timezoneProbeCache.end());
	bool languageReady = false;
	for (const auto& entry : m_timezoneProbeCache)
	{
		if (entry.routeKey != routeKey) continue;
		if (wantZone && entry.payload.enabled && live(entry.expiresTick) &&
			settings->SetRuntimeTimezonePayload(entry.payload))
		{
			m_timezoneAutoReady = TRUE;
			m_timezoneAutoDisplay = entry.display;
		}
		if (wantLanguage && entry.language && live(entry.languageExpiresTick))
		{
			languageReady = settings->SetRuntimeLanguage(entry.language, entry.languageExpiresTick, routeRevision) != FALSE;
		}
		break;
	}
	if (wantZone && !m_timezoneAutoReady)
		settings->ResetRuntimeTimezoneForRouteChange();
	m_timezoneAutoDirect = routeProxy.GetProxyType() == PROXYTYPE_NOPROXY;
	if (m_timezoneAutoDirect ||
		((!wantZone || m_timezoneAutoReady) && (!wantLanguage || languageReady) && !m_timezoneForceProbe))
	{
		m_timezoneAutoStartedTick = now ? now : 1;
		return;
	}
	if (m_timezoneProbeRunning) return;
	m_timezoneAutoStartedTick = now ? now : 1;
	m_timezoneProbeRunning = TRUE;
	m_timezoneForceProbe = FALSE;
	const ULONG generation = m_timezoneProbeGeneration;
	HWND owner = m_hWnd;
	m_timezoneProbeThread = std::thread([owner, generation, routeRevision, routeProxy, routeChain, routeKey, wantZone, wantLanguage]() {
		TimezoneProbeCompletion* result = new TimezoneProbeCompletion();
		result->generation = generation;
		result->routeRevision = routeRevision;
		result->routeKey = routeKey;
		auto info = TimezoneProbe::QueryViaProxy(routeProxy, &routeChain, wantZone, wantLanguage);
		result->language = info.language;
		result->payload = info.zone;
		if (info.zone.enabled)
		{
			CString display;
			TimezoneCatalog::GetDisplay(info.zone.timeZoneKeyName, display);
			result->display = info.iana + L" " + display;
		}
		if (!::PostMessage(owner, WM_TIMEZONE_PROBE_RESULT, 0, reinterpret_cast<LPARAM>(result)))
			delete result;
	});
}

LRESULT CPage3::OnTimezoneProbeResult(WPARAM, LPARAM lParam)
{
	std::unique_ptr<TimezoneProbeCompletion> result(reinterpret_cast<TimezoneProbeCompletion*>(lParam));
	if (m_timezoneProbeThread.joinable()) m_timezoneProbeThread.join();
	m_timezoneProbeRunning = FALSE;
	auto settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!result || result->generation != m_timezoneProbeGeneration || !settings ||
		!settings->IsRuntimeLanguageRouteCurrent(result->routeRevision))
	{
		RefreshTimezoneControls();
		return 0;
	}
	const DWORD expires = GetTickCount() + PROXYLANE_TIMEZONE_CACHE_LIFETIME_MS;
	if (result->payload.enabled || result->language)
	{
		auto entry = std::find_if(m_timezoneProbeCache.begin(), m_timezoneProbeCache.end(),
			[&](const TimezoneProbeCacheEntry& value) { return value.routeKey == result->routeKey; });
		if (entry == m_timezoneProbeCache.end())
		{
			m_timezoneProbeCache.emplace_back();
			entry = m_timezoneProbeCache.end() - 1;
			entry->routeKey = result->routeKey;
		}
		if (result->payload.enabled)
		{
			entry->payload = result->payload;
			entry->display = result->display;
			entry->expiresTick = expires;
			if (settings && settings->SetRuntimeTimezonePayload(result->payload))
			{
				m_timezoneAutoReady = TRUE;
				m_timezoneAutoDisplay = result->display;
			}
		}
		if (result->language)
		{
			entry->language = result->language;
			entry->languageExpiresTick = expires;
			if (settings) settings->SetRuntimeLanguage(result->language, expires, result->routeRevision);
		}
	}
	m_languageAutoFailed = !result->language;
	m_timezoneAutoFailed = !result->payload.enabled;
	if (m_timezoneAutoFailed && m_languageAutoFailed && g_MainTab)
		g_MainTab->AddLogText(0, L"Exit geography probe failed on the configured proxy route.\r\n");
	RefreshTimezoneControls();
	return 0;
}

void CPage3::OnTimezoneModeSelChange()
{
	if (m_syncingTimezone)
		return;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const int mode = max(TIMEZONE_MODE_OFF, min(TIMEZONE_MODE_MANUAL, m_timezoneModeCombo.GetCurSel()));
	CString key;
	int oldMode = TIMEZONE_MODE_OFF;
	settings->GetTimezoneForProfile(profile, oldMode, key);
	if (mode == TIMEZONE_MODE_MANUAL && key.IsEmpty())
	{
		ProxyTimezonePayload applied = {};
		if ((running && settings->GetProxyTimezoneInfo(&applied) && applied.enabled) ||
			TimezoneCatalog::LoadSystem(applied))
			key = applied.timeZoneKeyName;
	}
	if (settings->SetTimezoneForProfile(profile, mode, key))
		OnTimezoneRouteChanged();
}

void CPage3::OnTimezoneKeySelChange()
{
	if (m_syncingTimezone || m_timezoneModeCombo.GetCurSel() != TIMEZONE_MODE_MANUAL)
		return;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || m_timezoneKeyCombo.GetCurSel() < 0)
		return;
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const int keySel = m_timezoneKeyCombo.GetCurSel();
	if (keySel < 0 || keySel >= static_cast<int>(m_timezoneKeys.size()))
		return;
	const CString key = m_timezoneKeys[static_cast<size_t>(keySel)];
	if (settings->SetTimezoneForProfile(profile, TIMEZONE_MODE_MANUAL, key))
		RefreshTimezoneControls();
}

void CPage3::OnTimezoneRefreshClicked()
{
	if (m_timezoneModeCombo.GetCurSel() == TIMEZONE_MODE_AUTO)
		OnTimezoneRouteChanged(TRUE);
}

void CPage3::LayoutProcessPage()
{
	if (!GetSafeHwnd()) return;
	LayoutPageHeader();
	CRect rcClient;
	GetClientRect(&rcClient);
	if (rcClient.Width() <= 0 || rcClient.Height() <= 0)
		return;

	const int margin = UiTheme::ScaleForWindow(m_hWnd, 8);
	const int gap = UiTheme::ScaleForWindow(m_hWnd, 6);
	const int buttonHeight = UiTheme::ScaleForWindow(m_hWnd, 30);

	LayoutQuickProfileControls();

	auto textWidth = [this](CModernButton& button, int minimum)
	{
		if (!button.GetSafeHwnd()) return UiTheme::ScaleForWindow(m_hWnd, minimum);
		CString text;
		button.GetWindowText(text);
		CClientDC dc(&button);
		CFont* font = button.GetFont();
		CFont* oldFont = font ? dc.SelectObject(font) : NULL;
		const int width = max(UiTheme::ScaleForWindow(m_hWnd, minimum),
			dc.GetTextExtent(text).cx + UiTheme::ScaleForWindow(m_hWnd, 28));
		if (oldFont) dc.SelectObject(oldFont);
		return width;
	};

	// Launch panel with the primary action inside it.
	int top = UiTheme::ScaleForWindow(m_hWnd, 66);
	if (m_launchPanel.GetSafeHwnd())
	{
		m_launchPanel.SetCompact(m_processesExpanded);
		// The short "Enable" (with icon) does not need the wide primary slot.
		const int actionWidth = m_btnSelectApp.IconWidth()
			? textWidth(m_btnSelectApp, 96) + m_btnSelectApp.IconWidth() : textWidth(m_btnSelectApp, 150);
		const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
		const int stopWidth = running ? textWidth(m_btnStopProxy, 96) : 0;
		const BOOL testing = !running && HasConfiguredProxy();
		const int testWidth = testing ? textWidth(m_btnTestProxy, 88) + m_btnTestProxy.IconWidth() : 0;
		const int secondaryWidth = running ? stopWidth : testWidth;
		m_launchPanel.SetActionWidth(actionWidth + (secondaryWidth ? secondaryWidth + UiTheme::ScaleForWindow(m_hWnd, 10) : 0));
		const int panelHeight = m_launchPanel.PreferredHeight(rcClient.Width() - margin * 2);
		CRect panel(margin, top, rcClient.right - margin, top + panelHeight);
		m_launchPanel.MoveWindow(&panel);
		const int actionHeight = UiTheme::ScaleForWindow(m_hWnd, 34);
		CRect slot = m_launchPanel.ActionSlot(actionWidth, actionHeight);
		if (m_btnSelectApp.GetSafeHwnd())
			m_btnSelectApp.MoveWindow(panel.left + slot.left, panel.top + slot.top, actionWidth, actionHeight);
		if (m_btnStopProxy.GetSafeHwnd() && g_MainTab && g_MainTab->IsProxyRunning())
		{
			m_btnStopProxy.MoveWindow(panel.left + slot.left - stopWidth - UiTheme::ScaleForWindow(m_hWnd, 10),
				panel.top + slot.top, stopWidth, actionHeight);
		}
		if (m_btnTestProxy.GetSafeHwnd() && testing)
		{
			m_btnTestProxy.MoveWindow(panel.left + slot.left - testWidth - UiTheme::ScaleForWindow(m_hWnd, 10),
				panel.top + slot.top, testWidth, actionHeight);
		}
		top = panel.bottom + UiTheme::ScaleForWindow(m_hWnd, 16);
	}
	if (m_timezoneStatus.GetSafeHwnd())
	{
		const int barHeight = UiTheme::ScaleForWindow(m_hWnd, 28);
		const int modeWidth = UiTheme::ScaleForWindow(m_hWnd, 166);
		int right = rcClient.right - margin;
		if (m_timezoneKeyCombo.GetStyle() & WS_VISIBLE)
		{
			const int width = UiTheme::ScaleForWindow(m_hWnd, 220);
			m_timezoneKeyCombo.MoveWindow(right - width, top, width, barHeight + UiTheme::ScaleForWindow(m_hWnd, 240));
			right -= width + gap;
		}
		if (m_btnTimezoneRefresh.GetStyle() & WS_VISIBLE)
		{
			const int width = UiTheme::ScaleForWindow(m_hWnd, 66);
			m_btnTimezoneRefresh.MoveWindow(right - width, top, width, barHeight);
			right -= width + gap;
		}
		m_timezoneModeCombo.MoveWindow(right - modeWidth, top, modeWidth, barHeight + UiTheme::ScaleForWindow(m_hWnd, 160));
		m_timezoneStatus.MoveWindow(margin, top, max(0, right - modeWidth - margin - gap), barHeight);
		top += barHeight + UiTheme::ScaleForWindow(m_hWnd, 10);
		if (m_languageStatus.GetSafeHwnd())
		{
			right = rcClient.right - margin;
			if (m_languageTagCombo.GetStyle() & WS_VISIBLE)
			{
				const int width = UiTheme::ScaleForWindow(m_hWnd, 134);
				m_languageTagCombo.MoveWindow(right - width, top, width, barHeight + UiTheme::ScaleForWindow(m_hWnd, 85));
				right -= width + gap;
			}
			if (m_btnLanguageRefresh.GetStyle() & WS_VISIBLE)
			{
				const int width = UiTheme::ScaleForWindow(m_hWnd, 66);
				m_btnLanguageRefresh.MoveWindow(right - width, top, width, barHeight);
				right -= width + gap;
			}
			m_languageModeCombo.MoveWindow(right - modeWidth, top, modeWidth, barHeight + UiTheme::ScaleForWindow(m_hWnd, 110));
			m_languageStatus.MoveWindow(margin, top, max(0, right - modeWidth - margin - gap), barHeight);
			top += barHeight + UiTheme::ScaleForWindow(m_hWnd, 10);
		}
	}

	// Process section: heading on the left, tools on the right.
	auto compactWidth = [this](CWnd& control, int padding, int minimum) {
		if (!control.GetSafeHwnd()) return UiTheme::ScaleForWindow(m_hWnd, max(padding, minimum));
		CString label; control.GetWindowText(label);
		CClientDC dc(&control);
		CFont* font = control.GetFont();
		CFont* old = font ? dc.SelectObject(font) : NULL;
		const int width = max(UiTheme::ScaleForWindow(m_hWnd, minimum),
			dc.GetTextExtent(label).cx + UiTheme::ScaleForWindow(m_hWnd, padding));
		if (old) dc.SelectObject(old);
		return width;
	};
	const int finderWidth = UiTheme::ScaleForWindow(m_hWnd, 30);
	const int injectWidth = compactWidth(m_btnInject, 20, 72);
	const int terminateWidth = compactWidth(m_btnTerminate, 20, 72);
	const int toolbarWidth = finderWidth + injectWidth + terminateWidth + gap * 2;
	const int spinnerSize = UiTheme::ScaleForWindow(m_hWnd, 22);
	const int headingWidth = compactWidth(m_processToggle, 20, 0);
	const int onlyWidth = compactWidth(m_onlyHooked, 44, 0);
	const int preferredSearchWidth = UiTheme::ScaleForWindow(m_hWnd, 120);
	const int minimumSearchWidth = UiTheme::ScaleForWindow(m_hWnd, 80);
	const int availableSearchWidth = rcClient.Width() - margin * 2 - toolbarWidth - headingWidth - onlyWidth - gap * 3;
	// Shrink the search field before moving the action buttons to another row.
	const BOOL separateRow = availableSearchWidth < minimumSearchWidth;
	const int firstRowSpace = rcClient.Width() - margin * 2 - headingWidth - onlyWidth - gap * 2;
	const int searchWidth = separateRow ? min(preferredSearchWidth, max(minimumSearchWidth, firstRowSpace))
		: min(preferredSearchWidth, availableSearchWidth);

	if (m_processToggle.GetSafeHwnd())
		m_processToggle.MoveWindow(margin, top, headingWidth, buttonHeight);
	if (m_processSearch.GetSafeHwnd())
	{
		m_processSearch.ShowWindow(m_processesExpanded ? SW_SHOW : SW_HIDE);
		m_onlyHooked.ShowWindow(m_processesExpanded ? SW_SHOW : SW_HIDE);
		m_processSearch.MoveWindow(margin + headingWidth + gap, top, searchWidth, buttonHeight);
		m_onlyHooked.MoveWindow(margin + headingWidth + gap * 2 + searchWidth, top, onlyWidth, buttonHeight);
	}
	if (!m_processesExpanded)
		return;
	int left = separateRow ? margin + spinnerSize + gap : rcClient.right - margin - toolbarWidth;
	int toolbarTop = top;
	if (separateRow)
		toolbarTop = top + buttonHeight + gap;
	// Temporarily disabled while the process loading animation is being redesigned.
	// if (m_processLoadingIndicator.GetSafeHwnd())
	// {
	// 	const BOOL showSpinner = m_processesExpanded && m_processLoading;
	// 	m_processLoadingIndicator.ShowWindow(showSpinner ? SW_SHOWNA : SW_HIDE);
	// 	if (showSpinner)
	// 	{
	// 		const int spinnerLeft = left - gap - spinnerSize;
	// 		m_processLoadingIndicator.MoveWindow(spinnerLeft,
	// 			toolbarTop + (buttonHeight - spinnerSize) / 2,
	// 			spinnerSize, spinnerSize);
	// 	}
	// }
	CWnd* buttons[] = { &m_btnWindowFinder, &m_btnInject, &m_btnTerminate };
	const int widths[] = { finderWidth, injectWidth, terminateWidth };
	for (int i = 0; i < _countof(buttons); ++i)
	{
		if (separateRow && left > margin && left + widths[i] > rcClient.right - margin)
		{
			left = margin;
			toolbarTop += buttonHeight + gap;
		}
		if (buttons[i]->GetSafeHwnd()) buttons[i]->MoveWindow(left, toolbarTop, widths[i], buttonHeight);
		left += widths[i] + gap;
	}
	const int listTop = toolbarTop + buttonHeight + gap + UiTheme::ScaleForWindow(m_hWnd, 2);

 if (m_filterEmpty.GetSafeHwnd()) m_filterEmpty.SetWindowPos(&wndTop, margin + gap, listTop + buttonHeight + gap,
  max(0, rcClient.Width() - margin * 2 - gap * 2), buttonHeight, SWP_NOACTIVATE);
	const int emptyWidth = UiTheme::ScaleForWindow(m_hWnd, 140);
	const int emptyX = max(margin, (rcClient.Width() - emptyWidth * 2 - gap) / 2);
	const int emptyY = listTop + (buttonHeight + gap) * 2;
	if (m_showAllProcesses.GetSafeHwnd())
	{
		m_showAllProcesses.SetWindowPos(&wndTop, emptyX, emptyY, emptyWidth, buttonHeight, SWP_NOACTIVATE);
		m_launchEmpty.SetWindowPos(&wndTop, emptyX + emptyWidth + gap, emptyY, emptyWidth, buttonHeight, SWP_NOACTIVATE);
	}

	if (m_ListCtrl.GetSafeHwnd())
	{
		CRect rc(margin, listTop, rcClient.right - margin, max(listTop, rcClient.bottom - margin));
		m_ListCtrl.MoveWindow(&rc);
		int pathWidth = rc.Width() - UiTheme::ScaleForWindow(m_hWnd, 445);
		if (pathWidth > UiTheme::ScaleForWindow(m_hWnd, 140)) m_ListCtrl.SetColumnWidth(3, pathWidth);
	}
}

void CPage3::OnProcessSelectionChanged(NMHDR*, LRESULT* result)
{
	if (m_applyingProcesses) { *result = 0; return; }
	if (m_ListCtrl.GetSelectedCount() > 0 && !m_btnWindowFinder.IsTracking()) RestoreProcessPageSubtitle();
	if (m_btnTerminate.GetSafeHwnd())
		m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
	*result = 0;
}

void CPage3::OnProcessListClick(NMHDR* notifyHeader, LRESULT* result)
{
	if (result) *result = 0;
	if (m_applyingProcesses || m_sortState != PROCESS_SORT_NONE ||
		!m_filterText.IsEmpty() || !notifyHeader) return;
	const NMITEMACTIVATE* click = reinterpret_cast<const NMITEMACTIVATE*>(notifyHeader);
	if (click->iItem < 0 || click->iSubItem != 1) return;
	const DWORD pid = static_cast<DWORD>(m_ListCtrl.GetItemData(click->iItem));
	if (!m_processTreeParents.count(pid)) return;
	const auto process = m_processSortData.find(pid);
	const auto prefix = m_processTreePrefixes.find(pid);
	if (process == m_processSortData.end() || prefix == m_processTreePrefixes.end()) return;
	CRect label;
	if (!m_ListCtrl.GetSubItemRect(click->iItem, 1, LVIR_LABEL, label)) return;
	const int glyphLeft = label.left + m_ListCtrl.GetStringWidth(prefix->second);
	const int glyphWidth = max(UiTheme::ScaleForWindow(m_hWnd, 18), m_ListCtrl.GetStringWidth(_T("[+] ")));
	if (click->ptAction.x < glyphLeft || click->ptAction.x >= glyphLeft + glyphWidth) return;
	const auto collapsed = m_collapsedProcessNodes.find(pid);
	if (collapsed != m_collapsedProcessNodes.end() &&
		collapsed->second == process->second.startTimeValue)
	{
		m_collapsedProcessNodes.erase(collapsed);
		m_expandedProcessNodes[pid] = process->second.startTimeValue;
	}
	else
	{
		m_expandedProcessNodes.erase(pid);
		m_collapsedProcessNodes[pid] = process->second.startTimeValue;
	}
	BeginFilteredUpdate(true);
}

void CPage3::OnBnClickedTerminateProcess()
{
	if (m_terminating || m_applyingProcesses) return;
	CancelLaunchSelection();
	struct Target { DWORD pid; CString name; HANDLE handle; DWORD error; };
	std::vector<Target> targets;
	struct Cleanup
	{
		std::vector<Target>& targets;
		BOOL& busy;
		CWnd& button;
		CListCtrl& list;
		Cleanup(std::vector<Target>& t, BOOL& b, CWnd& c, CListCtrl& l)
			: targets(t), busy(b), button(c), list(l) { busy = TRUE; button.EnableWindow(FALSE); }
		~Cleanup() { for (size_t i = 0; i < targets.size(); ++i)
			if (targets[i].handle) CloseHandle(targets[i].handle);
			busy = FALSE; button.EnableWindow(list.GetSelectedCount() > 0); }
	} cleanup(targets, m_terminating, m_btnTerminate, m_ListCtrl);
	POSITION position = m_ListCtrl.GetFirstSelectedItemPosition();
	while (position)
	{
		const int item = m_ListCtrl.GetNextSelectedItem(position);
		const DWORD pid = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		std::map<DWORD, _myPROCESSINFO>::const_iterator it = m_processSortData.find(pid);
		if (it == m_processSortData.end()) continue;
		Target target = { pid, CString(it->second.proname), NULL, ERROR_SUCCESS };
		targets.push_back(target);
		Target& stored = targets.back();
		stored.handle = ProcessActions::OpenForTermination(pid,
			it->second.hasStartTime ? it->second.startTimeValue : 0);
		if (!stored.handle) stored.error = GetLastError();
	}
	if (targets.empty()) return;
	CString names;
	for (size_t i = 0; i < targets.size() && i < 10; ++i)
	{
		CString line;
		line.Format(_T("%s (PID %lu)\r\n"), static_cast<LPCTSTR>(targets[i].name), targets[i].pid);
		names += line;
	}
	if (targets.size() > 10) names += _T("...\r\n");
	if (MessageBox(Localization::Format(_T("page3.end_confirm"),
		static_cast<int>(targets.size()), static_cast<LPCTSTR>(names)),
		Localization::Get(_T("action.end_process")), MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES)
		return;
	int succeeded = 0, failed = 0;
	CString errors;
	for (size_t i = 0; i < targets.size(); ++i)
	{
		Target& target = targets[i];
		if (target.handle)
		{
			if (WaitForSingleObject(target.handle, 0) == WAIT_OBJECT_0 || TerminateProcess(target.handle, 1))
			{ ++succeeded; continue; }
			target.error = GetLastError();
		}
		++failed;
		if (failed <= 10) errors += Localization::Format(_T("page3.end_error"),
			static_cast<LPCTSTR>(target.name), target.pid, target.error);
	}
	CString summary = Localization::Format(_T("page3.end_summary"), succeeded, failed);
	if (failed) MessageBox(summary + _T("\r\n\r\n") + errors,
		Localization::Get(_T("action.end_process")), MB_OK | MB_ICONWARNING);
	else if (g_MainTab) g_MainTab->ShowTransientStatus(summary, CStatusLabel::TONE_SUCCESS);
	UpdatePslist(FALSE);
}

void CPage3::ReloadRecentApplications(BOOL force)
{
	if (m_recentLaunching) return;
	// Mirrors the shared cache protocol used by the proxy page: the cache owns
	// background loading; this page only clones what is ready to show.
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	const CString profile = running ? g_MainTab->GetRunningProfileName() :
		(settings ? settings->GetSelectedProfileName() : CString());
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() :
		(settings ? settings->GetSelectedRecentProfileId() : CString());
	if (m_launchPanel.IsInteracting() && identity == m_recentProfileId) return;
	BOOL changed = force || identity != m_recentProfileId;
	if (identity != m_recentProfileId)
	{
		RecentApplications::ReleaseIcons(m_recentEntries);
		m_recentEntries.clear();
		if (m_recentLoad) { m_recentLoad->Release(); m_recentLoad = NULL; }
		m_recentProfileId = identity;
		m_recentConsumed = TRUE;
		m_recentReadFailed = FALSE;
	}
	if (!identity.IsEmpty())
	{
		RecentApplications::Load* latest = RecentApplications::AcquireLoad(profile, RecentApplications::DefaultPath(), identity);
		if (latest != m_recentLoad)
		{
			RecentApplications::Load* ready = RecentApplications::AcquireReadyLoad(profile, RecentApplications::DefaultPath(), identity);
			if (ready)
			{
				RecentApplications::ReleaseIcons(m_recentEntries);
				m_recentEntries.clear();
				RecentApplications::Clone(ready->entries, m_recentEntries);
				ready->Release();
			}
			if (m_recentLoad) m_recentLoad->Release();
			m_recentLoad = latest;
			m_recentConsumed = FALSE;
			changed = TRUE;
		}
		else latest->Release();
		EnterCriticalSection(&m_recentLoad->lock);
		const BOOL done = m_recentLoad->done;
		LeaveCriticalSection(&m_recentLoad->lock);
		if (done && !m_recentConsumed)
		{
			m_recentReadFailed = !m_recentLoad->succeeded;
			if (!m_recentReadFailed)
			{
				RecentApplications::ReleaseIcons(m_recentEntries);
				m_recentEntries.clear();
				RecentApplications::Clone(m_recentLoad->entries, m_recentEntries);
			}
			m_recentConsumed = TRUE;
			changed = TRUE;
		}
	}
	if (!changed) return;

	// The picker and Home receive the same user-defined order from the cache.
	std::vector<CLaunchPanel::Tile> tiles;
	for (size_t i = 0; i < m_recentEntries.size(); ++i)
	{
		CLaunchPanel::Tile tile;
		tile.id = m_recentEntries[i].id;
		tile.icon = m_recentEntries[i].app.icon;
		tile.name = m_recentEntries[i].app.name;
		tile.tip = RecentApplications::Description(m_recentEntries[i]);
		LaunchProxyTarget target;
		const auto binding = AppProxyBinding::Read(m_recentEntries[i].app, target);
		if (binding != AppProxyBinding::Lookup::Missing)
		{
			const CString label = binding == AppProxyBinding::Lookup::Found ? AppProxyBinding::Description(target) : CString();
			tile.fixedProxy = Localization::Get(L"app_proxy.fixed") + L" · " +
				(label.IsEmpty() ? Localization::Get(L"app_proxy.invalid_target") : label);
			AutomationOptions app;
			app.packaged = m_recentEntries[i].app.IsPackaged();
			app.targetPath = app.packaged ? m_recentEntries[i].app.aumid : m_recentEntries[i].app.path;
			std::vector<ProcessActions::TerminationTarget> running;
			if (FindRunningApp(app, running) && std::any_of(running.begin(), running.end(), [&](const auto& process) {
				return !g_MainTab->GetPage1()->MatchesRuntimeRoute(process.pid, process.creationTime, &target);
			})) tile.tip += L"\r\n" + Localization::Get(L"app_proxy.pending_running");
		}
		else
			tile.tip += L"\r\n" + Localization::Get(L"app_proxy.follow");
		tile.elevated = m_recentEntries[i].elevated;
		tile.pinned = m_recentEntries[i].pinned;
		tile.available = m_recentEntries[i].available;
		tile.packaged = m_recentEntries[i].app.IsPackaged();
		tiles.push_back(tile);
	}
	const int oldPanelHeight = m_launchPanel.PreferredHeight();
	m_launchPanel.SetTiles(tiles);
	if (oldPanelHeight != m_launchPanel.PreferredHeight())
		LayoutProcessPage();
}

BOOL CPage3::HasConfiguredProxy() const
{
	return g_MainTab && g_MainTab->GetPage1() && g_MainTab->GetPage1()->m_cfgls.GetCount() > 0;
}

LRESULT CPage3::OnLaunchPanelEdit(WPARAM, LPARAM parameter)
{
	const CLaunchPanel::Edit edit = *reinterpret_cast<const CLaunchPanel::Edit*>(parameter);
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || m_recentLaunching) return 0;
	const BOOL running = g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() : settings->GetSelectedRecentProfileId();
	if (identity.IsEmpty() || identity != m_recentProfileId) { RefreshLaunchPanel(); return 0; }
	RecentApplications::Store store(profile, RecentApplications::DefaultPath(), identity);
	const BOOL saved = edit.remove ? store.Remove(edit.id) : store.MoveTo(edit.id, edit.targetId);
	if (!saved) MessageBox(Localization::Get(L"recent.write_failed"), Localization::Get(L"recent.title"), MB_OK | MB_ICONWARNING);
	ReloadRecentApplications(TRUE);
	settings->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
	return saved;
}

LRESULT CPage3::OnLaunchPanelShortcut(WPARAM, LPARAM parameter)
{
	const CString id = *reinterpret_cast<const CString*>(parameter);
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || m_recentLaunching) return 0;
	const BOOL running = g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() : settings->GetSelectedRecentProfileId();
	if (profile.IsEmpty() || identity.IsEmpty() || identity != m_recentProfileId) return 0;
	size_t index = 0;
	while (index < m_recentEntries.size() && m_recentEntries[index].id != id) ++index;
	if (index == m_recentEntries.size()) return 0;
	RecentApplications::Entry entry = m_recentEntries[index]; entry.app.icon = NULL;
	m_recentLaunching = TRUE;
	struct Reset { BOOL& value; ~Reset() { value = FALSE; } } reset = { m_recentLaunching };
	auto stillCurrent = [this, settings, running, profile, identity]() -> BOOL {
		if (running != g_MainTab->IsProxyRunning()) return FALSE;
		return identity == m_recentProfileId && (running ?
			(profile == g_MainTab->GetRunningProfileName() && identity == g_MainTab->GetRunningRecentProfileId()) :
			(profile == settings->GetSelectedProfileName() && identity == settings->GetSelectedRecentProfileId()));
	};
	if (LaunchShortcut::PromptCreate(this, entry, stillCurrent))
		g_MainTab->ShowTransientStatus(Localization::Get(L"shortcut.created"), CStatusLabel::TONE_SUCCESS);
	return 0;
}

static bool MatchesPackagedProcess(HANDLE process, const CString& app)
{
	using ReadAumid = LONG (WINAPI*)(HANDLE, UINT32*, PWSTR);
	static const auto read = reinterpret_cast<ReadAumid>(GetProcAddress(
		GetModuleHandleW(L"kernel32.dll"), "GetApplicationUserModelId"));
	WCHAR name[MAX_PATH];
	UINT32 size = _countof(name);
	return read && read(process, &size, name) == ERROR_SUCCESS && app.CompareNoCase(name) == 0;
}

BOOL CPage3::FindRunningApp(const AutomationOptions& options, std::vector<ProcessActions::TerminationTarget>& targets)
{
	targets.clear();
	if (!g_MainTab || !g_GlobalProxy) return TRUE;
	std::vector<_myPROCESSINFO> hooked;
	if (!GetRunningHookedProcesses(hooked)) return FALSE;
	if (hooked.empty()) return TRUE;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot)) return FALSE;
	std::map<DWORD, ULONGLONG> remaining;
	for (const auto& process : hooked)
	{
		const auto time = snapshot.creationTimes.find(process.pid);
		if (time == snapshot.creationTimes.end() || time->second != process.startTimeValue) continue;
		bool matches = options.targetPath.CompareNoCase(process.propath) == 0;
		if (options.packaged)
		{
			ProcessCommandLine::Handle handle(OpenProcess(0x1000, FALSE, process.pid));
			matches = handle.value && ProcessActions::CreationTime(handle.value) == process.startTimeValue &&
				MatchesPackagedProcess(handle.value, options.targetPath);
		}
		if (matches) targets.push_back({ process.pid, process.startTimeValue });
		else remaining.emplace(process.pid, process.startTimeValue);
	}
	// Follow only descendants confirmed by this instance's registry and by the same process lifetimes.
	for (size_t index = 0; index < targets.size(); ++index)
	{
		const auto parent = targets[index];
		for (const auto& child : snapshot.processes)
		{
			if (child.parentPid != parent.pid || child.creationTime < parent.creationTime) continue;
			const auto live = remaining.find(child.pid);
			if (live == remaining.end()) continue;
			targets.push_back({ live->first, live->second });
			remaining.erase(live);
		}
	}
	return TRUE;
}

int CPage3::FixedProxyCommand(const AutomationOptions& options, AutomationProcessIdentity& process)
{
	auto* settings = g_MainTab->GetPage1();
	std::vector<ProcessActions::TerminationTarget> targets;
	if (!FindRunningApp(options, targets)) return AUTOMATION_EXIT_TARGET_INVALID;
	if (options.fixedOperation == FixedProxyOperation::Query)
	{
		if (!targets.empty()) SetAutomationProcessIdentity(&process, targets.front().pid, targets.front().creationTime);
		return AUTOMATION_EXIT_SUCCESS;
	}
	if (options.fixedOperation != FixedProxyOperation::Change) return AUTOMATION_EXIT_INVALID_COMMAND_LINE;
	const auto usesUnified = [&](const ProcessActions::TerminationTarget& target) {
		return settings->MatchesRuntimeRoute(target.pid, target.creationTime, nullptr);
	};
	if (std::any_of(targets.begin(), targets.end(), [&](const auto& target) { return !usesUnified(target); }))
		targets.erase(std::remove_if(targets.begin(), targets.end(), usesUnified), targets.end());
	std::vector<std::pair<DWORD, ULONGLONG>> processes;
	for (const auto& target : targets) processes.emplace_back(target.pid, target.creationTime);
	InstalledApplications::Application application;
	if (options.packaged) application.aumid = options.targetPath;
	else application.path = options.targetPath;
	return settings->ChangeFixedRuntimeRoute(options.fixedTarget, processes, application)
		? AUTOMATION_EXIT_SUCCESS : AUTOMATION_EXIT_PROXY_START_FAILED;
}

LRESULT CPage3::OnLaunchPanelBinding(WPARAM remove, LPARAM parameter)
{
	if (!g_MainTab || m_recentLaunching || !parameter) return 0;
	const CString id = *reinterpret_cast<const CString*>(parameter);
	const auto entry = std::find_if(m_recentEntries.begin(), m_recentEntries.end(),
		[&](const RecentApplications::Entry& item) { return item.id == id; });
	if (entry == m_recentEntries.end()) return 0;
	InstalledApplications::Application app;
	if (!RecentApplications::Resolve(*entry, app)) app = entry->app;
	InstalledApplications::Application original;
	AutomationOptions decoded;
	if (LaunchShortcut::Decode(app, original, decoded) == LaunchShortcut::Decoded) app = original;
	RecentApplications::Entry launchEntry = *entry;
	launchEntry.app = app;
	const CString title = Localization::Get(L"app_proxy.fixed");
	if (remove)
	{
		if (!AppProxyBinding::Save(app, nullptr))
			MessageBox(Localization::Get(L"app_proxy.save_failed"), title, MB_OK | MB_ICONWARNING);
		ReloadRecentApplications(TRUE);
		return 0;
	}

	LaunchProxyTarget previous;
	std::vector<LaunchProxyTarget> remembered;
	const auto binding = AppProxyBinding::Read(app, previous, &remembered);
	const bool changing = binding != AppProxyBinding::Lookup::Missing;
	AutomationOptions source;
	source.packaged = app.IsPackaged();
	source.targetPath = source.packaged ? app.aumid : app.path;
	source.proxyMode = LaunchProxyMode::Unified;
	source.fixedOperation = FixedProxyOperation::Query;
	CProfileCommandBroker broker;
	const auto local = [](const AutomationOptions& options) { return options.proxyMode == LaunchProxyMode::Unified; };
	const auto run = [&](const AutomationOptions& options, AutomationProcessIdentity& process) {
		process = {};
		if (local(options)) return FixedProxyCommand(options, process);
		int code;
		const auto result = broker.Forward(options, code, process);
		return result == PROFILE_COMMAND_NOT_FOUND && options.fixedOperation == FixedProxyOperation::Query
			? static_cast<int>(AUTOMATION_EXIT_SUCCESS) : code;
	};
	const auto showError = [&](LPCTSTR key) { MessageBox(Localization::Get(key), title, MB_OK | MB_ICONWARNING); };
	if (previous.IsValid()) remembered.push_back(previous);
	std::vector<AutomationOptions> runningOwners;
	std::set<CString> checked;
	AutomationProcessIdentity running = {};
	for (const auto& target : remembered)
	{
		auto owner = source;
		owner.proxyTarget = target;
		owner.proxyMode = target.IsValid() ? LaunchProxyMode::Fixed : LaunchProxyMode::Unified;
		if (!checked.insert(AutomationCommandKey(owner)).second) continue;
		if (run(owner, running) != AUTOMATION_EXIT_SUCCESS) { showError(L"app_proxy.rebind_failed"); return 0; }
		if (running.pid) runningOwners.push_back(owner);
	}
	if (checked.insert(AutomationCommandKey(source)).second)
	{
		if (run(source, running) != AUTOMATION_EXIT_SUCCESS) { showError(L"app_proxy.rebind_failed"); return 0; }
		if (running.pid) runningOwners.push_back(source);
	}
	const bool hotChange = changing && !runningOwners.empty();
	const bool offerRestart = !changing && !runningOwners.empty() && local(source);
	const CString notice = hotChange ? Localization::Get(L"app_proxy.change_running") :
		(!runningOwners.empty() ? Localization::Get(L"app_proxy.pending_running") : CString());
	LaunchProxyTarget target = previous;
	bool restart = false;
	if (!g_MainTab->GetPage1()->ChooseFixedProxy(target, notice, offerRestart ? &restart : nullptr)) return 0;
	if (restart && MessageBox(Localization::Get(L"app_proxy.confirm_restart"), title,
		MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return 0;
	std::shared_ptr<FixedRuntimeRoute> restartRoute;
	if (restart && g_MainTab->GetPage1()->PrepareFixedRuntimeRoute(target, restartRoute) != AUTOMATION_EXIT_SUCCESS)
	{ showError(L"app_proxy.restart_failed"); return 0; }
	std::vector<LaunchProxyTarget> liveOwners;
	if (hotChange)
		for (const auto& owner : runningOwners) liveOwners.push_back(owner.proxyTarget);
	if (!AppProxyBinding::Save(app, &target, liveOwners)) { showError(L"app_proxy.save_failed"); return 0; }
	if (hotChange)
	{
		size_t switched = 0;
		for (auto& owner : runningOwners)
		{
			owner.fixedOperation = FixedProxyOperation::Change;
			owner.fixedTarget = target;
			if (run(owner, running) != AUTOMATION_EXIT_SUCCESS) break;
			++switched;
		}
		if (switched != runningOwners.size())
		{
			if (previous.IsValid())
				for (size_t index = 0; index < switched; ++index)
				{
					runningOwners[index].fixedTarget = previous;
					run(runningOwners[index], running);
				}
			if (!AppProxyBinding::Save(app, previous.IsValid() ? &previous : nullptr, liveOwners))
				showError(L"app_proxy.save_failed");
			showError(L"app_proxy.rebind_failed");
		}
	}
	else if (restart)
	{
		std::vector<ProcessActions::TerminationTarget> targets;
		if (!FindRunningApp(source, targets)) showError(L"app_proxy.restart_failed");
		else
		{
			const auto errors = ProcessActions::TerminateExactProcesses(targets);
			if (std::any_of(errors.begin(), errors.end(), [](DWORD value) { return value != ERROR_SUCCESS; }))
				showError(L"app_proxy.restart_failed");
			else
			{
				const auto result = LaunchRecentApplication(launchEntry, restartRoute);
				if (result != APP_LAUNCH_SUCCESS && result != APP_LAUNCH_FORWARDED)
					showError(L"app_proxy.restart_failed");
			}
		}
	}
	ReloadRecentApplications(TRUE);
	return 0;
}

void CPage3::RefreshLaunchPanel()
{
	RefreshQuickProfileCombo();
	if (!m_launchPanel.GetSafeHwnd()) return;
	const int oldPanelHeight = m_launchPanel.PreferredHeight();
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const BOOL configured = HasConfiguredProxy();
	ReloadRecentApplications(FALSE);
	CString empty = Localization::Get(!m_recentConsumed ? L"apps.loading_list" :
		(m_recentReadFailed ? L"recent.read_failed" : L"recent.empty"));
	LPCTSTR titleKey = running ? _T("launch.title_ready") : (configured ? _T("launch.title_offline") : _T("launch.title_unconfigured"));
	LPCTSTR bodyKey = running ? _T("launch.body_ready") : (configured ? _T("launch.body_offline") : _T("launch.body_unconfigured"));
	CString body = Localization::Get(bodyKey);
	COLORREF bodyColor = CLR_NONE;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	const BOOL testAvailable = !running && configured && settings;
	if (!testAvailable) m_showTestStatus = FALSE;
	if (m_showTestStatus)
	{
		CStatusLabel::Tone tone;
		const CString status = settings->GetProxyTestStatus(tone);
		// Editing or switching the profile resets Page1 to a neutral status.
		if (settings->IsProxyTesting() || (tone != CStatusLabel::TONE_NEUTRAL && !status.IsEmpty()))
		{
			body = status;
			bodyColor = tone == CStatusLabel::TONE_SUCCESS ? UiTheme::Success() :
				tone == CStatusLabel::TONE_DANGER ? UiTheme::Danger() :
				tone == CStatusLabel::TONE_WARNING ? RGB(180, 83, 9) :
				tone == CStatusLabel::TONE_INFO ? UiTheme::Accent() : CLR_NONE;
		}
		else if (!settings->IsProxyTesting())
			m_showTestStatus = FALSE;
	}
	m_launchPanel.SetText(Localization::Get(titleKey), body,
		Localization::Get(_T("recent.title")), empty);
	m_launchPanel.SetBodyColor(bodyColor);
	m_launchPanel.SetEnabledState(running);
	m_launchPanel.SetProfileSummary(!running && configured ?
		g_MainTab->GetPage1()->GetSelectedProfileSummary() : CString());
	if (m_btnStopProxy.GetSafeHwnd())
		m_btnStopProxy.ShowWindow(running ? SW_SHOW : SW_HIDE);
	BOOL relayout = FALSE;
	if (m_btnTestProxy.GetSafeHwnd())
	{
		const BOOL wasVisible = m_btnTestProxy.IsWindowVisible();
		m_btnTestProxy.ShowWindow(testAvailable ? SW_SHOW : SW_HIDE);
		const CString testText = Localization::Get(testAvailable && settings->IsProxyTesting()
			? _T("launch.action_cancel_test") : _T("launch.action_test"));
		CString currentTest;
		m_btnTestProxy.GetWindowText(currentTest);
		if (currentTest != testText) { m_btnTestProxy.SetWindowText(testText); relayout = TRUE; }
		if (wasVisible != testAvailable) relayout = TRUE;
	}

	// One action button whose meaning follows the state of the proxy.
	// Beside the header that names the profile, short verbs are enough.
	LPCTSTR actionKey = running ? _T("apps.select") : (configured ? _T("launch.action_enable") : _T("launch.goto_proxy"));
	m_btnSelectApp.SetIcon(!running && configured ? CModernButton::ICON_POWER : CModernButton::ICON_NONE);
	const CString actionText = Localization::Get(actionKey);
	CString current;
	m_btnSelectApp.GetWindowText(current);
	if (current != actionText)
	{
		m_btnSelectApp.SetWindowText(actionText);
		LayoutProcessPage();
	}
	else if (relayout || oldPanelHeight != m_launchPanel.PreferredHeight())
		LayoutProcessPage();
}

void CPage3::OnBnClickedTestProxy()
{
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || g_MainTab->IsProxyRunning()) return;
	// Same test as the proxy page: it uses the selected profile, including
	// unsaved edits, and a second click cancels a running test.
	settings->OnBnClickedTestproxy();
	m_showTestStatus = TRUE;
	RefreshLaunchPanel();
}

void CPage3::OnBnClickedStopProxy()
{
	if (g_MainTab && g_MainTab->GetPage1())
		g_MainTab->GetPage1()->OnBnClickedCancel();
}

void CPage3::OnBnClickedProcessToggle()
{
	SetProcessesExpanded(!m_processesExpanded);
}

void CPage3::SetProcessesExpanded(BOOL expanded)
{
	m_processesExpanded = expanded;
	if (expanded && m_processSearch.GetSafeHwnd()) {
		m_processSearch.GetWindowText(m_filterText); m_filterText.Trim(); m_filterText.MakeLower();
		m_filterHooked = m_onlyHooked.GetCheck() == BST_CHECKED;
	}
	// Prepare geometry and rows while hidden. Showing the template rectangle
	// first briefly covers the recent-app tiles on the first expansion.
	const BOOL freezeRedraw = IsWindowVisible();
	if (freezeRedraw) SetRedraw(FALSE);
	if (!expanded) { CancelLaunchSelection(); CancelProcessRefresh(); }
	RestoreProcessPageSubtitle();
	if (m_processToggle.GetSafeHwnd())
		m_processToggle.SetWindowText(Localization::Get(expanded ? _T("launch.processes_hide") : _T("launch.processes_show")));
	LayoutProcessPage();
	const int show = expanded ? SW_SHOWNA : SW_HIDE;
	m_ListCtrl.ShowWindow(show);
	m_btnWindowFinder.ShowWindow(show);
	m_btnInject.ShowWindow(show);
	m_btnTerminate.ShowWindow(show);
	m_processSearch.ShowWindow(show); m_onlyHooked.ShowWindow(show);
	m_filterEmpty.ShowWindow(SW_HIDE);
	m_showAllProcesses.ShowWindow(SW_HIDE);
	m_launchEmpty.ShowWindow(SW_HIDE);
	if (freezeRedraw)
	{
		SetRedraw(TRUE);
		RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
	}
	// WM_SETREDRAW(FALSE) temporarily removes WS_VISIBLE from this page.
	// Request the initial snapshot only after restoring the page's visibility.
	if (expanded) UpdatePslist(TRUE);
	PublishProcessAccessibility(false);
}

LRESULT CPage3::OnLaunchPanelProfile(WPARAM, LPARAM)
{
	if (g_MainTab && !g_MainTab->IsProxyRunning() && !m_recentLaunching)
	{
		g_MainTab->SelectPage(CMainTab::PAGE_PROXY);
		g_MainTab->GetPage1()->m_cfgls.SetFocus();
	}
	return 0;
}

LRESULT CPage3::OnLaunchPanelTile(WPARAM index, LPARAM mode)
{
	if (m_recentLaunching || !g_MainTab || index >= m_recentEntries.size()) return 0;
	RecentApplications::Entry entry = m_recentEntries[index];
	// Change only the launch copy. Remember() commits this preference after a
	// successful launch, retaining the tile's identity, pin and position.
	if (mode == CLaunchPanel::LAUNCH_NORMAL) entry.elevated = FALSE;
	else if (mode == CLaunchPanel::LAUNCH_ADMIN && !entry.app.IsPackaged()) entry.elevated = TRUE;
	m_recentLaunching = TRUE;
	struct Reset {
		BOOL& flag; CLaunchPanel& panel;
		~Reset() { flag = FALSE; panel.SetBusyTile(-1); }
	} reset = { m_recentLaunching, m_launchPanel };
	m_launchPanel.SetBusyTile(static_cast<int>(index));
	LaunchRecentApplication(entry); // Revalidates the running identity and application target.
	return 0;
}

LRESULT CPage3::OnRecentApplicationsChanged(WPARAM, LPARAM)
{
	ReloadRecentApplications(TRUE);
	return 0;
}

void CPage3::OnBnClickedSelectApp()
{
	if (!g_MainTab || !g_MainTab->IsProxyRunning())
	{
		// Not running: start the configured proxy, or lead the user to configure one.
		if (HasConfiguredProxy())
			g_MainTab->GetPage1()->OnBnClickedOk();
		else if (g_MainTab)
			g_MainTab->SelectPage(CMainTab::PAGE_PROXY);
		return;
	}
	PickApplicationToLaunch(false);
}

void CPage3::PickApplicationToLaunch(bool returnToHooked)
{
	CApplicationPicker picker(this);
	if (picker.DoModal() != IDOK) return;
	AppLaunchResult result;
	if (!picker.m_selectedRecent.id.IsEmpty())
		result = LaunchRecentApplication(picker.m_selectedRecent);
	else
	{
		const auto& app = picker.m_selectedApplication;
		result = LaunchInteractiveApplication(app);
		ShowApplicationLaunchResult(app.name, result);
	}
	if (returnToHooked && result == APP_LAUNCH_SUCCESS)
	{
		m_processSearch.SetWindowText(L"");
		m_onlyHooked.SetCheck(BST_CHECKED);
		OnProcessFilterChanged();
	}
}

AppLaunchResult CPage3::LaunchInteractiveApplication(const InstalledApplications::Application& app,
	AppLaunchElevationMode elevationMode, const RecentApplications::Entry* saved, const std::shared_ptr<FixedRuntimeRoute>& route)
{
	m_launchInjectionError = ERROR_SUCCESS;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings) return APP_LAUNCH_CREATE_PROCESS_FAILED;
	RecentApplications::Entry entry = saved ? *saved : RecentApplications::FromApplication(app,
		elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN);
	InstalledApplications::Application resolved;
	if (!RecentApplications::Resolve(entry, resolved)) return APP_LAUNCH_INVALID_TARGET;
	AutomationOptions shortcutOptions;
	InstalledApplications::Application original;
	const LaunchShortcut::DecodeResult shortcutState = LaunchShortcut::Decode(resolved, original, shortcutOptions);
	if (shortcutState == LaunchShortcut::Invalid) return APP_LAUNCH_SHORTCUT_INVALID;
	if (shortcutState == LaunchShortcut::Decoded && shortcutOptions.proxyMode != LaunchProxyMode::Named)
	{
		shortcutOptions.shortcut = TRUE;
		shortcutOptions.elevated = shortcutOptions.elevated || elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN;
		if (shortcutOptions.proxyMode == LaunchProxyMode::Fixed)
			return LaunchAutomationApplication(shortcutOptions);
		const int proxyResult = settings->StartAutomationProxy(shortcutOptions);
		return proxyResult == AUTOMATION_EXIT_SUCCESS ? LaunchAutomationApplication(shortcutOptions) :
			APP_LAUNCH_PROXY_START_FAILED;
	}
	if (shortcutState == LaunchShortcut::NotManaged)
	{
		AutomationOptions options;
		const auto binding = AppProxyBinding::Read(resolved, options.proxyTarget);
		if (binding == AppProxyBinding::Lookup::Invalid)
		{
			MessageBox(Localization::Get(L"app_proxy.invalid_target"), Localization::Get(L"app_proxy.fixed"), MB_OK | MB_ICONWARNING);
			return APP_LAUNCH_CANCELLED;
		}
		if (binding == AppProxyBinding::Lookup::Found)
		{
			options.proxyMode = LaunchProxyMode::Fixed;
			options.packaged = resolved.IsPackaged();
			options.elevated = !options.packaged && elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN;
			options.targetPath = options.packaged ? resolved.aumid : resolved.path;
			options.applicationName = resolved.name.IsEmpty() ? entry.app.name : resolved.name;
			options.initialArguments = resolved.arguments;
			options.workingDirectory = resolved.workingDirectory;
			options.recentProfileId = g_MainTab->IsProxyRunning() ? g_MainTab->GetRunningRecentProfileId() :
				settings->GetSelectedRecentProfileId();
			return LaunchAutomationApplication(options, nullptr, route);
		}
	}
	if (!g_MainTab->IsProxyRunning())
	{
		if (!saved) return APP_LAUNCH_CREATE_PROCESS_FAILED;
		const CString profile = settings->GetSelectedProfileName();
		CString prompt = Localization::Format(L"launch.confirm_start_app", (LPCTSTR)profile, (LPCTSTR)entry.app.name);
		if (settings->HasUnsavedProfileChanges()) prompt += L"\r\n\r\n" + Localization::Get(L"launch.confirm_draft");
		if (profile.IsEmpty() || entry.profileId != settings->GetSelectedRecentProfileId() ||
			MessageBox(prompt, Localization::Get(L"launch.confirm_title"), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
			return APP_LAUNCH_CANCELLED;
		if (profile != settings->GetSelectedProfileName() || entry.profileId != settings->GetSelectedRecentProfileId())
		{
			g_MainTab->ShowTransientStatus(Localization::Get(L"launch.profile_changed"), CStatusLabel::TONE_NEUTRAL);
			return APP_LAUNCH_CANCELLED;
		}
		if (!settings->StartProxy(TRUE)) return APP_LAUNCH_CANCELLED;
	}
	CString gateReason;
	if (settings->IsVmessCoreBlockingLaunch(&gateReason))
	{
		g_MainTab->ShowTransientStatus(gateReason, CStatusLabel::TONE_WARNING);
		return APP_LAUNCH_CANCELLED;
	}
	const CString runningProfile = g_MainTab->GetRunningProfileName();
	const CString runningIdentity = g_MainTab->GetRunningRecentProfileId();
	if (shortcutState == LaunchShortcut::Decoded)
	{
		if (shortcutOptions.elevated) elevationMode = APP_LAUNCH_ELEVATION_FORCE_ADMIN;
		shortcutOptions.elevated = elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN;
		if (shortcutOptions.profileName.CompareNoCase(runningProfile) != 0)
		{
			const int answer = LaunchShortcut::ChooseProfile(GetSafeHwnd(), shortcutOptions.profileName, runningProfile);
			if (answer == IDCANCEL) return APP_LAUNCH_CANCELLED;
			if (answer == IDYES)
			{
				shortcutOptions.shortcut = TRUE;
				return LaunchShortcut::Start(shortcutOptions) ? APP_LAUNCH_FORWARDED : APP_LAUNCH_CREATE_PROCESS_FAILED;
			}
			if (!g_MainTab->IsProxyRunning() || runningIdentity != g_MainTab->GetRunningRecentProfileId()) return APP_LAUNCH_CANCELLED;
		}
		resolved = original;
		// Do not remember a wrapper or its source .lnk: future launches must target the app.
		entry = RecentApplications::FromApplication(resolved, elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN);
	}
	CString launchArguments = resolved.arguments;
	if (!resolved.IsPackaged() && BrowserLaunchWatch::Supported(static_cast<LPCTSTR>(resolved.path)) &&
		!ExpandLaunchEnvironment(resolved.arguments, launchArguments)) return APP_LAUNCH_INVALID_TARGET;
	if (!ConfirmAppLaunchWithExistingInstances(resolved.IsPackaged() ? resolved.aumid : resolved.path,
		resolved.IsPackaged(), launchArguments))
		return APP_LAUNCH_CANCELLED;
	const CString name = entry.app.name;
	entry.app = resolved;
	entry.app.icon = NULL;
	if (entry.app.name.IsEmpty()) entry.app.name = name;
	std::vector<CString> arguments;
	const AppLaunchResult result = resolved.IsPackaged() ?
		LaunchPackagedAppById(resolved.aumid, resolved.arguments) :
		LaunchAndProxyApp(resolved.path, arguments, TRUE, elevationMode, resolved.arguments, resolved.workingDirectory);
	if (result == APP_LAUNCH_SUCCESS)
	{
		const BOOL remembered = !runningIdentity.IsEmpty() &&
			RecentApplications::Store(runningProfile, RecentApplications::DefaultPath(), runningIdentity).Remember(entry);
		if (!runningIdentity.IsEmpty() && !remembered)
		{
			CString text;
			text.Format(L"Failed to save recently launched application: error %lu.\r\n", GetLastError());
			g_MainTab->AddLogText(0, text);
		}
		g_MainTab->GetPage1()->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
		PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
	}
	return result;
}

AppLaunchResult CPage3::LaunchRecentApplication(const RecentApplications::Entry& entry,
	const std::shared_ptr<FixedRuntimeRoute>& route)
{
	if (!g_MainTab) return APP_LAUNCH_CANCELLED;
	const CString identity = g_MainTab->IsProxyRunning() ? g_MainTab->GetRunningRecentProfileId() :
		g_MainTab->GetPage1()->GetSelectedRecentProfileId();
	if (entry.profileId != identity) return APP_LAUNCH_CANCELLED;
	const AppLaunchResult result = LaunchInteractiveApplication(entry.app,
		entry.elevated ? APP_LAUNCH_ELEVATION_FORCE_ADMIN : APP_LAUNCH_ELEVATION_AUTO, &entry, route);
	if (result == APP_LAUNCH_INVALID_TARGET)
	{
		MessageBox(Localization::Get(L"recent.unavailable"), Localization::Get(L"recent.title"), MB_OK | MB_ICONWARNING);
		return result;
	}
	ShowApplicationLaunchResult(entry.app.name, result);
	return result;
}

CString CPage3::InjectionFailureMessage() const
{
	CString message = Localization::Get(L"dialog.drop_inject_failed");
	if (m_launchInjectionError)
	{
		WCHAR description[512] = {};
		FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
			NULL, m_launchInjectionError, 0, description, _countof(description), NULL);
		CString detail(description);
		detail.Trim();
		message += L"\r\n\r\n";
		message += Localization::Format(L"dialog.injection_error_detail", m_launchInjectionError,
			m_launchInjectionError, static_cast<LPCTSTR>(detail));
	}
	return message;
}

void CPage3::ShowApplicationLaunchResult(const CString& name, AppLaunchResult result)
{
	if (result == APP_LAUNCH_POLICY_BLOCKED)
	{
		MessageBox(Localization::Format(L"dialog.launch_policy_blocked", static_cast<LPCTSTR>(name)),
			Localization::Get(L"dialog.launch_policy_title"), MB_OK | MB_ICONWARNING);
		return;
	}
	if (result == APP_LAUNCH_CANCELLED || result == APP_LAUNCH_FORWARDED) return;
	if (result == APP_LAUNCH_SUCCESS)
	{
		g_MainTab->ShowTransientStatus(Localization::Format(_T("dialog.started_proxy"),
			static_cast<LPCTSTR>(name)), CStatusLabel::TONE_SUCCESS);
		return;
	}
	LPCTSTR messageKey = _T("dialog.drop_launch_failed");
	if (result == APP_LAUNCH_INVALID_TARGET) messageKey = _T("dialog.drop_invalid");
	else if (result == APP_LAUNCH_SHORTCUT_INVALID) messageKey = L"shortcut.recursive";
	else if (result == APP_LAUNCH_ROUTE_INVALID) messageKey = L"app_proxy.invalid_target";
	else if (result == APP_LAUNCH_PROXY_START_FAILED) messageKey = L"proxy.start_failed";
	else if (result == APP_LAUNCH_UAC_CANCELLED) messageKey = _T("dialog.drop_uac_cancelled");
	else if (result == APP_LAUNCH_ELEVATED_HELPER_FAILED) messageKey = _T("dialog.drop_elevated_failed");
	else if (result == APP_LAUNCH_INJECTION_FAILED)
		messageKey = _T("dialog.drop_inject_failed");
	else if (result == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
		messageKey = _T("apps.packaged_injection_failed");
	MessageBox(result == APP_LAUNCH_INJECTION_FAILED ? InjectionFailureMessage() : Localization::Get(messageKey),
		Localization::Get(_T("dialog.drop_failed_title")), MB_OK | MB_ICONERROR);
}

static BOOL ResolveWindowFinderTarget(
	HWND targetWindow,
	DWORD& processId,
	HWND& highlightWindow)
{
	processId = 0;
	highlightWindow = NULL;
	if (!targetWindow || !::IsWindow(targetWindow))
		return FALSE;

	::GetWindowThreadProcessId(targetWindow, &processId);
	if (processId <= 4 || processId == ::GetCurrentProcessId())
		return FALSE;

	highlightWindow = ::GetAncestor(targetWindow, GA_ROOT);
	if (!highlightWindow)
		highlightWindow = targetWindow;
	if (highlightWindow == ::GetDesktopWindow() ||
		highlightWindow == ::GetShellWindow())
	{
		return FALSE;
	}

	TCHAR className[64] = { 0 };
	::GetClassName(highlightWindow, className, _countof(className));
	if (_tcsicmp(className, _T("Shell_TrayWnd")) == 0 ||
		_tcsicmp(className, _T("Progman")) == 0 ||
		_tcsicmp(className, _T("WorkerW")) == 0)
	{
		return FALSE;
	}
	return TRUE;
}

void CPage3::ClearWindowFinderHighlight()
{
	m_finderOverlay.HideOverlay();
	m_finderTargetWindow = NULL;
}

void CPage3::UpdateWindowFinderHighlight(HWND targetWindow)
{
	DWORD processId = 0;
	HWND highlightWindow = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, processId, highlightWindow))
	{
		ClearWindowFinderHighlight();
		return;
	}

	m_finderTargetWindow = targetWindow;
	if (!m_finderOverlay.ShowForWindow(highlightWindow, this))
		ClearWindowFinderHighlight();
}

BOOL CPage3::SelectProcessByPid(DWORD processId)
{
	if (!m_processesExpanded) SetProcessesExpanded(TRUE);
	std::vector<DWORD> processIds;
	if (processId)
		processIds.push_back(processId);
	return SelectProcessesByPid(processIds);
}

BOOL CPage3::IsBrowserCandidateHooked(const BrowserLaunchWatch::Identity& identity) const
{
	HookProcessIdentityInfo record = {};
	return m_processRegistry && m_processRegistry->Get(identity.pid, identity.time, &record) &&
		record.hookState == PROCESS_HOOK_STATE_SUCCEEDED;
}

static std::vector<BrowserLaunchWatch::Node> ReadBrowserNodes(
	const ProxyProcessIdentity::Snapshot& snapshot, const std::wstring& path, DWORD sessionId,
	unsigned* unreadable = NULL)
{
	std::vector<BrowserLaunchWatch::Node> nodes;
	if (unreadable) *unreadable = 0;
	if (!snapshot.complete) return nodes;
	const std::wstring name = path.substr(path.find_last_of(L"\\/") + 1);
	const BOOL modern = IsVistaOrLater();
	ProcessImagePath::Resolver resolver;
	if (modern) resolver.Refresh();
	for (const auto& process : snapshot.processes)
	{
		if (!process.creationTime || process.sessionId != sessionId || _wcsicmp(process.name.c_str(), name.c_str())) continue;
		std::wstring actualPath;
		if (modern)
		{
			if (!ProcessImagePath::Query(process.pid, actualPath))
			{
				if (unreadable) ++*unreadable;
				continue;
			}
			actualPath = resolver.Convert(actualPath);
		}
		else
		{
			ProcessCommandLine::Handle handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process.pid));
			TCHAR buffer[MAX_PATH] = {};
			if (!handle.value || !ProcessCommandLine::SameLifetime(handle.value, process.creationTime) ||
				!GetProcessFullPath(handle.value, buffer, _countof(buffer)))
			{
				if (unreadable) ++*unreadable;
				continue;
			}
			actualPath = buffer;
		}
		if (_wcsicmp(actualPath.c_str(), path.c_str())) continue;
		std::wstring commandLine;
		const auto role = ProcessCommandLine::Query(process.pid, process.creationTime, commandLine) ?
			BrowserLaunchWatch::Classify(commandLine) : BrowserLaunchWatch::Unknown;
		nodes.push_back({ {process.pid, process.creationTime}, process.parentPid, process.sessionId, actualPath, role });
	}
	// Path queries use a PID. Discard exited/reused identities after enrichment.
	ProxyProcessIdentity::Snapshot after;
	ProxyProcessIdentity::QuerySnapshot(after);
	nodes.erase(std::remove_if(nodes.begin(), nodes.end(), [&](const BrowserLaunchWatch::Node& node) {
		return !BrowserLaunchWatch::Matches(after, node.identity);
	}), nodes.end());
	return nodes;
}

BrowserLaunchWatch::Observation CPage3::CaptureBrowserCandidates(LPCTSTR path, BOOL shellLaunch)
{
	BrowserLaunchWatch::Observation observation;
	if (!BrowserLaunchWatch::Supported(path) || !m_processRegistry ||
		(theApp.GetAutomationOptions().enabled && !shellLaunch) || !g_MainTab || !g_MainTab->IsProxyRunning()) return observation;
	TCHAR fullPath[MAX_PATH];
	const DWORD length = GetFullPathName(path, _countof(fullPath), fullPath, NULL);
	if (!length || length >= _countof(fullPath)) return observation;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot))
	{
		g_MainTab->AddLogText(0, Localization::Get(_T("browser_reuse.log_scan_failed")));
		return observation;
	}
	bool foundSession = false;
	for (const auto& process : snapshot.processes)
	{
		if (process.pid != GetCurrentProcessId()) continue;
		observation.sessionId = process.sessionId;
		foundSession = true;
		break;
	}
	if (!foundSession) return observation;
	observation.path = fullPath;
	// Keep already-hooked roots too: their existing/restarted network service may not be hooked.
	unsigned unreadable = 0;
	for (const auto& instance : BrowserLaunchWatch::Instances(ReadBrowserNodes(snapshot, observation.path, observation.sessionId, &unreadable)))
		observation.candidates.push_back(instance.main.identity);
	g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_candidates"),
		fullPath, static_cast<unsigned>(observation.candidates.size()), unreadable));
	return observation;
}

static CString BrowserDataDirectory(const CString& commandLine)
{
	int count = 0;
	LPWSTR* argv = CommandLineToArgvW(commandLine, &count);
	if (!argv) return CString();
	CString directory;
	for (int i = 1; i < count; ++i)
	{
		const CString argument(argv[i]);
		if (argument == L"--") break;
		if (argument.Left(16) == L"--user-data-dir=") directory = argument.Mid(16);
	}
	LocalFree(argv);
	if (directory.IsEmpty() || PathIsRelative(directory)) return CString();
	WCHAR full[MAX_PATH] = {};
	const DWORD length = GetFullPathName(directory, _countof(full), full, NULL);
	if (!length || length >= _countof(full)) return CString();
	WCHAR expanded[MAX_PATH] = {};
	const DWORD size = GetLongPathName(full, expanded, _countof(expanded));
	directory = size && size < _countof(expanded) ? expanded : full;
	directory.TrimRight(L"\\/");
	return directory;
}

BOOL CPage3::ConfirmAppLaunchWithExistingInstances(LPCTSTR targetPath, BOOL packaged,
	const CString& arguments, const LaunchProxyTarget* target)
{
	if (!packaged && BrowserLaunchWatch::Supported(targetPath))
		return ConfirmBrowserLaunchWithExistingInstances(targetPath, arguments, target);

	CString image = targetPath;
	if (!packaged)
	{
		WCHAR full[MAX_PATH + 1024];
		const DWORD length = GetFullPathNameW(targetPath, _countof(full), full, nullptr);
		if (!length || length >= _countof(full)) return TRUE;
		image = full;
		WCHAR expanded[_countof(full)];
		const DWORD expandedLength = GetLongPathNameW(full, expanded, _countof(expanded));
		if (expandedLength && expandedLength < _countof(expanded)) image = expanded;
	}

	DWORD session = 0;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) ||
		!ProxyProcessIdentity::QuerySnapshot(snapshot) || !snapshot.complete) return TRUE;
	const CString name = packaged ? image : CString(PathFindFileNameW(image));
	const DWORD access = IsVistaOrLater() ? 0x1000 : PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
	for (const auto& candidate : snapshot.processes)
	{
		if (!candidate.creationTime || candidate.sessionId != session ||
			(!packaged && name.CompareNoCase(candidate.name.c_str()) != 0)) continue;

		HookProcessIdentityInfo hooked = {};
		if (m_processRegistry && m_processRegistry->Get(candidate.pid, candidate.creationTime, &hooked) &&
			hooked.hookState == PROCESS_HOOK_STATE_SUCCEEDED) continue;

		ProcessCommandLine::Handle process(OpenProcess(access, FALSE, candidate.pid));
		if (!process.value || !ProcessCommandLine::SameLifetime(process.value, candidate.creationTime)) continue;
		WCHAR path[MAX_PATH + 1024];
		const bool matches = packaged ? MatchesPackagedProcess(process.value, image) :
			GetProcessFullPath(process.value, path, _countof(path)) && image.CompareNoCase(path) == 0;
		if (!matches) continue;

		const CString message = Localization::Format(L"launch.external_app_running", static_cast<LPCTSTR>(name));
		return MessageBox(message, Localization::Get(L"launch.external_app_title"),
			MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND) == IDOK;
	}
	return TRUE;
}

BOOL CPage3::ConfirmBrowserLaunchWithExistingInstances(LPCTSTR path, const CString& arguments,
	const LaunchProxyTarget* target)
{
	if (!g_MainTab) return TRUE;
	TCHAR fullPath[MAX_PATH] = {};
	const DWORD length = GetFullPathName(path, _countof(fullPath), fullPath, NULL);
	if (!length || length >= _countof(fullPath))
	{
		MessageBox(Localization::Get(_T("browser_reuse.check_failed")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONWARNING);
		return FALSE;
	}
	const auto hooked = [this, target](const BrowserLaunchWatch::Identity& identity) {
		return IsBrowserCandidateHooked(identity) &&
			g_MainTab->GetPage1()->MatchesRuntimeRoute(identity.pid, identity.time, target);
	};
	const CString requestedDirectory = BrowserDataDirectory(L"browser.exe " + arguments);
	std::vector<BrowserLaunchWatch::Instance> instances;
	DWORD sessionId = 0;
	const auto scan = [&]() -> BOOL {
		ProxyProcessIdentity::Snapshot snapshot;
		if (!ProxyProcessIdentity::QuerySnapshot(snapshot) || !snapshot.complete) return FALSE;
		bool foundSession = false;
		for (const auto& process : snapshot.processes)
		{
			if (process.pid == GetCurrentProcessId())
			{
				sessionId = process.sessionId;
				foundSession = true;
				break;
			}
		}
		if (!foundSession) return FALSE;
		unsigned unreadable = 0;
		const auto nodes = ReadBrowserNodes(snapshot, fullPath, sessionId, &unreadable);
		if (unreadable) return FALSE;
		std::vector<BrowserLaunchWatch::Identity> roots;
		for (const auto& instance : BrowserLaunchWatch::Instances(nodes))
		{
			if (!requestedDirectory.IsEmpty())
			{
				std::wstring commandLine;
				if (ProcessCommandLine::Query(instance.main.identity.pid, instance.main.identity.time, commandLine))
				{
					const CString directory = BrowserDataDirectory(commandLine.c_str());
					if (!directory.IsEmpty() && directory.CompareNoCase(requestedDirectory) != 0) continue;
				}
			}
			roots.push_back(instance.main.identity);
		}
		instances = BrowserLaunchWatch::IncompleteInstances(nodes, roots, hooked);
		return TRUE;
	};
	if (!scan())
	{
		MessageBox(Localization::Get(_T("browser_reuse.check_failed")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONWARNING);
		return FALSE;
	}
	if (instances.empty()) return TRUE;
	const TCHAR* separator = _tcsrchr(fullPath, _T('\\'));
	const CString name(separator ? separator + 1 : fullPath);
	const CString prompt = Localization::Format(_T("browser_reuse.prelaunch"),
		static_cast<unsigned>(instances.size()), static_cast<LPCTSTR>(name), static_cast<LPCTSTR>(name));
	if (MessageBox(prompt, Localization::Get(_T("browser_reuse.title")),
		MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) != IDOK)
	{
		return FALSE;
	}
	if (!scan())
	{
		MessageBox(Localization::Get(_T("browser_reuse.check_failed")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONWARNING);
		return FALSE;
	}
	if (instances.empty()) return TRUE;
	MessageBox(Localization::Format(_T("browser_reuse.still_running"), static_cast<unsigned>(instances.size())),
		Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONWARNING);
	return FALSE;
}

void CPage3::WatchBrowserLaunch(BrowserLaunchWatch::Observation observation,
	DWORD pid, ULONGLONG time, DWORD started)
{
	if (!pid || !time || observation.candidates.empty()) return;
	observation.launched = { pid, time };
	observation.started = started;
	m_browserLaunches.push_back(observation);
	SetTimer(TIMER_BROWSER_LAUNCH, 250, NULL);
}

void CPage3::CheckBrowserLaunches()
{
	if (m_showingBrowserWarning) return;
	if (!g_MainTab || !g_MainTab->IsProxyRunning())
	{
		ClearBrowserNotifications();
		KillTimer(TIMER_BROWSER_LAUNCH);
		return;
	}
	if (!m_browserLaunches.empty())
	{
		ProxyProcessIdentity::Snapshot snapshot;
		ProxyProcessIdentity::QuerySnapshot(snapshot);
		const auto hooked = [this](const BrowserLaunchWatch::Identity& identity) { return IsBrowserCandidateHooked(identity); };
		for (size_t index = 0; index < m_browserLaunches.size();)
		{
			std::vector<BrowserLaunchWatch::Identity> candidates;
			const auto result = BrowserLaunchWatch::Evaluate(m_browserLaunches[index], GetTickCount(), snapshot, candidates);
			if (result == BrowserLaunchWatch::Pending) { ++index; continue; }
			auto observation = m_browserLaunches[index];
			m_browserLaunches.erase(m_browserLaunches.begin() + index);
			if (result != BrowserLaunchWatch::Suggest)
			{
				g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_discarded"), observation.path.c_str()));
				continue;
			}
			const auto instances = BrowserLaunchWatch::IncompleteInstances(
				ReadBrowserNodes(snapshot, observation.path, observation.sessionId), candidates, hooked);
			if (instances.empty())
			{
				g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_resolved"), observation.path.c_str()));
				continue;
			}
			g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_risk"), observation.path.c_str()));
			observation.candidates.clear();
			for (const auto& instance : instances) observation.candidates.push_back(instance.main.identity);
			// Merge repeated launches into the same still-visible notification only
			// when the browser lifetime is shared. A restarted browser is a new event.
			bool merged = false;
			for (auto& notice : m_browserNotifications)
			{
				if (notice.sessionId != observation.sessionId || _wcsicmp(notice.path.c_str(), observation.path.c_str())) continue;
				bool overlap = false;
				for (const auto& a : notice.candidates)
					for (const auto& b : observation.candidates) overlap |= a.pid == b.pid && a.time == b.time;
				if (!overlap) continue;
				for (const auto& identity : observation.candidates)
				{
					const auto found = std::find_if(notice.candidates.begin(), notice.candidates.end(),
						[&](const BrowserLaunchWatch::Identity& old) { return old.pid == identity.pid && old.time == identity.time; });
					if (found == notice.candidates.end()) notice.candidates.push_back(identity);
				}
				merged = true;
				break;
			}
			if (!merged) m_browserNotifications.push_back(observation);
		}
	}
	if (!m_browserNotificationActive && !m_browserNotifications.empty())
	{
		const auto& notice = m_browserNotifications.front();
		const CString name(notice.path.substr(notice.path.find_last_of(L"\\/") + 1).c_str());
		m_browserNotificationActive = TRUE;
		CProxyLaneDlg* owner = static_cast<CProxyLaneDlg*>(GetTopLevelParent());
		if (!owner || !owner->ShowBrowserNotification(name)) DismissBrowserNotification();
	}
	// Waiting for a notification click/timeout does not poll system processes.
	if (m_browserLaunches.empty() && (m_browserNotificationActive || m_browserNotifications.empty()))
		KillTimer(TIMER_BROWSER_LAUNCH);
}

void CPage3::DismissBrowserNotification()
{
	if (!m_browserNotificationActive) return;
	m_browserNotificationActive = FALSE;
	if (!m_browserNotifications.empty()) m_browserNotifications.erase(m_browserNotifications.begin());
	if (!m_browserNotifications.empty()) SetTimer(TIMER_BROWSER_LAUNCH, 250, NULL);
}

void CPage3::ClearBrowserNotifications()
{
	m_pendingBrowserSelection.clear();
	const BOOL active = m_browserNotificationActive;
	m_browserNotificationActive = FALSE;
	m_browserNotifications.clear();
	m_browserLaunches.clear();
	if (active)
	{
		CProxyLaneDlg* owner = static_cast<CProxyLaneDlg*>(GetTopLevelParent());
		if (owner) owner->HideBrowserNotification();
	}
}

void CPage3::OpenBrowserNotification()
{
	if (!m_browserNotificationActive || m_browserNotifications.empty()) return;
	const auto observation = m_browserNotifications.front();
	DismissBrowserNotification();
	static_cast<CProxyLaneDlg*>(GetTopLevelParent())->HideBrowserNotification();
	CWnd* owner = GetTopLevelParent();
	if (!owner || !owner->IsWindowEnabled() || m_showingBrowserWarning || m_terminating ||
		m_btnWindowFinder.IsTracking() || !g_MainTab || !g_MainTab->IsProxyRunning()) return;
	ProxyProcessIdentity::Snapshot snapshot;
	ProxyProcessIdentity::QuerySnapshot(snapshot);
	if (!snapshot.complete)
	{
		MessageBox(Localization::Get(_T("browser_reuse.check_failed")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONINFORMATION);
		return;
	}
	const auto hooked = [this](const BrowserLaunchWatch::Identity& identity) { return IsBrowserCandidateHooked(identity); };
	const auto candidates = observation.candidates;
	const auto nodes = ReadBrowserNodes(snapshot, observation.path, observation.sessionId);
	const auto instances = BrowserLaunchWatch::IncompleteInstances(nodes, candidates, hooked);
	if (instances.empty())
	{
		MessageBox(Localization::Get(_T("browser_reuse.resolved")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONINFORMATION);
		return;
	}
	CString details;
	const CString name(observation.path.substr(observation.path.find_last_of(L"\\/") + 1).c_str());
	const auto append = [&](const BrowserLaunchWatch::Identity& identity, LPCTSTR role, bool child) {
		if (child) details += _T("   ");
		details += Localization::Format(_T("browser_reuse.process"), static_cast<LPCTSTR>(name),
			identity.pid, static_cast<LPCTSTR>(Localization::Get(role)), static_cast<LPCTSTR>(Localization::Get(hooked(identity) ?
				_T("browser_reuse.hooked") : _T("browser_reuse.unhooked"))));
	};
	for (const auto& instance : instances)
	{
		append(instance.main.identity, instance.main.role == BrowserLaunchWatch::Main ?
			_T("browser_reuse.main") : _T("browser_reuse.unknown_root"), false);
		for (const auto& network : instance.networks) append(network, _T("browser_reuse.network"), true);
		if (instance.networks.empty()) details += Localization::Get(_T("browser_reuse.unknown_network"));
		details += _T("\r\n");
	}
	m_showingBrowserWarning = TRUE;
	CBrowserReuseDialog dialog(name, details, owner);
	const INT_PTR choice = dialog.DoModal();
	if (choice == IDC_BROWSER_REUSE_TERMINATE || choice == IDC_BROWSER_REUSE_PROXY)
	{
		// Freeze the scope to the main/network identities actually shown. Do
		// not add new children or another browser instance after the user clicks.
		std::vector<BrowserLaunchWatch::Identity> targets;
		for (const auto& instance : instances)
		{
			targets.push_back(instance.main.identity);
			targets.insert(targets.end(), instance.networks.begin(), instance.networks.end());
		}
		g_MainTab->HideTransientStatus();
		ApplyBrowserProcessAction(name, targets, choice == IDC_BROWSER_REUSE_TERMINATE);
	}
	if (choice == IDOK)
	{
		g_MainTab->HideTransientStatus();
		CancelLaunchSelection();
		g_MainTab->SelectPage(CMainTab::PAGE_APPLICATIONS);
		ProxyProcessIdentity::Snapshot current;
		ProxyProcessIdentity::QuerySnapshot(current);
		const auto remaining = BrowserLaunchWatch::IncompleteInstances(
			ReadBrowserNodes(current, observation.path, observation.sessionId), candidates, hooked);
		for (const auto& instance : remaining)
		{
			std::vector<BrowserLaunchWatch::Identity> related = instance.networks;
			related.push_back(instance.main.identity);
			for (const auto& candidate : related)
				m_pendingBrowserSelection.push_back(candidate);
		}
		m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
		// A background host may not have populated the list yet. Select only
		// after its asynchronous snapshot has been applied, rechecking identities.
		if (!m_processesExpanded) SetProcessesExpanded(TRUE);
		UpdatePslist(FALSE);
		if (m_pendingBrowserSelection.empty())
			SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(_T("browser_reuse.gone")));
	}
	m_showingBrowserWarning = FALSE;
}

void CPage3::ApplyBrowserProcessAction(const CString& name,
	const std::vector<BrowserLaunchWatch::Identity>& targets, BOOL terminate)
{
	CWnd* owner = GetTopLevelParent();
	const CString title = Localization::Get(terminate ? _T("browser_reuse.terminate") : _T("browser_reuse.proxy"));
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot))
	{
		owner->MessageBox(Localization::Get(_T("page3.read_failed")), title, MB_OK | MB_ICONWARNING);
		return;
	}
	std::vector<BrowserLaunchWatch::Identity> active;
	int skipped = 0;
	for (const auto& target : targets)
	{
		if (!BrowserLaunchWatch::Matches(snapshot, target) || (!terminate && IsBrowserCandidateHooked(target)))
			++skipped;
		else active.push_back(target);
	}
	if (terminate && !active.empty())
	{
		CString names;
		for (size_t i = 0; i < active.size() && i < 10; ++i)
		{
			CString line;
			line.Format(_T("%s (PID %lu)\r\n"), static_cast<LPCTSTR>(name), active[i].pid);
			names += line;
		}
		if (active.size() > 10) names += _T("...\r\n");
		if (owner->MessageBox(Localization::Format(_T("page3.end_confirm"),
			static_cast<int>(active.size()), static_cast<LPCTSTR>(names)), title,
			MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return;
	}
	std::vector<DWORD> errors;
	if (terminate)
	{
		std::vector<ProcessActions::TerminationTarget> exact;
		for (const auto& target : active) exact.push_back({ target.pid, target.time });
		errors = ProcessActions::TerminateExactProcesses(exact);
	}
	else if (!active.empty())
	{
		char pipe[MAX_PATH] = {};
		IProxyReceptionCentre* prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
		if (!g_MainTab->IsProxyRunning() || !prc || !prc->GetPRCPipeName(pipe, MAX_PATH))
		{
			owner->MessageBox(Localization::Get(_T("page3.start_proxy_first")), title, MB_OK | MB_ICONWARNING);
			return;
		}
		for (const auto& target : active)
		{
			SetLastError(ERROR_SUCCESS);
			const BOOL hooked = HookProcess(target.pid, pipe, target.time);
			const DWORD error = GetLastError();
			errors.push_back(hooked ? ERROR_SUCCESS : (error ? error : ERROR_GEN_FAILURE));
		}
	}
	int succeeded = 0, failed = 0;
	CString failures;
	for (size_t i = 0; i < errors.size(); ++i)
	{
		if (!errors[i]) ++succeeded;
		else if (++failed <= 10) failures += Localization::Format(_T("page3.end_error"),
			static_cast<LPCTSTR>(name), active[i].pid, errors[i]);
	}
	CString summary = Localization::Format(_T("page3.result_summary"),
		static_cast<int>(targets.size()), succeeded, failed, skipped);
	if (skipped) summary += _T("\r\n") + Localization::Get(_T("browser_reuse.skipped"));
	if (failed) summary += _T("\r\n\r\n") + failures;
	summary += _T("\r\n\r\n") + Localization::Get(terminate ?
		_T("browser_reuse.restart") : _T("browser_reuse.connections"));
	owner->MessageBox(summary, title, MB_OK | (failed ? MB_ICONWARNING : MB_ICONINFORMATION));
	UpdatePslist(FALSE);
}

void CPage3::CancelLaunchSelection()
{
	m_pendingBrowserSelection.clear();
	KillTimer(TIMER_LAUNCHED_PROCESS);
	m_launchedProcessId = 0;
	m_launchedProcessTime = 0;
}

BOOL CPage3::TrySelectLaunchedProcess()
{
	if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible())
	{
		CancelLaunchSelection();
		return FALSE;
	}
	std::map<DWORD, _myPROCESSINFO>::const_iterator process =
		m_processSortData.find(m_launchedProcessId);
	if (process == m_processSortData.end() || !process->second.hasStartTime ||
		process->second.startTimeValue != m_launchedProcessTime) return FALSE;
	const DWORD pid = m_launchedProcessId;
	CancelLaunchSelection();
	return SelectProcessByPid(pid);
}

void CPage3::RefreshLaunchedProcess(DWORD pid, HANDLE process, ULONGLONG creationTime)
{
	CancelLaunchSelection();
	// Record launched VMess target processes even when Page3 is currently hidden.
	if (pid && g_MainTab && g_MainTab->GetPage1())
	{
		ULONGLONG recordedTime = creationTime;
		if (!recordedTime && process)
			recordedTime = ProcessActions::CreationTime(process);
		std::wstring procPath;
		ProcessImagePath::Query(pid, procPath);
		const size_t slash = procPath.find_last_of(L"\\/");
		const std::wstring baseName = slash != std::wstring::npos ? procPath.substr(slash + 1) : procPath;
		g_MainTab->GetPage1()->RecordVmessLaunchedProcess(pid, recordedTime, baseName.c_str());
	}
	// Launching from another page or a background instance must not switch
	// pages, enumerate hidden processes, or schedule a later forced selection.
	if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible()) return;
	HANDLE queried = NULL;
	if (pid && !process && !creationTime)
	{
		queried = OpenProcess(0x1000, FALSE, pid);
		if (!queried) queried = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		process = queried;
	}
	if (!creationTime && process) creationTime = ProcessActions::CreationTime(process);
	if (queried) CloseHandle(queried);
	m_launchedProcessId = pid;
	m_launchedProcessTime = creationTime;
	m_launchSelectionTick = GetTickCount();
	UpdatePslist(FALSE);
	if (!pid || !creationTime || TrySelectLaunchedProcess()) CancelLaunchSelection();
	else SetTimer(TIMER_LAUNCHED_PROCESS, 150, NULL);
}

BOOL CPage3::SelectProcessesByPid(const std::vector<DWORD>& processIds)
{
	if (!m_processesExpanded) SetProcessesExpanded(TRUE);
	if (processIds.empty() || !m_ListCtrl.GetSafeHwnd())
		return FALSE;

	std::set<DWORD> targetIds(processIds.begin(), processIds.end());
	m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
	int firstSelectedItem = -1;
	int selectedCount = 0;
	const int itemCount = m_ListCtrl.GetItemCount();
	for (int item = 0; item < itemCount; ++item)
	{
		DWORD itemProcessId = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		if (targetIds.find(itemProcessId) == targetIds.end())
			continue;
		m_ListCtrl.SetItemState(
			item,
			LVIS_SELECTED | (firstSelectedItem < 0 ? LVIS_FOCUSED : 0),
			LVIS_SELECTED | LVIS_FOCUSED);
		if (firstSelectedItem < 0)
			firstSelectedItem = item;
		++selectedCount;
	}
	if (firstSelectedItem >= 0)
	{
		m_ListCtrl.SetSelectionMark(firstSelectedItem);
		m_ListCtrl.EnsureVisible(firstSelectedItem, FALSE);
		m_ListCtrl.SetFocus();
	}
	return selectedCount > 0;
}

void CPage3::CollectDescendantProcessIds(
	DWORD rootProcessId,
	std::vector<DWORD>& descendants) const
{
	descendants.clear();
	if (!rootProcessId ||
		m_processSortData.find(rootProcessId) == m_processSortData.end())
	{
		return;
	}

	std::map<DWORD, std::vector<DWORD> > children;
	for (std::map<DWORD, _myPROCESSINFO>::const_iterator process =
		m_processSortData.begin(); process != m_processSortData.end(); ++process)
	{
		const _myPROCESSINFO& child = process->second;
		std::map<DWORD, _myPROCESSINFO>::const_iterator parent =
			m_processSortData.find(child.parentPid);
		BOOL validParent = child.parentPid != 0
			&& child.parentPid != child.pid
			&& parent != m_processSortData.end();
		if (validParent && parent->second.hasStartTime && child.hasStartTime &&
			parent->second.startTimeValue > child.startTimeValue)
		{
			validParent = FALSE;
		}
		if (validParent)
			children[child.parentPid].push_back(child.pid);
	}

	std::set<DWORD> visited;
	visited.insert(rootProcessId);
	std::vector<DWORD> pending;
	pending.push_back(rootProcessId);
	for (size_t pendingIndex = 0; pendingIndex < pending.size(); ++pendingIndex)
	{
		std::map<DWORD, std::vector<DWORD> >::const_iterator childList =
			children.find(pending[pendingIndex]);
		if (childList == children.end())
			continue;
		for (size_t childIndex = 0;
			childIndex < childList->second.size(); ++childIndex)
		{
			DWORD childProcessId = childList->second[childIndex];
			if (!visited.insert(childProcessId).second)
				continue;
			descendants.push_back(childProcessId);
			pending.push_back(childProcessId);
		}
	}

	std::sort(
		descendants.begin(),
		descendants.end(),
		[this](DWORD leftProcessId, DWORD rightProcessId)
		{
			std::map<DWORD, _myPROCESSINFO>::const_iterator left =
				m_processSortData.find(leftProcessId);
			std::map<DWORD, _myPROCESSINFO>::const_iterator right =
				m_processSortData.find(rightProcessId);
			if (left != m_processSortData.end() && right != m_processSortData.end() &&
				left->second.treeOrder != right->second.treeOrder)
			{
				return left->second.treeOrder < right->second.treeOrder;
			}
			return leftProcessId < rightProcessId;
		});
}

void CPage3::RestoreProcessPageSubtitle()
{
	// The selection tip only makes sense while the process list is shown.
	SetDlgItemText(
		IDC_STATIC_PAGE_SUBTITLE,
		Localization::Get(m_processesExpanded ? _T("page3.list_tip") : _T("page3.subtitle")));
}

LRESULT CPage3::OnWindowFinderBegin(WPARAM, LPARAM)
{
	CancelProcessRefresh();
	KillTimer(TIMER_PSLIST);
	ClearWindowFinderHighlight();
	if (m_windowFinderToolTip.GetSafeHwnd())
		m_windowFinderToolTip.Pop();
	SetDlgItemText(
		IDC_STATIC_PAGE_SUBTITLE,
		Localization::Get(_T("page3.finder_active_tip")));
	return 0;
}

LRESULT CPage3::OnWindowFinderUpdate(WPARAM, LPARAM parameter)
{
	UpdateWindowFinderHighlight(reinterpret_cast<HWND>(parameter));
	return 0;
}

LRESULT CPage3::OnWindowFinderComplete(WPARAM, LPARAM parameter)
{
	HWND targetWindow = reinterpret_cast<HWND>(parameter);
	ClearWindowFinderHighlight();
	RestoreProcessPageSubtitle();
	SetTimer(TIMER_PSLIST, 2000, NULL);

	DWORD pid = 0; HWND highlight = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, pid, highlight)) return 0;
	HANDLE process = OpenProcess(IsVistaOrLater() ? 0x1000 : PROCESS_QUERY_INFORMATION, FALSE, pid);
	const ULONGLONG time = process ? ProcessActions::CreationTime(process) : 0;
	if (process) CloseHandle(process);
	// Bind the delayed action to the process lifetime observed at the drop.
	if (!time)
	{
		MessageBox(Localization::Get(L"page3.target_exited"), Localization::Get(L"page3.target_unavailable"), MB_ICONWARNING);
		return 0;
	}
	m_pendingFinderTarget = targetWindow;
	m_pendingFinderPid = pid;
	m_pendingFinderTime = time;
	UpdatePslist(TRUE);
	return 0;
}

LRESULT CPage3::FinishWindowFinder(HWND targetWindow, DWORD expectedPid, ULONGLONG expectedTime)
{
	DWORD processId = 0;
	HWND highlightWindow = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, processId, highlightWindow))
	{
		MessageBox(
			Localization::Get(_T("page3.no_window")),
			Localization::Get(_T("page3.no_target_title")),
			MB_ICONINFORMATION);
		return 0;
	}

	const auto identity = m_processSortData.find(processId);
	if (processId != expectedPid || identity == m_processSortData.end() ||
		identity->second.startTimeValue != expectedTime || !SelectProcessByPid(processId))
	{
		MessageBox(
			Localization::Get(_T("page3.target_exited")),
			Localization::Get(_T("page3.target_unavailable")),
			MB_ICONWARNING);
		return 0;
	}

	std::vector<DWORD> descendantProcessIds;
	CollectDescendantProcessIds(processId, descendantProcessIds);
	if (!descendantProcessIds.empty())
	{
		CString targetName = Localization::Get(_T("page3.unknown_process"));
		std::map<DWORD, _myPROCESSINFO>::const_iterator targetProcess =
			m_processSortData.find(processId);
		if (targetProcess != m_processSortData.end() &&
			targetProcess->second.proname[0])
		{
			targetName = targetProcess->second.proname;
		}

		CString confirmationText;
		confirmationText = Localization::Format(
			_T("page3.children_header"),
			(LPCTSTR)targetName,
			processId,
			static_cast<unsigned int>(descendantProcessIds.size()));
		const size_t maxDisplayedChildren = 5;
		for (size_t index = 0;
			index < descendantProcessIds.size() && index < maxDisplayedChildren;
			++index)
		{
			DWORD childProcessId = descendantProcessIds[index];
			CString childName = Localization::Get(_T("page3.unknown_process"));
			std::map<DWORD, _myPROCESSINFO>::const_iterator childProcess =
				m_processSortData.find(childProcessId);
			if (childProcess != m_processSortData.end() &&
				childProcess->second.proname[0])
			{
				childName = childProcess->second.proname;
			}
			CString childLine;
			childLine = Localization::Format(
				_T("page3.child_line"),
				static_cast<unsigned int>(index + 1),
				(LPCTSTR)childName,
				childProcessId);
			confirmationText += childLine;
		}
		if (descendantProcessIds.size() > maxDisplayedChildren)
		{
			CString omittedText;
			omittedText = Localization::Format(
				_T("page3.children_more"),
				static_cast<unsigned int>(
					descendantProcessIds.size() - maxDisplayedChildren));
			confirmationText += omittedText;
		}
		confirmationText += Localization::Get(_T("page3.children_question"));

		const int confirmation = MessageBox(
			confirmationText,
			Localization::Get(_T("page3.children_title")),
			MB_YESNOCANCEL | MB_ICONQUESTION);
		if (confirmation == IDCANCEL)
			return 0;
		if (confirmation == IDYES)
		{
			std::vector<DWORD> processesToProxy;
			processesToProxy.push_back(processId);
			processesToProxy.insert(
				processesToProxy.end(),
				descendantProcessIds.begin(),
				descendantProcessIds.end());
			SelectProcessesByPid(processesToProxy);
		}
	}

	OnBnClickedInjectdll();
	return 0;
}

LRESULT CPage3::OnWindowFinderCancel(WPARAM, LPARAM)
{
	m_pendingFinderTarget = NULL;
	ClearWindowFinderHighlight();
	RestoreProcessPageSubtitle();
	SetTimer(TIMER_PSLIST, 2000, NULL);
	return 0;
}

int CPage3::UpdatePslist(BOOL bRefresh)
{
	if (!m_processesExpanded || !IsWindowVisible() || m_applyingProcesses ||
		m_btnWindowFinder.IsTracking() || m_terminating) return 0;
	const CString unknown = Localization::Get(L"page3.unknown_process");
	if (m_processQuery.Request([unknown](std::list<_myPROCESSINFO>& rows) {
		try { return GetProcessList(rows, unknown) >= 0; }
		catch (CException* error) { error->Delete(); return false; }
	}))
	{
		m_processQueryTick = GetTickCount();
		m_processSlowShown = FALSE;
		m_processLoading = TRUE;
		m_processSpinnerTick = 0;
		// Temporarily disabled. Keep the animation implementation for later reuse.
		// SetTimer(TIMER_PROCESS_SPINNER, 50, NULL);
		// DrawProcessLoadingIndicator();
	}
	// Also poll a previous in-flight query after collapse/reopen. Never create a second worker.
	if (!m_pollingProcesses) m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 100, NULL) != 0;
	return 0;
}

void CPage3::OnShowWindow(BOOL show, UINT status)
{
	CModernDialog::OnShowWindow(show, status);
	if (!show)
	{
		CancelProcessRefresh();
		if (m_inFlightLatencyGroup.Left(6) == L"chain:")
			CancelLatencyProbe();
	}
	else
		PostMessage(WM_PROCESS_LIST_REQUEST);
}

void CPage3::OnDestroy()
{
	CancelLatencyProbe();
	if (m_latencyTestProxy)
	{
		ReleaseGlobalProxyInstance();
		m_latencyTestProxy = NULL;
	}
	CancelProcessRefresh();
	CModernDialog::OnDestroy();
}

LRESULT CPage3::OnProcessListRequest(WPARAM, LPARAM)
{
	UpdatePslist(TRUE);
	return 0;
}

void CPage3::CancelProcessRefresh()
{
	m_pendingBrowserSelection.clear();
	KillTimer(TIMER_PROCESS_FILTER);
	KillTimer(TIMER_PROCESS_RESULT);
	KillTimer(TIMER_PROCESS_SPINNER);
	m_pollingProcesses = FALSE;
	m_processLoading = FALSE;
	// Temporarily disabled. Keep the animation implementation for later reuse.
	// DrawProcessLoadingIndicator();
	m_processQuery.Cancel();
	m_pendingFinderTarget = NULL;
	m_pendingProcessRows.clear();
	if (m_applyingProcesses)
	{
		// A partially installed snapshot must not become actionable after reopening.
		m_ListCtrl.DeleteAllItems();
		m_processSortData.clear();
		m_displayedProcesses.clear();
		m_processTreePrefixes.clear();
		m_processTreeParents.clear();
	}
	m_applyingProcesses = FALSE;
	if (m_btnInject.GetSafeHwnd()) m_btnInject.EnableWindow(TRUE);
	if (m_btnWindowFinder.GetSafeHwnd()) m_btnWindowFinder.EnableWindow(TRUE);
	if (m_btnTerminate.GetSafeHwnd()) m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
}

void CPage3::DrawProcessLoadingIndicator()
{
	if (!m_processLoadingIndicator.GetSafeHwnd()) return;
	const BOOL loading = m_processLoading && m_processesExpanded;
	m_processLoadingIndicator.ShowWindow(loading ? SW_SHOWNA : SW_HIDE);
	if (!loading) return;
	m_processLoadingIndicator.SetAngle(static_cast<float>((m_processSpinnerTick % 24) * 15));
	if (m_processLoading && m_processesExpanded)
		m_processLoadingIndicator.Invalidate(FALSE);
}

CString CPage3::ProcessDisplayName(const _myPROCESSINFO& info) const
{
	CString name;
	if (m_sortState == PROCESS_SORT_NONE)
	{
		const auto prefix = m_processTreePrefixes.find(info.pid);
		if (prefix != m_processTreePrefixes.end()) name = prefix->second;
		if (m_filterText.IsEmpty() && m_processTreeParents.count(info.pid))
		{
			const auto collapsed = m_collapsedProcessNodes.find(info.pid);
			name += collapsed != m_collapsedProcessNodes.end() &&
				collapsed->second == info.startTimeValue ? _T("[+] ") : _T("[-] ");
		}
	}
	return name + info.proname;
}

void CPage3::PollProcessList()
{
	if (!IsWindowVisible() || !m_processesExpanded) { CancelProcessRefresh(); return; }
	if (m_terminating || m_btnWindowFinder.IsTracking()) return;
	if (m_applyingProcesses) { ApplyProcessBatch(); return; }
	auto result = m_processQuery.Take();
	if (!result)
	{
		if (m_processQuery.Busy())
		{
			if (!m_processSlowShown && GetTickCount() - m_processQueryTick >= 1500)
			{
				m_processSlowShown = TRUE;
			}
			return;
		}
		KillTimer(TIMER_PROCESS_RESULT);
		KillTimer(TIMER_PROCESS_SPINNER);
		m_pollingProcesses = FALSE;
		m_processLoading = FALSE;
		// Temporarily disabled. Keep the animation implementation for later reuse.
		// DrawProcessLoadingIndicator();
		// This can be an invalidated result after reopening. Schedule a fresh scan.
		UpdatePslist(FALSE);
		return;
	}
	if (!result->succeeded)
	{
		m_pendingBrowserSelection.clear();
		KillTimer(TIMER_PROCESS_RESULT);
		KillTimer(TIMER_PROCESS_SPINNER);
		m_pollingProcesses = FALSE;
		m_processLoading = FALSE;
		// Temporarily disabled. Keep the animation implementation for later reuse.
		// DrawProcessLoadingIndicator();
		m_pendingFinderTarget = NULL;
		SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(L"page3.process_read_failed"));
		m_processStatusShown = TRUE;
		return;
	}
	m_processSortData.clear();
	for (const auto& row : result->value) m_processSortData[row.pid] = row;
	BeginFilteredUpdate(false);
}

void CPage3::ApplyProcessBatch(bool filterChanged)
{
	struct RedrawPause
	{
		CListCtrl& list;
		bool paused = false;
		void Pause()
		{
			if (paused || !list.IsWindowVisible()) return;
			paused = true;
			list.SetRedraw(FALSE);
		}
		void Resume()
		{
			if (!paused) return;
			paused = false;
			list.SetRedraw(TRUE);
			list.RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
		}
		~RedrawPause() { Resume(); }
	} redraw = { m_ListCtrl };

	const int oldTop = filterChanged ? m_ListCtrl.GetTopIndex() : 0;
	const bool hasTop = oldTop > 0 && oldTop < static_cast<int>(m_displayedProcesses.size());
	const DWORD topPid = hasTop ? m_displayedProcesses[oldTop].pid : 0;
	const ULONGLONG topTime = hasTop ? m_displayedProcesses[oldTop].startTime : 0;

	if (m_pendingProcessRows.empty() && m_processApplyIndex > 0 &&
		m_processApplyIndex == static_cast<int>(m_displayedProcesses.size()))
	{
		redraw.Pause();
		m_ListCtrl.DeleteAllItems();
		m_displayedProcesses.clear();
		m_processApplyIndex = 0;
	}

	// Publish user filters in one paint. Periodic snapshots still yield between
	// batches because native row updates can be expensive under UI Automation.
	const DWORD start = GetTickCount();
	int processed = 0;
	while (filterChanged || (processed < 64 && GetTickCount() - start < 8))
	{
		if (m_processApplyIndex > 0)
		{
			// Delete from the end so removed rows do not shift an entire suffix.
			const int row = --m_processApplyIndex;
			auto& displayed = m_displayedProcesses[row];
			const DWORD pid = displayed.pid;
			const auto next = m_pendingProcessRows.find(pid);
			if (next == m_pendingProcessRows.end() ||
				displayed.startTime != next->second.startTimeValue)
			{
				redraw.Pause();
				m_ListCtrl.DeleteItem(row);
				m_displayedProcesses.erase(m_displayedProcesses.begin() + row);
				++processed;
				continue;
			}
			const auto& info = next->second;
			const CString values[] = { ProcessDisplayName(info), CString(info.startTimeText), CString(info.propath) };
			for (int column = 1; column <= 3; ++column)
				if (displayed.columns[column - 1] != values[column - 1])
				{
					redraw.Pause();
					m_ListCtrl.SetItemText(row, column, values[column - 1]);
					displayed.columns[column - 1] = values[column - 1];
					++processed;
				}
			m_pendingProcessRows.erase(next);
		}
		else if (!m_pendingProcessRows.empty())
		{
			const auto next = m_pendingProcessRows.begin();
			const auto& info = next->second;
			CString pid; pid.Format(L"%lu", info.pid);
			redraw.Pause();
			const int row = m_ListCtrl.InsertItem(LVIF_TEXT | LVIF_PARAM,
				static_cast<int>(m_displayedProcesses.size()), pid, 0, 0, 0, info.pid);
			if (row >= 0)
			{
				DisplayedProcess displayed = { info.pid, info.startTimeValue,
					{ ProcessDisplayName(info), CString(info.startTimeText), CString(info.propath) } };
				for (int column = 1; column <= 3; ++column)
					m_ListCtrl.SetItemText(row, column, displayed.columns[column - 1]);
				m_displayedProcesses.insert(m_displayedProcesses.begin() + row, displayed);
			}
			m_pendingProcessRows.erase(next);
			processed += 4; // Insert and three columns.
		}
		else break;
	}
	if (m_processApplyIndex > 0 || !m_pendingProcessRows.empty())
	{
		// Actions already check m_applyingProcesses. Disable their buttons only
		// when installation actually spans another message-loop turn.
		m_btnInject.EnableWindow(FALSE);
		m_btnTerminate.EnableWindow(FALSE);
		m_btnWindowFinder.EnableWindow(FALSE);
		return;
	}
	SortDisplayedProcesses();
	redraw.Resume();
	if (hasTop)
	{
		const auto anchor = std::find_if(m_displayedProcesses.begin(), m_displayedProcesses.end(),
			[topPid, topTime](const DisplayedProcess& row) { return row.pid == topPid && row.startTime == topTime; });
		if (anchor != m_displayedProcesses.end())
		{
			const int offset = static_cast<int>(anchor - m_displayedProcesses.begin()) - m_ListCtrl.GetTopIndex();
			CRect rowRect;
			if (offset && m_ListCtrl.GetItemRect(0, &rowRect, LVIR_BOUNDS))
				m_ListCtrl.Scroll(CSize(0, offset * rowRect.Height()));
		}
	}
	m_ListCtrl.Invalidate(FALSE); // Refresh age shading once per completed snapshot.
	m_applyingProcesses = FALSE;
	// An explicit filter can finish while an enumeration is running or ready.
	if (m_processQuery.HasPendingResult())
		m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 100, NULL) != 0;
	else
	{
		KillTimer(TIMER_PROCESS_RESULT);
		m_pollingProcesses = FALSE;
	}
	if (!m_btnInject.IsWindowEnabled()) m_btnInject.EnableWindow(TRUE);
	if (!m_btnWindowFinder.IsWindowEnabled()) m_btnWindowFinder.EnableWindow(TRUE);
	m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
	if (m_processStatusShown)
	{
		RestoreProcessPageSubtitle();
		m_processStatusShown = FALSE;
	}
	if (m_launchedProcessId) TrySelectLaunchedProcess();
	if (!m_pendingBrowserSelection.empty())
	{
		std::vector<DWORD> selected;
		for (const auto& identity : m_pendingBrowserSelection)
		{
			const auto row = m_processSortData.find(identity.pid);
			if (row != m_processSortData.end() && row->second.startTimeValue == identity.time)
				selected.push_back(identity.pid);
		}
		m_pendingBrowserSelection.clear();
		SelectProcessesByPid(selected);
		SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(selected.empty() ?
			_T("browser_reuse.gone") : _T("browser_reuse.selected")));
	}
	if (m_pendingFinderTarget)
	{
		const HWND target = m_pendingFinderTarget;
		m_pendingFinderTarget = NULL;
		FinishWindowFinder(target, m_pendingFinderPid, m_pendingFinderTime);
	}
	const bool showEmpty = m_displayedProcesses.empty() && (!m_filterText.IsEmpty() || m_filterHooked);
	m_filterEmpty.SetWindowText(Localization::Get(m_filterHooked && m_filterText.IsEmpty() ?
		L"experience.no_hooked" : L"process.no_match"));
	if (showEmpty != (m_filterEmpty.IsWindowVisible() != FALSE))
		m_filterEmpty.ShowWindow(showEmpty ? SW_SHOWNA : SW_HIDE);
	m_showAllProcesses.ShowWindow(showEmpty ? SW_SHOWNA : SW_HIDE);
	m_launchEmpty.ShowWindow(showEmpty ? SW_SHOWNA : SW_HIDE);
	PublishProcessAccessibility(true);
	if (m_ListCtrl.AccessibilityBridge()) PostMessage(ProcessListAccessibility::RequestMessage);
}

int CALLBACK CPage3::CompareProcessItems(LPARAM leftParam, LPARAM rightParam, LPARAM sortParam)
{
	CPage3* page = reinterpret_cast<CPage3*>(sortParam);
	if (!page)
		return 0;

	DWORD leftPid = static_cast<DWORD>(leftParam);
	DWORD rightPid = static_cast<DWORD>(rightParam);
	std::map<DWORD, _myPROCESSINFO>::const_iterator leftIt =
		page->m_processSortData.find(leftPid);
	std::map<DWORD, _myPROCESSINFO>::const_iterator rightIt =
		page->m_processSortData.find(rightPid);

	// 快照中缺失的项目统一排在末尾，下一次刷新时会被移除。
	if (leftIt == page->m_processSortData.end()
		|| rightIt == page->m_processSortData.end())
	{
		if (leftIt == rightIt)
			return 0;
		return leftIt == page->m_processSortData.end() ? 1 : -1;
	}

	const _myPROCESSINFO& left = leftIt->second;
	const _myPROCESSINFO& right = rightIt->second;
	int result = 0;

	if (page->m_sortState == PROCESS_SORT_NONE || page->m_sortColumn < 0)
	{
		if (left.treeOrder < right.treeOrder)
			result = -1;
		else if (left.treeOrder > right.treeOrder)
			result = 1;
	}
	else
	{
		switch (page->m_sortColumn)
		{
		case 0:
			if (left.pid < right.pid)
				result = -1;
			else if (left.pid > right.pid)
				result = 1;
			break;

		case 1:
			result = _tcsicmp(left.proname, right.proname);
			break;

		case 2:
			// 无法读取启动时间的进程始终放在有时间的进程之后。
			if (left.hasStartTime != right.hasStartTime)
				return left.hasStartTime ? -1 : 1;
			if (left.hasStartTime)
			{
				if (left.startTimeValue < right.startTimeValue)
					result = -1;
				else if (left.startTimeValue > right.startTimeValue)
					result = 1;
			}
			break;

		case 3:
			result = _tcsicmp(left.propath, right.propath);
			break;
		}

		if (page->m_sortState == PROCESS_SORT_DESCENDING)
			result = -result;
	}

	// 主排序值相同时使用 PID 保持结果稳定。
	if (result == 0)
	{
		if (left.pid < right.pid)
			result = -1;
		else if (left.pid > right.pid)
			result = 1;
	}
	return result;
}

namespace
{
	// 父子树中的同级进程沿用原列表的默认顺序。
	struct ProcessDefaultOrderLess
	{
		const std::map<DWORD, _myPROCESSINFO>* processData;

		bool operator()(DWORD leftPid, DWORD rightPid) const
		{
			std::map<DWORD, _myPROCESSINFO>::const_iterator left = processData->find(leftPid);
			std::map<DWORD, _myPROCESSINFO>::const_iterator right = processData->find(rightPid);
			if (left == processData->end() || right == processData->end())
				return leftPid < rightPid;
			if (left->second.defaultOrder != right->second.defaultOrder)
				return left->second.defaultOrder < right->second.defaultOrder;
			return leftPid < rightPid;
		}
	};
}

void CPage3::BuildProcessTree(const std::set<std::pair<DWORD, ULONGLONG>>* filterSubset)
{
	m_processTreePrefixes.clear();
	m_processTreeParents.clear();

	auto isIncluded = [filterSubset](const _myPROCESSINFO& proc) -> bool {
		return !filterSubset || filterSubset->count(std::make_pair(proc.pid, proc.startTimeValue)) != 0;
	};

	std::map<DWORD, std::vector<DWORD> > children;
	std::vector<DWORD> roots;
	for (std::map<DWORD, _myPROCESSINFO>::iterator it = m_processSortData.begin();
		it != m_processSortData.end(); ++it)
	{
		_myPROCESSINFO& process = it->second;
		process.treeOrder = -1;
		if (!isIncluded(process))
			continue;

		std::map<DWORD, _myPROCESSINFO>::const_iterator parent =
			m_processSortData.find(process.parentPid);
		BOOL validParent = process.parentPid != 0
			&& process.parentPid != process.pid
			&& parent != m_processSortData.end()
			&& isIncluded(parent->second);

		// PID 可能在父进程退出后被复用；能读取到时间时排除明显无效的父子关系。
		if (validParent
			&& parent->second.hasStartTime
			&& process.hasStartTime
			&& parent->second.startTimeValue > process.startTimeValue)
		{
			validParent = FALSE;
		}

		if (validParent)
			children[process.parentPid].push_back(process.pid);
		else
			roots.push_back(process.pid);
	}

	ProcessDefaultOrderLess orderLess;
	orderLess.processData = &m_processSortData;
	std::sort(roots.begin(), roots.end(), orderLess);
	for (std::map<DWORD, std::vector<DWORD> >::iterator it = children.begin();
		it != children.end(); ++it)
	{
		std::sort(it->second.begin(), it->second.end(), orderLess);
		m_processTreeParents.insert(it->first);
		const auto process = m_processSortData.find(it->first);
		const auto expanded = m_expandedProcessNodes.find(it->first);
		const bool userExpanded = process != m_processSortData.end() &&
			expanded != m_expandedProcessNodes.end() &&
			expanded->second == process->second.startTimeValue;
		if (process != m_processSortData.end() && !userExpanded)
		{
			const auto collapsed = m_collapsedProcessNodes.find(it->first);
			if (collapsed == m_collapsedProcessNodes.end() ||
				collapsed->second != process->second.startTimeValue)
			{
				m_collapsedProcessNodes[it->first] = process->second.startTimeValue;
			}
		}
	}
	for (auto it = m_collapsedProcessNodes.begin(); it != m_collapsedProcessNodes.end();)
	{
		const auto process = m_processSortData.find(it->first);
		if (!m_processTreeParents.count(it->first) || process == m_processSortData.end() ||
			process->second.startTimeValue != it->second)
			it = m_collapsedProcessNodes.erase(it);
		else
			++it;
	}
	for (auto it = m_expandedProcessNodes.begin(); it != m_expandedProcessNodes.end();)
	{
		const auto process = m_processSortData.find(it->first);
		if (process == m_processSortData.end() || process->second.startTimeValue != it->second)
			it = m_expandedProcessNodes.erase(it);
		else
			++it;
	}

	std::set<DWORD> visited;
	int nextTreeOrder = 0;
	for (size_t rootIndex = 0; rootIndex < roots.size(); ++rootIndex)
	{
		AppendProcessTree(
			roots[rootIndex], _T(""), _T(""), children, visited, nextTreeOrder);
	}

	// 极少数异常快照可能形成循环；将未访问进程作为新的根节点，保证每行都能显示。
	std::vector<DWORD> remaining;
	for (std::map<DWORD, _myPROCESSINFO>::const_iterator it = m_processSortData.begin();
		it != m_processSortData.end(); ++it)
	{
		if (isIncluded(it->second) && visited.find(it->first) == visited.end())
			remaining.push_back(it->first);
	}
	std::sort(remaining.begin(), remaining.end(), orderLess);
	for (size_t index = 0; index < remaining.size(); ++index)
	{
		if (visited.find(remaining[index]) == visited.end())
			AppendProcessTree(
				remaining[index], _T(""), _T(""), children, visited, nextTreeOrder);
	}
}

void CPage3::AppendProcessTree(
	DWORD pid,
	const CString& displayPrefix,
	const CString& childPrefix,
	std::map<DWORD, std::vector<DWORD> >& children,
	std::set<DWORD>& visited,
	int& treeOrder)
{
	if (visited.find(pid) != visited.end())
		return;

	std::map<DWORD, _myPROCESSINFO>::iterator process = m_processSortData.find(pid);
	if (process == m_processSortData.end())
		return;

	visited.insert(pid);
	process->second.treeOrder = treeOrder++;
	m_processTreePrefixes[pid] = displayPrefix;

	std::map<DWORD, std::vector<DWORD> >::iterator childList = children.find(pid);
	if (childList == children.end())
		return;

	for (size_t index = 0; index < childList->second.size(); ++index)
	{
		DWORD childPid = childList->second[index];
		if (visited.find(childPid) != visited.end())
			continue;

		BOOL isLastChild = index + 1 == childList->second.size();
		CString childDisplayPrefix = childPrefix
			+ (isLastChild ? _T("└─ ") : _T("├─ "));
		CString nextChildPrefix = childPrefix
			+ (isLastChild ? _T("   ") : _T("│  "));
		AppendProcessTree(
			childPid,
			childDisplayPrefix,
			nextChildPrefix,
			children,
			visited,
			treeOrder);
	}
}

void CPage3::ApplyProcessSort()
{
	SortDisplayedProcesses();
	UpdateProcessNameDisplay();
	// 新进程的背景色会随时间衰减，定时刷新时强制重绘可及时切换颜色阶段。
	if (m_ListCtrl.GetSafeHwnd())
		m_ListCtrl.Invalidate(FALSE);
	PublishProcessAccessibility(true);
}

LRESULT CPage3::OnProcessAccessibilityChanged(WPARAM force, LPARAM)
{
	m_ListCtrl.AcknowledgeAccessibilityUpdate();
	if (!m_applyingProcesses || force) PublishProcessAccessibility(false);
	return 0;
}

void CPage3::PublishProcessAccessibility(bool structureChanged)
{
	auto bridge = m_ListCtrl.AccessibilityBridge();
	if (!bridge || !bridge->Available()) return;
	try {
		auto snapshot = std::make_shared<ProcessListAccessibility::Snapshot>();
		snapshot->name = Localization::Get(L"page3.accessible_process_list").GetString();
		snapshot->visible = m_ListCtrl.IsWindowVisible() != FALSE;
		snapshot->enabled = m_ListCtrl.IsWindowEnabled() != FALSE;
		snapshot->hasFocus = ::GetFocus() == m_ListCtrl.m_hWnd;
		m_ListCtrl.GetClientRect(&snapshot->client);
		CHeaderCtrl* header = m_ListCtrl.GetHeaderCtrl();
		if (header) {
			snapshot->header = header->m_hWnd;
			header->GetWindowRect(&snapshot->headerRect);
			m_ListCtrl.ScreenToClient(&snapshot->headerRect);
			for (int i = 0; i < 4; ++i) {
				header->GetItemRect(i, &snapshot->columns[i]);
				header->ClientToScreen(&snapshot->columns[i]);
				m_ListCtrl.ScreenToClient(&snapshot->columns[i]);
			}
		}
		snapshot->headings[0] = L"PID";
		snapshot->headings[1] = Localization::Get(L"page3.column_process").GetString();
		snapshot->headings[2] = Localization::Get(L"page3.column_started").GetString();
		snapshot->headings[3] = Localization::Get(L"page3.column_path").GetString();
		snapshot->top = m_ListCtrl.GetTopIndex();
		CRect rowRect;
		if (!m_displayedProcesses.empty() && m_ListCtrl.GetItemRect(snapshot->top, &rowRect, LVIR_BOUNDS)) {
			snapshot->rowTop = rowRect.top;
			snapshot->rowHeight = max(1, rowRect.Height());
		}
		SCROLLINFO scroll = { sizeof(scroll), SIF_ALL };
		if (m_ListCtrl.GetScrollInfo(SB_HORZ, &scroll)) {
			snapshot->horizontalPosition = scroll.nPos;
			snapshot->horizontalMaximum = max(0, scroll.nMax - static_cast<int>(scroll.nPage) + 1);
		}
		snapshot->focused = m_ListCtrl.GetNextItem(-1, LVNI_FOCUSED);
		std::set<int> selected;
		for (int row = m_ListCtrl.GetNextItem(-1, LVNI_SELECTED); row >= 0; row = m_ListCtrl.GetNextItem(row, LVNI_SELECTED))
			selected.insert(row);
		snapshot->rows.reserve(m_displayedProcesses.size());
		for (size_t i = 0; i < m_displayedProcesses.size(); ++i) {
			const auto& displayed = m_displayedProcesses[i];
			ProcessListAccessibility::Row row;
			row.pid = displayed.pid; row.created = displayed.startTime;
			row.text[0] = std::to_wstring(row.pid);
			for (int c = 0; c < 3; ++c) row.text[c + 1] = displayed.columns[c].GetString();
			row.selected = selected.count(static_cast<int>(i)) != 0;
			snapshot->rows.push_back(std::move(row));
		}
		bridge->Publish(snapshot, structureChanged);
	} catch (...) {} // Keep the last complete accessibility snapshot on allocation failure.
}

LRESULT CPage3::OnProcessAccessibilityRequest(WPARAM, LPARAM)
{
	auto bridge = m_ListCtrl.AccessibilityBridge();
	if (!bridge || m_applyingProcesses) return 0;
	const auto requests = bridge->TakeRequests();
	if (!m_ListCtrl.IsWindowVisible()) return 0;
	for (const auto& request : requests) {
		using namespace ProcessListAccessibility;
		if (request.action == Sort) {
			if (request.column < 0 || request.column >= 4) continue;
			NM_LISTVIEW notification = {}; notification.iSubItem = request.column;
			LRESULT result = 0; OnLvnColumnClickProcessList(&notification.hdr, &result);
			continue;
		}
		if (request.action == ScrollBy || request.action == ScrollTo) {
			CRect client, rowRect; m_ListCtrl.GetClientRect(&client);
			const int top = m_ListCtrl.GetTopIndex();
			if (!m_ListCtrl.GetItemRect(top, &rowRect, LVIR_BOUNDS)) continue;
			const int height = max(1, rowRect.Height());
			int x = static_cast<int>(request.x), y = static_cast<int>(request.y) * height;
			if (request.action == ScrollTo) {
				SCROLLINFO info = { sizeof(info), SIF_ALL }; m_ListCtrl.GetScrollInfo(SB_HORZ, &info);
				x = request.x < 0 ? 0 : static_cast<int>(request.x * max(0, info.nMax - static_cast<int>(info.nPage) + 1) / 100) - info.nPos;
				const int maximum = max(0, static_cast<int>(m_displayedProcesses.size()) - m_ListCtrl.GetCountPerPage());
				y = request.y < 0 ? 0 : (static_cast<int>(request.y * maximum / 100) - top) * height;
			}
			m_ListCtrl.Scroll(CSize(x, y)); continue;
		}
		int index = -1;
		for (size_t i = 0; request.hasRow && i < m_displayedProcesses.size(); ++i)
			if (m_displayedProcesses[i].pid == request.pid && m_displayedProcesses[i].startTime == request.created) { index = static_cast<int>(i); break; }
		if (request.action == Focus) m_ListCtrl.SetFocus();
		if (index < 0) continue; // A stale automation object must never select a reused PID.
		if (request.action == Select) m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED);
		if (request.action == Select || request.action == AddSelection || request.action == RemoveSelection)
			m_ListCtrl.SetItemState(index, request.action == RemoveSelection ? 0 : LVIS_SELECTED, LVIS_SELECTED);
		if (request.action == Focus) m_ListCtrl.SetItemState(index, LVIS_FOCUSED, LVIS_FOCUSED);
		if (request.action == Focus || request.action == Reveal) m_ListCtrl.EnsureVisible(index, FALSE);
	}
	PublishProcessAccessibility(false);
	return 0;
}

void CPage3::SortDisplayedProcesses()
{
	const auto less = [this](const DisplayedProcess& left, const DisplayedProcess& right) {
		return CompareProcessItems(left.pid, right.pid, reinterpret_cast<LPARAM>(this)) < 0;
	};
	if (!std::is_sorted(m_displayedProcesses.begin(), m_displayedProcesses.end(), less))
	{
		if (m_ListCtrl.SortItems(CompareProcessItems, reinterpret_cast<LPARAM>(this)))
			std::sort(m_displayedProcesses.begin(), m_displayedProcesses.end(), less);
	}
}

void CPage3::UpdateProcessNameDisplay()
{
	if (!m_ListCtrl.GetSafeHwnd())
		return;

	for (int item = 0; item < static_cast<int>(m_displayedProcesses.size()); ++item)
	{
		auto& displayed = m_displayedProcesses[item];
		DWORD pid = displayed.pid;
		std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
		if (process == m_processSortData.end())
			continue;

		const CString displayName = ProcessDisplayName(process->second);
		if (displayed.columns[0] != displayName)
		{
			m_ListCtrl.SetItemText(item, 1, displayName);
			displayed.columns[0] = displayName;
		}
	}
}

void CPage3::UpdateSortIndicator()
{
	CHeaderCtrl* header = m_ListCtrl.GetHeaderCtrl();
	if (!header || !header->GetSafeHwnd())
		return;

	for (int column = 0; column < header->GetItemCount(); ++column)
	{
		HDITEM item;
		ZeroMemory(&item, sizeof(item));
		item.mask = HDI_FORMAT;
		if (!header->GetItem(column, &item))
			continue;

		item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
		if (column == m_sortColumn)
		{
			if (m_sortState == PROCESS_SORT_ASCENDING)
				item.fmt |= HDF_SORTUP;
			else if (m_sortState == PROCESS_SORT_DESCENDING)
				item.fmt |= HDF_SORTDOWN;
		}
		header->SetItem(column, &item);
	}
}

void CPage3::OnLvnColumnClickProcessList(NMHDR* notifyHeader, LRESULT* result)
{
	if (m_applyingProcesses) { if (result) *result = 0; return; }
	NM_LISTVIEW* listView = reinterpret_cast<NM_LISTVIEW*>(notifyHeader);
	if (!listView || listView->iSubItem < 0 || listView->iSubItem > 3)
	{
		if (result)
			*result = 0;
		return;
	}

	const int clickedColumn = listView->iSubItem;
	if (m_sortColumn != clickedColumn || m_sortState == PROCESS_SORT_NONE)
	{
		m_sortColumn = clickedColumn;
		m_sortState = PROCESS_SORT_ASCENDING;
	}
	else if (m_sortState == PROCESS_SORT_ASCENDING)
	{
		m_sortState = PROCESS_SORT_DESCENDING;
	}
	else
	{
		m_sortColumn = -1;
		m_sortState = PROCESS_SORT_NONE;
	}

	UpdateSortIndicator();
	BeginFilteredUpdate(true);
	if (result)
		*result = 0;
}

void CPage3::OnNMCustomdrawProcessList(NMHDR* notifyHeader, LRESULT* result)
{
	if (!result)
		return;

	NMLVCUSTOMDRAW* customDraw = reinterpret_cast<NMLVCUSTOMDRAW*>(notifyHeader);
	if (!customDraw)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	if (customDraw->nmcd.dwDrawStage == CDDS_PREPAINT)
	{
		*result = CDRF_NOTIFYITEMDRAW;
		return;
	}

	if (customDraw->nmcd.dwDrawStage != CDDS_ITEMPREPAINT)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	int item = static_cast<int>(customDraw->nmcd.dwItemSpec);
	if (item < 0
		|| (m_ListCtrl.GetItemState(item, LVIS_SELECTED) & LVIS_SELECTED) != 0)
	{
		// The themed, double-buffered list can report CDIS_SELECTED for rows
		// that are not selected. Query the actual native selection state; using
		// uItemState here suppresses both age shading and hook-result colors.
		// 被选中的行继续使用系统高亮色，避免自定义背景掩盖选择状态。
		*result = CDRF_DODEFAULT;
		return;
	}

	DWORD pid = static_cast<DWORD>(customDraw->nmcd.lItemlParam);
	std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
	if (process == m_processSortData.end() || !process->second.hasStartTime)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	HookProcessIdentityInfo identity = { 0 };
	if (m_processRegistry && m_processRegistry->Get(pid, process->second.startTimeValue, &identity))
	{
		switch (identity.hookState)
		{
		case PROCESS_HOOK_STATE_SUCCEEDED:
			customDraw->clrText = RGB(112, 48, 160);
			break;
		case PROCESS_HOOK_STATE_FAILED:
			customDraw->clrText = RGB(200, 0, 0);
			break;
		case PROCESS_HOOK_STATE_PENDING:
			customDraw->clrText = RGB(180, 110, 0);
			break;
		default:
			break;
		}
	}

	// The background age hint is meaningful only in the default process-tree
	// order.  Hook-result text color remains visible in every sort mode.
	if (m_sortState != PROCESS_SORT_NONE)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	FILETIME currentFileTime;
	GetSystemTimeAsFileTime(&currentFileTime);
	ULARGE_INTEGER currentTime;
	currentTime.LowPart = currentFileTime.dwLowDateTime;
	currentTime.HighPart = currentFileTime.dwHighDateTime;
	if (currentTime.QuadPart < process->second.startTimeValue)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	const ULONGLONG unitsPerSecond = 10000000ULL;
	ULONGLONG age = currentTime.QuadPart - process->second.startTimeValue;
	if (age < 5 * unitsPerSecond)
		customDraw->clrTextBk = RGB(255, 236, 179); // 刚刚出现：浅金黄色
	else if (age < 10 * unitsPerSecond)
		customDraw->clrTextBk = RGB(220, 243, 228); // 新进程：浅绿色
	else if (age < 20 * unitsPerSecond)
		customDraw->clrTextBk = RGB(229, 240, 252); // 近期进程：浅蓝色

	*result = CDRF_DODEFAULT;
}

void CPage3::OnBnClickedInjectdll()
{
	if (m_applyingProcesses) return;
	if(!m_ListCtrl.GetSelectedCount())
	{
		MessageBox(Localization::Get(_T("page3.select_first")),
			Localization::Get(_T("page3.none_selected")), MB_ICONINFORMATION);
		return;
	}

	// 先保存全部选中目标，防止处理期间列表刷新导致行号和选择状态变化。
	struct SelectedProcessTarget
	{
		DWORD pid;
		CString name;
	};
	std::vector<SelectedProcessTarget> targets;
	int unreadableCount = 0;
	POSITION pos = m_ListCtrl.GetFirstSelectedItemPosition();
	while (pos)
	{
		int item = m_ListCtrl.GetNextSelectedItem(pos);
		LVITEM listItem;
		ZeroMemory(&listItem, sizeof(listItem));
		listItem.mask = LVIF_PARAM;
		listItem.iItem = item;
		listItem.iSubItem = 0;
		if (!m_ListCtrl.GetItem(&listItem))
		{
			++unreadableCount;
			continue;
		}

		SelectedProcessTarget target;
		target.pid = static_cast<DWORD>(listItem.lParam);
		target.name = m_ListCtrl.GetItemText(item, 1);
		std::map<DWORD, _myPROCESSINFO>::const_iterator process =
			m_processSortData.find(target.pid);
		if (process != m_processSortData.end())
			target.name = process->second.proname;
		targets.push_back(target);
	}

	if (targets.empty())
	{
		MessageBox(Localization::Get(_T("page3.read_failed")),
			Localization::Get(_T("page3.target_unavailable")), MB_ICONERROR);
		return;
	}

	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;
	if(!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()))
	{
		MessageBox(Localization::Get(_T("page3.start_proxy_first")),
			Localization::Get(_T("status.proxy_stopped")), MB_ICONERROR);
		return;
	}
	if(!pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		MessageBox(Localization::Get(_T("page3.channel_failed")),
			Localization::Get(_T("page3.proxy_state_error")), MB_ICONERROR);
		return;
	}

	int successCount = 0;
	int failedCount = unreadableCount;
	int skippedCount = 0;
	std::vector<CString> failedProcesses;
	DWORD currentPid = GetCurrentProcessId();
	for (size_t index = 0; index < targets.size(); ++index)
	{
		const SelectedProcessTarget& target = targets[index];
		if (target.pid == currentPid)
		{
			++skippedCount;
			continue;
		}

		if (HookProcess(target.pid, szPipeName))
		{
			++successCount;
		}
		else
		{
			++failedCount;
			CString failedProcess;
			failedProcess.Format(_T("%s (%lu)"),
				target.name.IsEmpty() ? static_cast<LPCTSTR>(Localization::Get(_T("page3.unknown_process"))) : static_cast<LPCTSTR>(target.name),
				target.pid);
			failedProcesses.push_back(failedProcess);
		}
	}

	CString resultText;
	int totalCount = static_cast<int>(targets.size()) + unreadableCount;
	resultText = Localization::Format(
		_T("page3.result_summary"),
		totalCount,
		successCount,
		failedCount,
		skippedCount);

	if (failedCount > 0)
	{
		resultText += Localization::Get(_T("page3.failed_processes"));
		const size_t maxFailureDetails = 10;
		for (size_t index = 0;
			index < failedProcesses.size() && index < maxFailureDetails;
			++index)
		{
			resultText += _T("\r\n");
			resultText += failedProcesses[index];
		}
		if (failedProcesses.size() > maxFailureDetails)
		{
			CString remainingText;
			remainingText = Localization::Format(
				_T("page3.more_processes"),
				static_cast<unsigned int>(failedProcesses.size() - maxFailureDetails));
			resultText += remainingText;
		}
		if (unreadableCount > 0)
			resultText += Localization::Get(_T("page3.unreadable_selection"));
	}
	if (skippedCount > 0)
		resultText += Localization::Get(_T("page3.skipped_self"));

	MessageBox(
		resultText,
		Localization::Get(failedCount > 0 ? _T("page3.partial_failure") : _T("page3.completed")),
		failedCount > 0 ? MB_ICONWARNING : MB_ICONINFORMATION);
}

void CPage3::OnTimer(UINT_PTR nIDEvent)
{
	if (nIDEvent == TIMER_PROCESS_FILTER)
	{
		if (m_btnWindowFinder.IsTracking() || m_terminating) return;
		KillTimer(TIMER_PROCESS_FILTER);
		CString text;
		m_processSearch.GetWindowText(text);
		text.Trim();
		text.MakeLower();
		const bool hooked = m_onlyHooked.GetCheck() == BST_CHECKED;
		if (text != m_filterText || hooked != m_filterHooked)
		{
			m_filterText = text;
			m_filterHooked = hooked;
			BeginFilteredUpdate(true);
		}
		return;
	}
	if (nIDEvent == TIMER_PROCESS_RESULT) { PollProcessList(); return; }
	// Temporarily disabled with the loading animation. Preserve this block for later reuse.
	// if (nIDEvent == TIMER_PROCESS_SPINNER)
	// {
	// 	if (!m_processLoading || !m_processesExpanded)
	// 	{
	// 		KillTimer(TIMER_PROCESS_SPINNER);
	// 		return;
	// 	}
	// 	++m_processSpinnerTick;
	// 	DrawProcessLoadingIndicator();
	// 	return;
	// }
	if (nIDEvent == TIMER_LATENCY_POLL) { PollLatencyProbe(); return; }
	if (nIDEvent == TIMER_BROWSER_LAUNCH) { CheckBrowserLaunches(); return; }
	if (nIDEvent == TIMER_LAUNCH_PANEL)
	{
		if (IsWindowVisible() && !m_recentLaunching) RefreshLaunchPanel();
		RefreshTimezoneControls();
		return;
	}
	// TODO: 在此添加消息处理程序代码和/或调用默认值
	switch(nIDEvent)
	{
	case TIMER_PROCESS_REGISTRY:
		if (m_processRegistry) m_processRegistry->PruneExited();
		if (g_MainTab) g_MainTab->GetPage1()->PruneFixedRuntimeRoutes();
		break;
	case TIMER_PSLIST:
		{
			// Hidden pages and a hidden top-level window still receive WM_TIMER.
			// Avoid enumerating every process while the list cannot be seen.
			if (IsWindowVisible() && m_processesExpanded && !m_btnWindowFinder.IsTracking() && !m_terminating)
				UpdatePslist(FALSE);
		}
		break;
	case TIMER_LAUNCHED_PROCESS:
		if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible())
		{
			CancelLaunchSelection();
			break;
		}
		if (!m_terminating && m_launchedProcessId)
		{
			if (GetTickCount() - m_launchSelectionTick >= 2000) CancelLaunchSelection();
			else { UpdatePslist(FALSE); TrySelectLaunchedProcess(); }
		}
		break;
	}

}

void CPage3::OnPageActivated()
{
	RefreshTimezoneControls();
	LayoutProcessPage();
	RefreshLaunchPanel();
	if (!m_processesExpanded)
		SetProcessesExpanded(TRUE);
	else if (!m_btnWindowFinder.IsTracking())
		UpdatePslist(TRUE);
}

BOOL CPage3::ShouldInjectNewProcess(LPHookNewProcessInfo lphnpi)
{
	return ShouldProxyChildProcess(lphnpi);
}

BOOL CPage3::ShouldProxyChildProcess(LPHookNewProcessInfo lphnpi)
{
	// Hard-coded anti-loopback whitelist: never hook or inject core\mihomo.exe.
	if (lphnpi && lphnpi->szAppPath[0] && Vmess::IsCoreExecutablePath(lphnpi->szAppPath))
		return FALSE;
	BOOL bShouldInject = TRUE;
	LPCTSTR skippedReason = NULL;
	{
		const auto fixed = g_MainTab ?
			g_MainTab->GetPage1()->InheritFixedRuntimeRoute(lphnpi->dwProcessId, lphnpi->processCreateTime) : nullptr;
		CSingleLock filterLock(&g_childFilterLock, TRUE);
		const auto& patterns = fixed ? fixed->childPatterns : g_ChildInjectFilter.patterns;
		const int mode = fixed ? fixed->childFilterMode : g_ChildInjectFilter.nMode;
		if ((fixed || g_ChildInjectFilter.bEnabled) && !patterns.empty())
		{
			const bool matched = lphnpi->szAppPath[0] && std::any_of(patterns.begin(), patterns.end(),
				[&](const CString& pattern) { return PathMatchSpecW(lphnpi->szAppPath, pattern) != FALSE; });
			bShouldInject = mode == CHILDFILTER_MODE_INCLUDE ? matched : !matched;
			if (!bShouldInject)
				skippedReason = mode == CHILDFILTER_MODE_INCLUDE
					? _T("log.process_skipped_not_included") : _T("log.process_skipped_excluded");
		}
	}

	if (!bShouldInject && lphnpi->dwProcessId)
	{
		CPage2* page2 = g_MainTab ? g_MainTab->GetPage2() : NULL;
		if (page2)
			page2->LogProcessEvent(lphnpi->dwProcessId, lphnpi->szAppPath,
				skippedReason);
	}
	return bShouldInject;
}

BOOL CPage3::BindElevatedFixedRoute(const HookNewProcessInfo& child)
{
	std::lock_guard<std::mutex> lock(m_elevatedRouteLock);
	if (!m_elevatedRoute || m_elevatedRoutePath.CompareNoCase(child.szAppPath) != 0) return FALSE;
	return g_MainTab->GetPage1()->SetFixedRuntimeRoute(child.dwProcessId, child.processCreateTime, m_elevatedRoute);
}

AppLaunchResult CPage3::InjectNewProcess(LPHookNewProcessInfo lphnpi)
{
	HookNewProcessInfo hnpi = *lphnpi;
	HANDLE hProcess;
	int bRet;
	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;

	if(!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()))
	{
		SetLastError(ERROR_PIPE_NOT_CONNECTED);
		return APP_LAUNCH_INJECTION_FAILED;
	}
	if(!pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		SetLastError(ERROR_PIPE_NOT_CONNECTED);
		return APP_LAUNCH_INJECTION_FAILED;
	}

	hProcess = OpenProcess(PROCESS_ALL_ACCESS, 0, hnpi.dwProcessId);
	if (!hProcess)
		return APP_LAUNCH_INJECTION_FAILED;

	if (!ShouldProxyChildProcess(&hnpi))
	{
		CloseHandle(hProcess);
		SetLastError(ERROR_ACCESS_DISABLED_BY_POLICY);
		return APP_LAUNCH_POLICY_BLOCKED;
	}

	if (m_timezoneProbeRunning && !m_timezoneAutoReady &&
		m_timezoneModeCombo.GetCurSel() == TIMEZONE_MODE_AUTO)
		g_MainTab->AddLogText(0, L"Timezone probe pending; launched with system default.\r\n");

	CPage2 *pPage2 = g_MainTab->GetPage2();
	SetLastError(ERROR_SUCCESS);
	pPRC->SetLanguageLaunch(hnpi.dwProcessId, hnpi.processCreateTime);
	bRet = InjectDll(hProcess, hnpi.dwProcessId, hnpi.dwThreadId, szPipeName);
	const DWORD injectionError = bRet > 0 ? ERROR_SUCCESS : GetLastError();
	if (bRet <= 0) pPRC->SetLanguageLaunch(hnpi.dwProcessId, 0);
	pPage2->OnChildInjectionResult(&hnpi, bRet > 0);
	if (bRet <= 0)
	{
		CString text;
		text.Format(L"Injection failed: PID %lu, target=\"%s\", Win32=%lu (0x%08lX).\r\n",
			hnpi.dwProcessId, hnpi.szAppPath, injectionError, injectionError);
		g_GlobalProxy->GetLogInstance()->LogText(text);
	}
	CloseHandle(hProcess);
	SetLastError(injectionError);
	return bRet > 0 ? APP_LAUNCH_SUCCESS : APP_LAUNCH_INJECTION_FAILED;
}

void CPage3::LogNewProxyTask(const LPPRCClient lpC)
{

}

void CPage3::LogText(LPCWSTR lpText)
{
}


BOOL IsLnk(LPCTSTR pFileName)
{
	size_t nLen = _tcslen(pFileName);

	if (nLen > 3)
	{
		if (_tcsicmp(_T(".lnk"), &pFileName[nLen-4]) == 0)
		{
			return TRUE;
		}
	}

	return FALSE;
}


int GetAppFolderPath(TCHAR *pAppPath, TCHAR *pDirBuf)
{
	TCHAR szAppPath[MAX_PATH];
	TCHAR *pLastSlash = NULL;

	if (!PathCanonicalize(szAppPath, pAppPath))
		return 0;

	pLastSlash = _tcsrchr(szAppPath, '\\');
	if (!pLastSlash)
		return 0;

	*pLastSlash = '\0';

	return _stprintf(pDirBuf, szAppPath);
}


void CPage3::OnDropAppFile(TCHAR *pFileName)
{
	std::vector<CString> noExtraArguments;
	LaunchAndProxyApp(pFileName, noExtraArguments, FALSE);
}

AppLaunchResult CPage3::LaunchAutomationApplication(const AutomationOptions& options, AutomationProcessIdentity* process,
	std::shared_ptr<FixedRuntimeRoute> route)
{
	if (process) ZeroMemory(process, sizeof(*process));
	const bool browser = !options.packaged && BrowserLaunchWatch::Supported(static_cast<LPCTSTR>(options.targetPath));
	const bool interactive = options.shortcut || !options.enabled;
	if (interactive || (browser && options.proxyMode != LaunchProxyMode::Named))
	{
		CString expanded;
		if (browser)
		{
			CString arguments = options.initialArguments;
			for (const auto& argument : options.targetArguments)
				arguments += L" " + QuoteCommandLineArgument(argument);
			if (options.literalArguments) expanded = arguments;
			else if (!ExpandLaunchEnvironment(arguments, expanded)) return APP_LAUNCH_INVALID_TARGET;
		}
		const auto* target = options.proxyMode == LaunchProxyMode::Fixed ? &options.proxyTarget : nullptr;
		if (!ConfirmAppLaunchWithExistingInstances(options.targetPath, options.packaged, expanded, target))
			return APP_LAUNCH_CANCELLED;
	}
	if (options.proxyMode == LaunchProxyMode::Fixed && !route)
	{
		const int result = g_MainTab->GetPage1()->PrepareFixedRuntimeRoute(options.proxyTarget, route);
		if (result != AUTOMATION_EXIT_SUCCESS)
			return result == AUTOMATION_EXIT_ROUTE_INVALID ? APP_LAUNCH_ROUTE_INVALID : APP_LAUNCH_PROXY_START_FAILED;
	}
	if (route)
	{
		if (options.packaged) route->application.aumid = options.targetPath;
		else route->application.path = options.targetPath;
	}
	AppLaunchResult result;
	CString arguments = options.initialArguments;
	if (options.packaged)
	{
		for (size_t i = 0; i < options.targetArguments.size(); ++i)
		{
			if (!arguments.IsEmpty()) arguments += L" ";
			arguments += QuoteCommandLineArgument(options.targetArguments[i]);
		}
		result = LaunchPackagedAppById(options.targetPath, arguments, NULL, process, route);
	}
	else
		result = LaunchAndProxyApp(options.targetPath, options.targetArguments, TRUE,
			options.elevated ? APP_LAUNCH_ELEVATION_FORCE_ADMIN : APP_LAUNCH_ELEVATION_AUTO,
			options.initialArguments, options.workingDirectory, process, options.literalArguments, options.showWindow,
			options.waitExit && options.literalArguments && options.showWindow >= 0, route);
	if (result == APP_LAUNCH_SUCCESS && !options.recentProfileId.IsEmpty())
	{
		const CString profile = AppProxyBinding::ProfileName(options.recentProfileId);
		if (!profile.IsEmpty())
		{
			InstalledApplications::Application app;
			app.name = options.applicationName;
			app.arguments = arguments;
			app.workingDirectory = options.workingDirectory;
			if (options.packaged) app.aumid = options.targetPath;
			else app.path = options.targetPath;
			if (RecentApplications::Store(profile, RecentApplications::DefaultPath(), options.recentProfileId)
				.Remember(RecentApplications::FromApplication(app, options.elevated)))
			{
				g_MainTab->GetPage1()->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
				PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
			}
		}
	}
	if (!options.packaged && result != APP_LAUNCH_SUCCESS && options.waitExit && options.literalArguments) {
		CString message;
		message.Format(L"Shell launch failed: target=\"%s\", result=%d; no direct fallback.",
			static_cast<LPCWSTR>(options.targetPath), static_cast<int>(result));
		if (g_MainTab) g_MainTab->AddLogText(0, message);
	}
	return result;
}

AppLaunchResult CPage3::LaunchAndProxyApp(
	LPCTSTR fileName,
	const std::vector<CString>& extraArguments,
	BOOL strictInjection,
	AppLaunchElevationMode elevationMode,
	const CString& initialArguments,
	const CString& initialWorkingDirectory, AutomationProcessIdentity* process, BOOL literalArguments, int showWindow,
	BOOL shellLaunch, const std::shared_ptr<FixedRuntimeRoute>& route)
{
	m_launchInjectionError = ERROR_SUCCESS;
	if (!fileName || !fileName[0])
		return APP_LAUNCH_INVALID_TARGET;

	STARTUPINFO si = {0};
	si.cb = sizeof(si);
	if (showWindow >= 0) { si.dwFlags |= STARTF_USESHOWWINDOW; si.wShowWindow = static_cast<WORD>(showWindow); }

	PROCESS_INFORMATION pi = {0};
	int ret;

	HookNewProcessInfo hnpi = {0};
	TCHAR szTargetPath[MAX_PATH+1024];
	CString launchArguments = initialArguments;
	TCHAR szBaseDir[MAX_PATH] = _T("\0");
	PVOID WowRedirOldValue = NULL;

	ZeroMemory(szTargetPath, sizeof(szTargetPath));
	if (initialWorkingDirectory.GetLength() >= _countof(szBaseDir))
		return APP_LAUNCH_INVALID_TARGET;
	_tcscpy(szBaseDir, initialWorkingDirectory);

	myWow64DisableWow64FsRedirection(&WowRedirOldValue);

	if (IsLnk(fileName))
	{
		InstalledApplications::Application shortcut;
		if (!InstalledApplications::ResolveShortcut(fileName, shortcut))
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_INVALID_TARGET;
		}
		launchArguments = shortcut.arguments;
		if (!initialArguments.IsEmpty())
		{
			if (!launchArguments.IsEmpty()) launchArguments += L" ";
			launchArguments += initialArguments;
		}
		if (shortcut.IsPackaged())
		{
			for (size_t i = 0; i < extraArguments.size(); ++i)
			{
				if (!launchArguments.IsEmpty()) launchArguments += _T(" ");
				launchArguments += QuoteCommandLineArgument(extraArguments[i]);
			}
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return LaunchPackagedAppById(shortcut.aumid, launchArguments, NULL, process, route);
		}
		if (shortcut.path.GetLength() >= _countof(szTargetPath) ||
			shortcut.workingDirectory.GetLength() >= _countof(szBaseDir))
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_INVALID_TARGET;
		}
		_tcscpy(szTargetPath, shortcut.path);
		if (!shortcut.workingDirectory.IsEmpty()) _tcscpy(szBaseDir, shortcut.workingDirectory);
		if (showWindow == SW_SHOWNORMAL) si.wShowWindow = static_cast<WORD>(shortcut.showWindow);
	}else
	{
		_tcsncpy(szTargetPath, fileName, _countof(szTargetPath) - 1);
		if (!szBaseDir[0]) GetAppFolderPath(szTargetPath, szBaseDir);
	}

	// Last line of defense for every launch entry point, including unattended CLI.
	if (LaunchShortcut::IsProxyLaneExecutable(szTargetPath) || IsLnk(szTargetPath))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_INVALID_TARGET;
	}
	DWORD targetAttributes = GetFileAttributes(szTargetPath);
	if (!szTargetPath[0] ||
		targetAttributes == INVALID_FILE_ATTRIBUTES ||
		(targetAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_INVALID_TARGET;
	}

	CString manifestDir;
	if (PackagedAppSupport::IsPackagedAppPath(szTargetPath, manifestDir))
	{
		AppLaunchResult pkgResult = LaunchPackagedAppAndProxy(szTargetPath, manifestDir, extraArguments, launchArguments, process, route);
		if (pkgResult == APP_LAUNCH_SUCCESS)
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_SUCCESS;
		}
		if (pkgResult == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return pkgResult;
		}
		// 若包模式激活失败（如未向系统注册/解压目录），自动降级尝试下方常规 CreateProcess
	}

	if (!szBaseDir[0])
		GetAppFolderPath(szTargetPath, szBaseDir);

	for (size_t i = 0; i < extraArguments.size(); ++i)
	{
		if (!launchArguments.IsEmpty()) launchArguments += L" ";
		launchArguments += QuoteCommandLineArgument(extraArguments[i]);
	}
	CString expandedArguments;
	if (literalArguments) expandedArguments = launchArguments;
	else if (!ExpandLaunchEnvironment(launchArguments, expandedArguments))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	CString commandLine = QuoteCommandLineArgument(szTargetPath);
	if (!expandedArguments.IsEmpty()) commandLine += L" " + expandedArguments;

	const BrowserLaunchWatch::Observation browserObservation = CaptureBrowserCandidates(szTargetPath, shellLaunch);
	const auto launchElevated = [&](DWORD& pid, ULONGLONG& created) {
		{
			std::lock_guard<std::mutex> lock(m_elevatedRouteLock);
			m_elevatedRoute = route;
			m_elevatedRoutePath = szTargetPath;
		}
		const auto result = LaunchElevatedAndProxy(GetSafeHwnd(), szTargetPath, commandLine,
			szBaseDir[0] ? szBaseDir : nullptr, pid, created, route != nullptr);
		{
			std::lock_guard<std::mutex> lock(m_elevatedRouteLock);
			m_elevatedRoute.reset();
			m_elevatedRoutePath.Empty();
		}
		return result;
	};
	if (elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN)
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		DWORD launchedPid;
		ULONGLONG launchedTime;
		const DWORD started = GetTickCount();
		AppLaunchResult result = launchElevated(launchedPid, launchedTime);
		if (result == APP_LAUNCH_SUCCESS)
		{
			SetAutomationProcessIdentity(process, launchedPid, launchedTime);
			WatchBrowserLaunch(browserObservation, launchedPid, launchedTime, started);
			RefreshLaunchedProcess(launchedPid, NULL, launchedTime);
		}
		return result;
	}

	std::vector<wchar_t> environment;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (settings && settings->IsSystemProxyIsolationEnabled() && !ProxyEnvironment::CopyCurrent(environment))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	LPTSTR mutableCommandLine = commandLine.GetBuffer();
	ret = CreateProcess(
		szTargetPath,
		mutableCommandLine,
		0,
		0,
		0,
		CREATE_SUSPENDED | (environment.empty() ? 0 : CREATE_UNICODE_ENVIRONMENT),
		environment.empty() ? NULL : environment.data(),
		szBaseDir[0] == 0 ? NULL : szBaseDir,
		&si,
		&pi);
	const DWORD createProcessError = ret ? ERROR_SUCCESS : GetLastError();
	commandLine.ReleaseBuffer();

	myWow64RevertWow64FsRedirection(WowRedirOldValue);

	if (!ret)
	{
		if (createProcessError == ERROR_ELEVATION_REQUIRED)
		{
			DWORD launchedPid;
			ULONGLONG launchedTime;
			const DWORD started = GetTickCount();
			AppLaunchResult result = launchElevated(launchedPid, launchedTime);
			if (result == APP_LAUNCH_SUCCESS)
			{
				SetAutomationProcessIdentity(process, launchedPid, launchedTime);
				WatchBrowserLaunch(browserObservation, launchedPid, launchedTime, started);
				RefreshLaunchedProcess(launchedPid, NULL, launchedTime);
			}
			return result;
		}
#ifndef APPMODEL_ERROR_NO_PACKAGE
#define APPMODEL_ERROR_NO_PACKAGE 15700L
#endif
		if (createProcessError == APPMODEL_ERROR_NO_PACKAGE)
		{
			CString fallbackManifestDir;
			if (PackagedAppSupport::FindManifestDir(szTargetPath, fallbackManifestDir))
			{
				AppLaunchResult pkgResult = LaunchPackagedAppAndProxy(
					szTargetPath,
					fallbackManifestDir,
					extraArguments,
					launchArguments, process, route);
				if (pkgResult == APP_LAUNCH_SUCCESS)
				{
					return APP_LAUNCH_SUCCESS;
				}
				if (pkgResult == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
					return pkgResult;
			}
		}
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	hnpi.dwProcessId = pi.dwProcessId;
	hnpi.dwThreadId = pi.dwThreadId;

#ifdef UNICODE
	wcsncpy(hnpi.szCommandLine, commandLine, MAX_PATH - 1);
#else
#error unicode required
#endif
	if (!ResolveChildAppPath(pi.hProcess, hnpi.szAppPath, MAX_PATH) ||
		!hnpi.szAppPath[0])
	{
		// XP 下挂起进程的模块信息可能尚未就绪；回退显示用户传入的文件名。
#ifdef UNICODE
		wcsncpy(hnpi.szAppPath, fileName, MAX_PATH - 1);
		hnpi.szAppPath[MAX_PATH - 1] = L'\0';
#else
#error unicode required
#endif
	}

    hnpi.processCreateTime = ProcessActions::CreationTime(pi.hProcess);
    SetAutomationProcessIdentity(process, pi.dwProcessId, hnpi.processCreateTime);
    RecordProcessCreation(g_GlobalProxy ? g_GlobalProxy->GetTlsControl() : NULL,
        MakeProcessCreationNotice(hnpi), "launcher");
	const AppLaunchResult injectionResult = route &&
		!settings->SetFixedRuntimeRoute(hnpi.dwProcessId, hnpi.processCreateTime, route) ?
		APP_LAUNCH_INJECTION_FAILED : InjectNewProcess(&hnpi);
	const BOOL injectionSucceeded = injectionResult == APP_LAUNCH_SUCCESS;
	if (!injectionSucceeded && strictInjection)
	{
		m_launchInjectionError = injectionResult == APP_LAUNCH_POLICY_BLOCKED ? ERROR_SUCCESS : GetLastError();
		TerminateProcess(pi.hProcess, injectionResult == APP_LAUNCH_POLICY_BLOCKED ?
			AUTOMATION_EXIT_POLICY_BLOCKED : AUTOMATION_EXIT_INJECTION_FAILED);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		return injectionResult;
	}

	const DWORD resumedAt = GetTickCount();
	if (ResumeThread(pi.hThread) == (DWORD)-1)
	{
		TerminateProcess(pi.hProcess, AUTOMATION_EXIT_CREATE_PROCESS_FAILED);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	if (injectionSucceeded)
		WatchBrowserLaunch(browserObservation, pi.dwProcessId, hnpi.processCreateTime, resumedAt);
	RefreshLaunchedProcess(pi.dwProcessId, pi.hProcess);
	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);
	return APP_LAUNCH_SUCCESS;
}

AppLaunchResult CPage3::LaunchPackagedAppAndProxy(
	LPCTSTR fileName,
	const CString& manifestDir,
	const std::vector<CString>& extraArguments,
	const CString& initialArguments, AutomationProcessIdentity* process, const std::shared_ptr<FixedRuntimeRoute>& route)
{
	CString aumid, packageFullName;
	if (!PackagedAppSupport::ResolvePackagedAppAumid(fileName, manifestDir, aumid, packageFullName))
		return APP_LAUNCH_INVALID_TARGET;
	CString arguments = initialArguments;
	for (size_t i = 0; i < extraArguments.size(); ++i)
	{
		if (!arguments.IsEmpty()) arguments += _T(" ");
		arguments += QuoteCommandLineArgument(extraArguments[i]);
	}
	return LaunchPackagedAppById(aumid, arguments, NULL, process, route);
}

AppLaunchResult CPage3::LaunchPackagedAppById(LPCTSTR aumid, const CString& arguments, AppLauncherResult* outcome,
	AutomationProcessIdentity* process, const std::shared_ptr<FixedRuntimeRoute>& route)
{
	if (outcome) { ZeroMemory(outcome,sizeof(*outcome)); outcome->error=ERROR_GEN_FAILURE; }
	if (!aumid || !aumid[0]) return APP_LAUNCH_INVALID_TARGET;
	CString expandedArguments;
	if (!ExpandLaunchEnvironment(arguments, expandedArguments))
	{
		if (outcome) outcome->error = GetLastError();
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	TCHAR szModulePath[MAX_PATH] = { 0 };
	if (GetModuleFileName(NULL, szModulePath, _countof(szModulePath)))
	{
		szModulePath[_countof(szModulePath) - 1] = _T('\0');
		TCHAR szAppDir[MAX_PATH] = { 0 };
		GetAppFolderPath(szModulePath, szAppDir);
		PackagedAppSupport::EnsureAppContainerAccess(szAppDir);
	}

	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;
	if (!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()) || !pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	// 激活前解析函数；局部变量允许界面与 PRC 工作线程并发调用。
	typedef LONG (NTAPI *pfnNtSuspendProcess)(HANDLE ProcessHandle);
	typedef LONG (NTAPI *pfnNtResumeProcess)(HANDLE ProcessHandle);
	pfnNtSuspendProcess s_pfnNtSuspendProcess = NULL;
	pfnNtResumeProcess s_pfnNtResumeProcess = NULL;
	HMODULE hNtdll = GetModuleHandle(_T("ntdll.dll"));
	if (hNtdll)
	{
		s_pfnNtSuspendProcess = reinterpret_cast<pfnNtSuspendProcess>(
			GetProcAddress(hNtdll, "NtSuspendProcess"));
		s_pfnNtResumeProcess = reinterpret_cast<pfnNtResumeProcess>(
			GetProcAddress(hNtdll, "NtResumeProcess"));
	}

	DWORD processId = 0;
	HRESULT hr = PackagedAppSupport::ActivatePackagedApp(
		aumid,
		expandedArguments.IsEmpty() ? NULL : static_cast<LPCTSTR>(expandedArguments),
		&processId);

	if (FAILED(hr) || processId == 0)
	{
		if(outcome) outcome->error=FAILED(hr)?static_cast<DWORD>(hr):ERROR_GEN_FAILURE;
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	if(outcome) { outcome->error=0; outcome->processId=processId; outcome->hookError=ERROR_GEN_FAILURE; }

	HANDLE hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
	if (!hTargetProc)
	{
		if (outcome) outcome->hookError=GetLastError();
		if (!outcome) RefreshLaunchedProcess(processId);
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}
	const ULONGLONG creationTime = ProcessActions::CreationTime(hTargetProc);
	if (route && !g_MainTab->GetPage1()->SetFixedRuntimeRoute(processId, creationTime, route))
	{
		CloseHandle(hTargetProc);
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}
	SetAutomationProcessIdentity(process, processId, creationTime);
    if(outcome) {
        HookProcessIdentityInfo identity={};
        if(g_GlobalProxy->GetProcessRegistry()->Get(processId,creationTime,&identity) &&
            identity.hookState==PROCESS_HOOK_STATE_SUCCEEDED) {
            outcome->hookError=0; CloseHandle(hTargetProc); return APP_LAUNCH_SUCCESS;
        }
    }

    // Activation can return an existing process; do not invent a creation event.
    HookNewProcessInfo activated = {};
    activated.dwProcessId = processId;
    activated.processCreateTime = creationTime;
    ResolveChildAppPath(hTargetProc, activated.szAppPath, _countof(activated.szAppPath));
    activated.szAppPath[_countof(activated.szAppPath)-1] = L'\0';
    RecordProcessCreation(g_GlobalProxy->GetTlsControl(), MakeProcessCreationNotice(activated), "launcher_activation");
	// Authorization must finish before freezing the app. It used to query a
	// busy synchronous server pipe, stranding the app while the GUI waited.
	if (!pPRC->AuthorizeProcessPipeAccess(hTargetProc))
	{
		const DWORD error = GetLastError();
		CloseHandle(hTargetProc);
		if (outcome) outcome->hookError=error;
		CString text;
		text.Format(_T("Packaged app pipe authorization failed: PID %lu, error %lu.\r\n"), processId, error);
		g_GlobalProxy->GetLogInstance()->LogText(text);
		if (!outcome) RefreshLaunchedProcess(processId, NULL, creationTime);
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}
    if(outcome && !ShouldProxyChildProcess(&activated)) {
        outcome->hookError=ERROR_ACCESS_DISABLED_BY_POLICY;
        CloseHandle(hTargetProc); return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
    }
	CScopedProcessSuspension suspension(hTargetProc, s_pfnNtSuspendProcess, s_pfnNtResumeProcess);

	// This is post-activation attachment: minimize delay, but do not claim that
	// the application could not execute or send traffic before this point.
	BOOL injected = FALSE;
	const int maxAttempts = 15;
	for (int attempt = 0; attempt < maxAttempts; ++attempt)
	{
		if (HookProcess(processId, szPipeName))
		{
			injected = TRUE;
			break;
		}

		Sleep(attempt < 3 ? 5 : 15);
	}

	if (!suspension.Resume())
	{
		CString text;
		text.Format(_T("Failed to resume packaged app: PID %lu, NTSTATUS 0x%08lX.\r\n"),
			processId, static_cast<ULONG>(suspension.ResumeStatus()));
		g_GlobalProxy->GetLogInstance()->LogText(text);
		injected = FALSE;
	}

    if(outcome && injected) {
        // Wait only after resuming original threads: they may hold the loader lock.
        injected=FALSE; DWORD started=GetTickCount(); outcome->hookError=WAIT_TIMEOUT;
        while(GetTickCount()-started<10000) {
            HookProcessIdentityInfo identity={};
            if(g_GlobalProxy->GetProcessRegistry()->Get(processId,creationTime,&identity)) {
                if(identity.hookState==PROCESS_HOOK_STATE_SUCCEEDED) { injected=TRUE; outcome->hookError=0; break; }
                if(identity.hookState==PROCESS_HOOK_STATE_FAILED) { outcome->hookError=identity.hookError; break; }
            }
            if(WaitForSingleObject(hTargetProc,25)==WAIT_OBJECT_0) { outcome->hookError=ERROR_PROCESS_ABORTED; break; }
        }
    }
	if (!outcome) RefreshLaunchedProcess(processId, NULL, creationTime);
	if (!injected)
	{
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}

	return APP_LAUNCH_SUCCESS;
}


BOOL CPage3::GetAppLauncherHostInfo(AppLauncherHostInfo* info)
{
    if(!info || !g_MainTab) return FALSE;
    ZeroMemory(info,sizeof(*info));
    DWORD length=GetModuleFileNameW(NULL,info->executable,MAX_PATH);
    if(!length || length>=MAX_PATH) { ZeroMemory(info,sizeof(*info)); return FALSE; }
    info->version=2; info->processId=GetCurrentProcessId();
    const CString profile = g_MainTab->GetRunningProfileName();
    if (profile.IsEmpty() || profile.GetLength() >= _countof(info->profile)) return FALSE;
    wcscpy_s(info->profile, profile);
    info->creationTime=AppLauncherProtocol::ProcessTime(GetCurrentProcess());
    return info->creationTime!=0;
}

BOOL CPage3::LaunchAppFromShell(const AppLauncherRequest& request, AppLauncherResult& result)
{
    LaunchPackagedAppById(request.aumid,CString(),&result);
    CString message;
    message.Format(L"AppsFolder activation: %s, requester PID %lu, target PID %lu, launch error 0x%08lX, Hook error %lu.\r\n",
        request.aumid,request.parentPid,result.processId,result.error,result.hookError);
    ATLTRACE(L"%s", static_cast<LPCWSTR>(message));
    if (!result.error && !result.hookError && g_GlobalProxy)
    {
        auto processName = [&](DWORD pid, ULONGLONG creationTime, LPCWSTR fallback) {
            HookProcessIdentityInfo identity = {};
            if (!g_GlobalProxy->GetProcessRegistry()->Get(pid, creationTime, &identity) || !identity.szAppPath[0])
                return CString(fallback);
            CString path(identity.szAppPath);
            return path.Mid(path.ReverseFind(L'\\') + 1);
        };
        CString source = processName(request.parentPid, request.parentCreationTime,
            Localization::Get(_T("log.unknown_process")));
        CString target = processName(result.processId, 0, request.aumid);
        message = Localization::Format(_T("log.app_launch_success"),
            static_cast<LPCTSTR>(source), request.parentPid,
            static_cast<LPCTSTR>(target), result.processId);
    }
    if(g_GlobalProxy) g_GlobalProxy->GetLogInstance()->LogText(message);
    return TRUE;
}

void CPage3::OnProcessFilterChanged()
{
	if (!m_processesExpanded || !m_onlyHooked.GetSafeHwnd()) return;
	SetTimer(TIMER_PROCESS_FILTER, 150, NULL);
}

void CPage3::OnShowAllProcesses()
{
	m_processSearch.SetWindowText(L"");
	m_onlyHooked.SetCheck(BST_UNCHECKED);
	OnProcessFilterChanged();
}

void CPage3::OnLaunchFromEmpty()
{
	if (!g_MainTab) return;
	CString reason;
	if (g_MainTab->GetPage1()->GetRunningChainHealth(&reason) != CPage1::ChainHealth::Ready)
	{
		if (reason.IsEmpty()) reason = Localization::Get(L"profile.chain_recovering");
		MessageBox(reason, Localization::Get(L"profile.chain_unavailable"), MB_OK | MB_ICONWARNING);
		return;
	}
	if (!g_MainTab->IsProxyRunning()) OnBnClickedSelectApp();
	if (g_MainTab->IsProxyRunning()) PickApplicationToLaunch(true);
}

void CPage3::EnableAutomaticLatencyProbes()
{
	m_automaticLatencyReady = true;
	RefreshQuickProfileCombo();
}

void CPage3::RefreshQuickProfileCombo()
{
	if (!m_quickProfileCombo.GetSafeHwnd() || m_syncingQuickProfile)
		return;
	if (m_quickProfileCombo.GetDroppedState())
		return;

	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;

	std::vector<CString> names;
	settings->GetSavedProfileNames(names);

	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const CString activeName = running
		? g_MainTab->GetRunningProfileName()
		: settings->GetSelectedProfileName();
	if (m_browsingChainGroup && activeName.CompareNoCase(m_activeWhenBrowsingChain) != 0)
		m_browsingChainGroup = false;

	std::vector<QuickGroupItem> newGroups;
	std::vector<CPage1::CustomProfileEntry> customProfiles;
	settings->GetCustomProfiles(customProfiles);

	for (size_t i = 0; i < names.size(); ++i)
	{
		CString chainGroup;
		if (settings->GetProfileChainGroup(names[i], chainGroup))
			continue;
		bool isDirect = false, isSub = false, isCustom = false;
		CString typeTag;
		if (!settings->ClassifyProfile(names[i], isDirect, isSub, isCustom, typeTag))
			continue;
		if (isCustom)
			continue;
		QuickGroupItem item;
		item.kind = isSub ? QuickGroupItem::SUBSCRIPTION : QuickGroupItem::DIRECT;
		item.name = names[i];
		newGroups.push_back(item);
	}
	if (!customProfiles.empty())
	{
		QuickGroupItem customGroup;
		customGroup.kind = QuickGroupItem::CUSTOM_GROUP;
		customGroup.name = settings->GetCustomGroupName();
		newGroups.push_back(customGroup);
	}
	std::vector<ChainProfileGroup> chainGroups;
	settings->GetChainGroups(chainGroups);
	for (const auto& group : chainGroups)
	{
		std::vector<CString> members;
		if (group.id.IsEmpty()) settings->GetChainGroupMembers(group.id, members);
		if (group.id.IsEmpty() && members.empty()) continue;
		QuickGroupItem item;
		item.kind = QuickGroupItem::CHAIN_GROUP;
		item.name = group.name;
		item.chain = group;
		newGroups.push_back(std::move(item));
	}

	BOOL listChanged = (m_quickProfileCombo.GetCount() != static_cast<int>(newGroups.size()));
	if (!listChanged)
	{
		for (size_t i = 0; i < newGroups.size(); ++i)
		{
			CString existing;
			m_quickProfileCombo.GetLBText(static_cast<int>(i), existing);
			if (existing != newGroups[i].name)
			{
				listChanged = TRUE;
				break;
			}
		}
	}

	m_syncingQuickProfile = TRUE;
	if (listChanged)
	{
		m_quickProfileCombo.ResetContent();
		for (size_t i = 0; i < newGroups.size(); ++i)
			m_quickProfileCombo.AddString(newGroups[i].name);
	}
	m_quickGroups.swap(newGroups);

	int desiredSel = CB_ERR;
	if (m_browsingChainGroup)
		for (size_t i = 0; i < m_quickGroups.size(); ++i)
			if (m_quickGroups[i].kind == QuickGroupItem::CHAIN_GROUP && m_quickGroups[i].chain.id == m_browsedChainGroup)
			{
				desiredSel = static_cast<int>(i);
				break;
			}
	if (desiredSel == CB_ERR && !activeName.IsEmpty())
	{
		CString activeChainGroup;
		const bool activeChain = settings->GetProfileChainGroup(activeName, activeChainGroup);
		bool activeDirect = false, activeSub = false, activeCustom = false;
		CString activeTypeTag;
		settings->ClassifyProfile(activeName, activeDirect, activeSub, activeCustom, activeTypeTag);
		for (size_t i = 0; i < m_quickGroups.size(); ++i)
		{
			if (activeCustom && m_quickGroups[i].kind == QuickGroupItem::CUSTOM_GROUP)
			{
				desiredSel = static_cast<int>(i);
				break;
			}
			if ((activeChain && m_quickGroups[i].kind == QuickGroupItem::CHAIN_GROUP &&
					m_quickGroups[i].chain.id == activeChainGroup) ||
				(!activeChain && !activeCustom && m_quickGroups[i].kind != QuickGroupItem::CHAIN_GROUP &&
					m_quickGroups[i].name.CompareNoCase(activeName) == 0))
			{
				desiredSel = static_cast<int>(i);
				break;
			}
		}
	}
	if (m_quickProfileCombo.GetCurSel() != desiredSel)
		m_quickProfileCombo.SetCurSel(desiredSel);

	m_quickProfileCombo.EnableWindow(!m_quickGroups.empty() && !settings->IsProxyTesting());
	m_syncingQuickProfile = FALSE;

	if (m_quickNodeCombo.GetSafeHwnd() && !m_syncingQuickNode && !m_quickNodeCombo.GetDroppedState())
	{
		const bool canBrowseChains = std::any_of(m_quickGroups.begin(), m_quickGroups.end(),
			[](const QuickGroupItem& item) { return item.kind == QuickGroupItem::CHAIN_GROUP; });
		const bool browseChanged = !!(m_btnBrowseChains.GetStyle() & WS_VISIBLE) != canBrowseChains;
		const QuickGroupItem::Kind selKind =
			(desiredSel >= 0 && desiredSel < static_cast<int>(m_quickGroups.size()))
			? m_quickGroups[static_cast<size_t>(desiredSel)].kind
			: QuickGroupItem::DIRECT;
		const bool wasVisible = (m_quickNodeCombo.GetStyle() & WS_VISIBLE) != 0;

		std::vector<CString> newNodeNames;
		std::vector<CString> newLabels;
		int desiredNodeSel = CB_ERR;
		bool showSecondary = false;

		if (selKind == QuickGroupItem::SUBSCRIPTION)
		{
			std::vector<Vmess::SubscriptionNode> subNodes;
			CString selectedNode;
			if (settings->GetSubscriptionNodesForProfile(activeName, subNodes, selectedNode))
			{
				showSecondary = true;
				newNodeNames.reserve(subNodes.size());
				newLabels.reserve(subNodes.size());
				for (size_t i = 0; i < subNodes.size(); ++i)
				{
					const CString nodeName = VmessUi::FromUtf8(subNodes[i].name);
					newNodeNames.push_back(nodeName);
					newLabels.push_back(nodeName);
					if (!selectedNode.IsEmpty() && nodeName == selectedNode)
						desiredNodeSel = static_cast<int>(i);
				}
				if (desiredNodeSel == CB_ERR && !newNodeNames.empty())
					desiredNodeSel = 0;
			}
		}
		else if (selKind == QuickGroupItem::CUSTOM_GROUP)
		{
			showSecondary = true;
			newNodeNames.reserve(customProfiles.size());
			newLabels.reserve(customProfiles.size());
			for (size_t i = 0; i < customProfiles.size(); ++i)
			{
				newNodeNames.push_back(customProfiles[i].name);
				newLabels.push_back(customProfiles[i].name);
				if (!activeName.IsEmpty() && customProfiles[i].name.CompareNoCase(activeName) == 0)
					desiredNodeSel = static_cast<int>(i);
			}
			if (desiredNodeSel == CB_ERR && !newNodeNames.empty())
				desiredNodeSel = 0;
		}
		else if (selKind == QuickGroupItem::CHAIN_GROUP)
		{
			showSecondary = true;
			settings->GetChainGroupMembers(m_quickGroups[desiredSel].chain.id, newNodeNames);
			newLabels = newNodeNames;
			for (size_t i = 0; i < newNodeNames.size(); ++i)
				if (newNodeNames[i].CompareNoCase(activeName) == 0)
					desiredNodeSel = static_cast<int>(i);
		}

		if (showSecondary)
		{
			BOOL nodeListChanged = (m_quickNodeCombo.GetCount() != static_cast<int>(newLabels.size()));
			if (!nodeListChanged)
			{
				for (size_t i = 0; i < newLabels.size(); ++i)
				{
					CString existing;
					m_quickNodeCombo.GetLBText(static_cast<int>(i), existing);
					if (existing != newLabels[i])
					{
						nodeListChanged = TRUE;
						break;
					}
				}
			}

			m_syncingQuickNode = TRUE;
			if (nodeListChanged)
			{
				m_quickNodeCombo.ResetContent();
				for (size_t i = 0; i < newLabels.size(); ++i)
					m_quickNodeCombo.AddString(newLabels[i]);
			}
			m_quickNodeNames.swap(newNodeNames);
			m_quickNodeCombo.SetItemKeys(m_quickNodeNames);
			if (m_quickNodeCombo.GetCurSel() != desiredNodeSel)
				m_quickNodeCombo.SetCurSel(desiredNodeSel);
			const CString groupKey = MakeActiveLatencyGroupKey();
			ApplyLatencyCacheToCombo(groupKey);
			m_quickNodeCombo.EnableWindow(!m_quickNodeNames.empty() && !settings->IsProxyTesting());
			m_btnLatencyProbe.EnableWindow(!m_quickNodeNames.empty() && !settings->IsProxyTesting());
			m_quickNodeCombo.ShowWindow(SW_SHOWNA);
			m_syncingQuickNode = FALSE;
			if (!wasVisible || browseChanged || !!(m_btnExitCheck.GetStyle() & WS_VISIBLE) != (selKind == QuickGroupItem::CHAIN_GROUP))
				LayoutQuickProfileControls();
		}
		else
		{
			m_syncingQuickNode = TRUE;
			m_quickNodeNames.clear();
			m_quickNodeCombo.SetItemKeys(m_quickNodeNames);
			m_quickNodeCombo.ClearLatencies();
			m_quickNodeCombo.ResetContent();
			m_quickNodeCombo.ShowWindow(SW_HIDE);
			m_syncingQuickNode = FALSE;
			if (wasVisible || browseChanged)
				LayoutQuickProfileControls();
		}

		if (!m_automaticLatencyReady || !IsWindowVisible() || !settings->CanAutomaticallyProbeLatency())
			return;
		const CString groupKey = m_quickNodeNames.empty() ? CString() : MakeActiveLatencyGroupKey();
		if (groupKey != m_lastAutomaticLatencyGroup)
		{
			m_lastAutomaticLatencyGroup = groupKey;
			if (!groupKey.IsEmpty())
				RequestLatencyProbe(true);
			else if (!m_inFlightLatencyGroup.IsEmpty())
				CancelLatencyProbe();
		}
		else if (!groupKey.IsEmpty() && m_latencyCache.find(groupKey) == m_latencyCache.end() &&
			m_inFlightLatencyGroup != groupKey)
			RequestLatencyProbe(false);
	}
}

void CPage3::OnQuickProfileDropdown()
{
	RefreshQuickProfileCombo();
}

void CPage3::OnQuickProfileSelChange()
{
	if (m_syncingQuickProfile || !m_quickProfileCombo.GetSafeHwnd())
		return;
	const int sel = m_quickProfileCombo.GetCurSel();
	if (sel < 0 || sel >= static_cast<int>(m_quickGroups.size()))
		return;

	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;

	const QuickGroupItem group = m_quickGroups[static_cast<size_t>(sel)];
	m_browsingChainGroup = false;
	if (group.kind == QuickGroupItem::CHAIN_GROUP)
	{
		if (!settings->TryRememberedChain(group.chain))
		{
			m_browsingChainGroup = true;
			m_browsedChainGroup = group.chain.id;
			m_activeWhenBrowsingChain = g_MainTab && g_MainTab->IsProxyRunning()
				? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
		}
		RefreshQuickProfileCombo();
	}
	else if (group.kind == QuickGroupItem::CUSTOM_GROUP)
	{
		std::vector<CPage1::CustomProfileEntry> customProfiles;
		settings->GetCustomProfiles(customProfiles);
		if (customProfiles.empty())
			return;
		const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
		const CString activeName = running
			? g_MainTab->GetRunningProfileName()
			: settings->GetSelectedProfileName();
		CString targetName = customProfiles[0].name;
		for (size_t i = 0; i < customProfiles.size(); ++i)
		{
			if (customProfiles[i].name.CompareNoCase(activeName) == 0)
			{
				targetName = customProfiles[i].name;
				break;
			}
		}
		settings->SwitchToSavedProfile(targetName, TRUE, FALSE);
	}
	else
	{
		settings->SwitchToSavedProfile(group.name, TRUE, FALSE);
	}
	RefreshLaunchPanel();
}

CString CPage3::MakeActiveLatencyGroupKey() const
{
	if (!m_quickProfileCombo.GetSafeHwnd())
		return CString();
	const int groupSel = m_quickProfileCombo.GetCurSel();
	if (groupSel < 0 || groupSel >= static_cast<int>(m_quickGroups.size()))
		return CString();
	const QuickGroupItem& group = m_quickGroups[static_cast<size_t>(groupSel)];
	if (group.kind == QuickGroupItem::CUSTOM_GROUP)
		return CString(L"custom");
	if (group.kind == QuickGroupItem::CHAIN_GROUP)
		return L"chain:" + group.chain.id;
	if (group.kind == QuickGroupItem::SUBSCRIPTION)
	{
		CString key(L"sub:" + group.name);
		key.MakeLower();
		return key;
	}
	return CString();
}

void CPage3::CancelLatencyProbe()
{
	++m_latencyGeneration;
	if (GetSafeHwnd())
		KillTimer(TIMER_LATENCY_POLL);
	if (m_latencyBridge)
	{
		std::lock_guard<std::mutex> lk(m_latencyBridge->mutex);
		m_latencyBridge->hwnd = NULL;
		m_latencyBridge->pendingItems.clear();
		m_latencyBridge->mihomoCompleted = false;
	}
	m_latencySession.CancelAndJoin();
	for (size_t i = 0; i < m_nativeTesters.size(); ++i)
	{
		if (m_nativeTesters[i].tester)
		{
			m_nativeTesters[i].tester->Stop();
			m_nativeTesters[i].tester->Release();
		}
	}
	m_nativeTesters.clear();
	if (!m_inFlightLatencyGroup.IsEmpty())
	{
		auto it = m_latencyCache.find(m_inFlightLatencyGroup);
		if (it != m_latencyCache.end())
		{
			for (auto& kv : it->second.items)
				kv.second.refreshing = false;
			if (MakeActiveLatencyGroupKey() == m_inFlightLatencyGroup && m_quickNodeCombo.GetSafeHwnd())
				m_quickNodeCombo.SetLatencyMap(it->second.items);
		}
	}
	m_inFlightLatencyGroup.Empty();
	m_inFlightItemKeys.clear();
	m_mihomoProbeExpected = false;
}

void CPage3::InvalidateLatencyCache(LPCTSTR groupKey)
{
	if (!groupKey || !groupKey[0])
	{
		m_latencyCache.clear();
		if (!m_inFlightLatencyGroup.IsEmpty())
			CancelLatencyProbe();
		return;
	}
	CString key(groupKey);
	key.MakeLower();
	m_latencyCache.erase(key);
	if (m_inFlightLatencyGroup == key)
		CancelLatencyProbe();
}

void CPage3::ApplyLatencyCacheToCombo(const CString& groupKey)
{
	if (!m_quickNodeCombo.GetSafeHwnd())
		return;
	if (groupKey.IsEmpty())
	{
		m_quickNodeCombo.ClearLatencies();
		return;
	}
	auto cached = m_latencyCache.find(groupKey);
	if (cached == m_latencyCache.end() && groupKey.Left(6) == L"chain:" && !m_chainMeasurements.empty() && g_MainTab)
	{
		auto& group = m_latencyCache[groupKey];
		for (const auto& name : m_quickNodeNames)
		{
			const auto result = m_chainMeasurements.find(name);
			if (result == m_chainMeasurements.end() || !result->second.latency ||
				g_MainTab->GetPage1()->GetChainProbeRequest(name, false).routeKey != result->second.routeKey) continue;
			CNodeLatencyCombo::LatencyInfo info;
			info.state = CNodeLatencyCombo::LATENCY_OK;
			info.delayMs = result->second.latency;
			group.items[name] = info;
		}
		cached = m_latencyCache.find(groupKey);
	}
	if (cached != m_latencyCache.end())
		m_quickNodeCombo.SetLatencyMap(cached->second.items);
	else
		m_quickNodeCombo.ClearLatencies();
}

void CPage3::StartNativeRouteProbe(
	const CString& profileName,
	const ProxyInfo& firstHop,
	const ProxyChain& chain,
	uint64_t gen)
{
	if (!m_latencyTestProxy)
		m_latencyTestProxy = GetGlobalProxyInstance();

	auto recordImmediateFailure = [this, &profileName]() {
		CNodeLatencyCombo::LatencyInfo errInfo;
		errInfo.state = CNodeLatencyCombo::LATENCY_ERROR;
		errInfo.delayMs = -1;
		m_latencyCache[m_inFlightLatencyGroup].items[profileName] = errInfo;
		if (MakeActiveLatencyGroupKey() == m_inFlightLatencyGroup && m_quickNodeCombo.GetSafeHwnd())
			m_quickNodeCombo.UpdateItemLatency(profileName, errInfo);
	};

	if (!m_latencyTestProxy)
	{
		recordImmediateFailure();
		return;
	}

	IProxyTester* tester = m_latencyTestProxy->CreateTester();
	if (!tester)
	{
		recordImmediateFailure();
		return;
	}

	PRCClient client;
	client.zero();
	client.sType = SOCK_STREAM;
	strcpy_s(client.szDomainName, "www.gstatic.com");
	client.dstAddr.SetPort(443);

	ActiveNativeTester active;
	active.tester = tester;
	active.key = profileName;
	active.startTick = GetTickCount();
	active.generation = gen;
	m_nativeTesters.push_back(active);

	ProxyInfo hopCopy = firstHop;
	ProxyChain chainCopy = chain;
	const BOOL started = chainCopy.size() >= 2
		? tester->StartChain(this, &client, &chainCopy[0], static_cast<INT>(chainCopy.size()))
		: tester->Start(this, &client, &hopCopy);
	if (!started)
	{
		bool alreadyCompleted = false;
		for (size_t i = 0; i < m_nativeTesters.size(); ++i)
		{
			if (m_nativeTesters[i].tester == tester)
			{
				alreadyCompleted = m_nativeTesters[i].completed;
				if (!alreadyCompleted)
				{
					m_nativeTesters.erase(m_nativeTesters.begin() + static_cast<ptrdiff_t>(i));
				}
				break;
			}
		}
		if (!alreadyCompleted)
		{
			tester->Stop();
			tester->Release();
			recordImmediateFailure();
		}
	}
}

void CPage3::OnProxyTesterCallback(IProxyTester* pTester, int nErrorCode, WPARAM, LPARAM)
{
	if (HIWORD(nErrorCode) != LAYERCALLBACK_LAYERSPECIFIC)
		return;
	const int code = LOWORD(nErrorCode);
	const DWORD now = GetTickCount();
	uint64_t gen = 0;
	bool matched = false;
	for (size_t i = 0; i < m_nativeTesters.size(); ++i)
	{
		ActiveNativeTester& t = m_nativeTesters[i];
		if (t.tester == pTester && !t.completed)
		{
			t.completed = true;
			t.delayMs = (code == 0) ? max(1, static_cast<int>(now - t.startTick)) : -1;
			gen = t.generation;
			matched = true;
			break;
		}
	}
	if (matched && GetSafeHwnd())
		PostMessage(WM_LATENCY_PROGRESS, static_cast<WPARAM>(gen), 1);
}

void CPage3::CheckFinalizeLatencyProbe()
{
	if (m_inFlightLatencyGroup.IsEmpty())
		return;

	bool mihomoDone = !m_mihomoProbeExpected;
	if (!mihomoDone && m_latencyBridge)
	{
		std::lock_guard<std::mutex> lk(m_latencyBridge->mutex);
		mihomoDone = m_latencyBridge->mihomoCompleted;
	}
	if (!mihomoDone || !m_nativeTesters.empty())
		return;

	CachedGroupLatency& cached = m_latencyCache[m_inFlightLatencyGroup];
	const bool viewingGroup = (MakeActiveLatencyGroupKey() == m_inFlightLatencyGroup && m_quickNodeCombo.GetSafeHwnd());
	for (size_t i = 0; i < m_inFlightItemKeys.size(); ++i)
	{
		const CString& key = m_inFlightItemKeys[i];
		auto it = cached.items.find(key);
		if (it == cached.items.end() || it->second.refreshing)
		{
			CNodeLatencyCombo::LatencyInfo errInfo;
			errInfo.state = CNodeLatencyCombo::LATENCY_ERROR;
			errInfo.delayMs = -1;
			errInfo.refreshing = false;
			cached.items[key] = errInfo;
			if (viewingGroup)
				m_quickNodeCombo.UpdateItemLatency(key, errInfo);
		}
	}

	const DWORD now = GetTickCount();
	cached.updatedTick = now ? now : 1;
	if (GetSafeHwnd())
		KillTimer(TIMER_LATENCY_POLL);
	m_inFlightLatencyGroup.Empty();
	m_inFlightItemKeys.clear();
	m_mihomoProbeExpected = false;
}

void CPage3::RequestLatencyProbe(bool force, const CString& onlyNode)
{
	if (!m_quickProfileCombo.GetSafeHwnd() || !m_quickNodeCombo.GetSafeHwnd())
		return;
	const int groupSel = m_quickProfileCombo.GetCurSel();
	if (groupSel < 0 || groupSel >= static_cast<int>(m_quickGroups.size()))
		return;
	const QuickGroupItem group = m_quickGroups[static_cast<size_t>(groupSel)];
	if (group.kind == QuickGroupItem::DIRECT || m_quickNodeNames.empty())
		return;

	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;

	const CString groupKey = MakeActiveLatencyGroupKey();
	if (groupKey.IsEmpty())
		return;

	if (!force)
	{
		if (!m_automaticLatencyReady || !settings->CanAutomaticallyProbeLatency() || group.kind == QuickGroupItem::CHAIN_GROUP)
			return;
		const auto cached = m_latencyCache.find(groupKey);
		if (cached != m_latencyCache.end() && cached->second.updatedTick != 0 &&
			(GetTickCount() - cached->second.updatedTick) < 30000)
		{
			m_quickNodeCombo.SetLatencyMap(cached->second.items);
			return;
		}
		if (!m_inFlightLatencyGroup.IsEmpty() && m_inFlightLatencyGroup == groupKey)
			return;
	}

	CancelLatencyProbe();

	m_inFlightLatencyGroup = groupKey;
	m_inFlightItemKeys.clear();
	if (onlyNode.IsEmpty())
		m_inFlightItemKeys = m_quickNodeNames;
	else if (std::find(m_quickNodeNames.begin(), m_quickNodeNames.end(), onlyNode) != m_quickNodeNames.end())
		m_inFlightItemKeys.push_back(onlyNode);
	if (m_inFlightItemKeys.empty())
		return;
	const uint64_t gen = ++m_latencyGeneration;

	CachedGroupLatency& cached = m_latencyCache[groupKey];
	cached.updatedTick = 0;
	for (size_t i = 0; i < m_inFlightItemKeys.size(); ++i)
		cached.items[m_inFlightItemKeys[i]].refreshing = true;
	m_quickNodeCombo.SetLatencyMap(cached.items);

	auto bridge = std::make_shared<LatencyUiBridge>();
	bridge->hwnd = GetSafeHwnd();
	bridge->generation = gen;
	m_latencyBridge = bridge;

	auto onMihomoItem = [bridge, gen](const std::string& utf8Name, int delayMs) {
		const CString itemKey = VmessUi::FromUtf8(utf8Name);
		HWND notifyHwnd = NULL;
		{
			std::lock_guard<std::mutex> lk(bridge->mutex);
			if (bridge->generation != gen || !bridge->hwnd)
				return;
			bridge->pendingItems.push_back(std::make_pair(itemKey, delayMs));
			notifyHwnd = bridge->hwnd;
		}
		if (notifyHwnd && ::IsWindow(notifyHwnd))
			::PostMessage(notifyHwnd, WM_LATENCY_PROGRESS, static_cast<WPARAM>(gen), 0);
	};

	auto onMihomoDone = [bridge, gen]() {
		HWND notifyHwnd = NULL;
		{
			std::lock_guard<std::mutex> lk(bridge->mutex);
			if (bridge->generation != gen || !bridge->hwnd)
				return;
			bridge->mihomoCompleted = true;
			notifyHwnd = bridge->hwnd;
		}
		if (notifyHwnd && ::IsWindow(notifyHwnd))
			::PostMessage(notifyHwnd, WM_LATENCY_PROGRESS, static_cast<WPARAM>(gen), 0);
	};

	const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
	const std::wstring runtimeDir = std::wstring(static_cast<LPCWSTR>(cfgDir)) + L"\\core-runtime";
	const std::wstring coreExePath = Vmess::ResolveDefaultCorePath();

	if (group.kind == QuickGroupItem::CHAIN_GROUP)
	{
		std::vector<Vmess::ChainProbeRequest> requests;
		for (const auto& name : m_inFlightItemKeys)
			requests.push_back(settings->GetChainProbeRequest(name, false));
		m_mihomoProbeExpected = true;
		m_latencySession.StartChainProbe(coreExePath, runtimeDir, std::move(requests),
			[onMihomoItem](const std::string& name, Vmess::ChainProbeMeasurement result) {
				onMihomoItem(name, result.elapsed ? static_cast<int>(result.elapsed) : -1);
			}, onMihomoDone);
		SetTimer(TIMER_LATENCY_POLL, 150, NULL);
	}
	else if (group.kind == QuickGroupItem::SUBSCRIPTION)
	{
		std::string cacheUtf8;
		uint16_t liveApiPort = 0;
		std::string liveApiSecret;
		if (!settings->GetSubscriptionProbeInfo(group.name, cacheUtf8, liveApiPort, liveApiSecret))
		{
			m_mihomoProbeExpected = false;
			CheckFinalizeLatencyProbe();
			return;
		}
		std::vector<std::string> nodeNames;
		nodeNames.reserve(m_inFlightItemKeys.size());
		for (size_t i = 0; i < m_inFlightItemKeys.size(); ++i)
			nodeNames.push_back(VmessUi::ToUtf8(m_inFlightItemKeys[i]));

		m_mihomoProbeExpected = true;
		m_latencySession.StartSubscriptionProbe(
			coreExePath, runtimeDir, cacheUtf8, liveApiPort, liveApiSecret,
			nodeNames, 10000, onMihomoItem, onMihomoDone);
		SetTimer(TIMER_LATENCY_POLL, 150, NULL);
	}
	else if (group.kind == QuickGroupItem::CUSTOM_GROUP)
	{
		std::vector<Vmess::CustomMihomoProbeEntry> mihomoEntries;
		std::vector<CPage1::NativeProbeRoute> nativeRoutes;
		settings->GetCustomProfileProbeSpec(mihomoEntries, nativeRoutes);
		if (!onlyNode.IsEmpty())
		{
			mihomoEntries.erase(std::remove_if(mihomoEntries.begin(), mihomoEntries.end(), [&](const Vmess::CustomMihomoProbeEntry& entry) {
				return VmessUi::FromUtf8(entry.name) != onlyNode;
			}), mihomoEntries.end());
			nativeRoutes.erase(std::remove_if(nativeRoutes.begin(), nativeRoutes.end(), [&](const CPage1::NativeProbeRoute& route) {
				return route.profileName != onlyNode;
			}), nativeRoutes.end());
		}

		m_mihomoProbeExpected = !mihomoEntries.empty();
		if (m_mihomoProbeExpected)
		{
			m_latencySession.StartCustomMihomoProbe(
				coreExePath, runtimeDir, mihomoEntries, 10000, onMihomoItem, onMihomoDone);
		}
		for (size_t i = 0; i < nativeRoutes.size(); ++i)
			StartNativeRouteProbe(nativeRoutes[i].profileName, nativeRoutes[i].firstHop, nativeRoutes[i].chain, gen);

		if (m_mihomoProbeExpected || !m_nativeTesters.empty())
			SetTimer(TIMER_LATENCY_POLL, 150, NULL);
		else
			CheckFinalizeLatencyProbe();
	}
}

void CPage3::PollLatencyProbe()
{
	if (m_inFlightLatencyGroup.IsEmpty())
	{
		KillTimer(TIMER_LATENCY_POLL);
		return;
	}
	const DWORD now = GetTickCount();
	const bool viewingGroup = (MakeActiveLatencyGroupKey() == m_inFlightLatencyGroup && m_quickNodeCombo.GetSafeHwnd());
	for (size_t i = 0; i < m_nativeTesters.size();)
	{
		ActiveNativeTester& t = m_nativeTesters[i];
		if (!t.completed && (now - t.startTick) >= 5000)
		{
			t.completed = true;
			t.delayMs = -1;
			if (t.tester)
			{
				t.tester->Stop();
				t.tester->Release();
			}
			CNodeLatencyCombo::LatencyInfo errInfo;
			errInfo.state = CNodeLatencyCombo::LATENCY_ERROR;
			errInfo.delayMs = -1;
			m_latencyCache[m_inFlightLatencyGroup].items[t.key] = errInfo;
			if (viewingGroup)
				m_quickNodeCombo.UpdateItemLatency(t.key, errInfo);
			m_nativeTesters.erase(m_nativeTesters.begin() + static_cast<ptrdiff_t>(i));
			continue;
		}
		++i;
	}
	CheckFinalizeLatencyProbe();
}

LRESULT CPage3::OnLatencyProgress(WPARAM generation, LPARAM)
{
	const uint64_t gen = static_cast<uint64_t>(generation);
	if (m_inFlightLatencyGroup.IsEmpty() || gen != m_latencyGeneration)
		return 0;

	const bool viewingGroup = (MakeActiveLatencyGroupKey() == m_inFlightLatencyGroup && m_quickNodeCombo.GetSafeHwnd());
	CachedGroupLatency& cached = m_latencyCache[m_inFlightLatencyGroup];

	for (size_t i = 0; i < m_nativeTesters.size();)
	{
		if (m_nativeTesters[i].completed)
		{
			ActiveNativeTester t = m_nativeTesters[i];
			m_nativeTesters.erase(m_nativeTesters.begin() + static_cast<ptrdiff_t>(i));
			if (t.tester)
				t.tester->Release();
			CNodeLatencyCombo::LatencyInfo info;
			info.state = (t.delayMs > 0) ? CNodeLatencyCombo::LATENCY_OK : CNodeLatencyCombo::LATENCY_ERROR;
			info.delayMs = t.delayMs;
			cached.items[t.key] = info;
			if (viewingGroup)
				m_quickNodeCombo.UpdateItemLatency(t.key, info);
			continue;
		}
		++i;
	}

	std::vector<std::pair<CString, int>> updates;
	if (m_latencyBridge)
	{
		std::lock_guard<std::mutex> lk(m_latencyBridge->mutex);
		if (m_latencyBridge->generation == gen)
			updates.swap(m_latencyBridge->pendingItems);
	}
	for (size_t i = 0; i < updates.size(); ++i)
	{
		CNodeLatencyCombo::LatencyInfo info;
		info.state = updates[i].second > 0 ? CNodeLatencyCombo::LATENCY_OK :
			(updates[i].second == 0 ? CNodeLatencyCombo::LATENCY_TIMEOUT : CNodeLatencyCombo::LATENCY_ERROR);
		info.delayMs = updates[i].second;
		cached.items[updates[i].first] = info;
		if (viewingGroup)
			m_quickNodeCombo.UpdateItemLatency(updates[i].first, info);
	}

	CheckFinalizeLatencyProbe();
	return 0;
}

LRESULT CPage3::OnLatencyRefresh(WPARAM itemIndex, LPARAM comboHwnd)
{
	if (reinterpret_cast<HWND>(comboHwnd) != m_quickNodeCombo.GetSafeHwnd() ||
		itemIndex >= static_cast<WPARAM>(m_quickNodeNames.size()))
		return 0;
	const CString& key = m_quickNodeNames[static_cast<size_t>(itemIndex)];
	RequestLatencyProbe(true, key);
	return 0;
}

void CPage3::OnQuickNodeDropdown()
{
	RefreshQuickProfileCombo();
	m_quickNodeCombo.SubclassDropdownList();
	LayoutQuickProfileControls();
	RequestLatencyProbe(false);
}

void CPage3::OnQuickNodeSelChange()
{
	if (m_syncingQuickNode || !m_quickNodeCombo.GetSafeHwnd())
		return;
	const int sel = m_quickNodeCombo.GetCurSel();
	if (sel < 0 || sel >= static_cast<int>(m_quickNodeNames.size()))
		return;

	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings)
		return;

	const int groupSel = m_quickProfileCombo.GetCurSel();
	if (groupSel >= 0 && groupSel < static_cast<int>(m_quickGroups.size()) &&
		m_quickGroups[groupSel].kind == QuickGroupItem::CHAIN_GROUP)
	{
		const CString profile = m_quickNodeNames[sel];
		CancelLatencyProbe();
		m_browsingChainGroup = false;
		settings->SwitchToSavedProfile(profile, TRUE, FALSE);
		RefreshQuickProfileCombo();
		RefreshLaunchPanel();
		return;
	}
	if (groupSel >= 0 && groupSel < static_cast<int>(m_quickGroups.size()) &&
		m_quickGroups[static_cast<size_t>(groupSel)].kind == QuickGroupItem::CUSTOM_GROUP)
	{
		settings->SwitchToSavedProfile(m_quickNodeNames[static_cast<size_t>(sel)], TRUE, FALSE);
		RefreshLaunchPanel();
		return;
	}

	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const CString activeName = running
		? g_MainTab->GetRunningProfileName()
		: settings->GetSelectedProfileName();
	if (activeName.IsEmpty())
		return;

	settings->SwitchSubscriptionNode(activeName, m_quickNodeNames[static_cast<size_t>(sel)], FALSE);
	RefreshLaunchPanel();
}

void CPage3::OnLatencyProbeClicked()
{
	const int group = m_quickProfileCombo.GetCurSel();
	if (group >= 0 && group < (int)m_quickGroups.size() && m_quickGroups[group].kind == QuickGroupItem::CHAIN_GROUP)
		ShowChainSpeedDialog();
	else
		RequestLatencyProbe(true);
}

void CPage3::OnExitCheck()
{
	auto* settings = g_MainTab ? g_MainTab->GetPage1() : nullptr;
	if (!settings) return;
	CString chainName, exitNode, reason;
	settings->GetRunningChainExit(chainName, exitNode);
	const auto health = settings->GetRunningChainHealth(&reason);
	ProxyInfo proxy{};
	ProxyChain route;
	ULONGLONG revision = 0;
	AsyncSnapshot<TimezoneProbe::Result> query;
	const bool started = !chainName.IsEmpty() && health == CPage1::ChainHealth::Ready &&
		settings->GetRuntimeTimezoneRoute(proxy, route, revision) &&
		query.Request([proxy, route](TimezoneProbe::Result& result) {
			result = TimezoneProbe::QueryViaProxy(proxy, &route, false, false, true);
			return !result.publicAddress.IsEmpty();
		});
	CExperienceDialog dialog(this, Localization::Get(L"experience.exit_title"), 430, 256);
	dialog.initialize = [&] {
		dialog.Add(L"STATIC", started ? Localization::Get(L"experience.exit_running") :
			reason.IsEmpty() ? Localization::Get(L"experience.exit_unavailable") : reason,
			SS_NOPREFIX, 0x3001, 14, 12, 402, 38);
		dialog.Add(L"STATIC", chainName + L"\r\n" + exitNode, SS_NOPREFIX, 0x3002, 14, 55, 402, 154);
		dialog.Button(Localization::Get(L"experience.close"), IDCANCEL, 326, 215, 90);
	};
	if (started)
		dialog.tick = [&] {
			auto result = query.Take();
			if (!result && query.Busy()) return;
			dialog.KillTimer(1);
			if (!result || !result->succeeded || !settings->IsRuntimeLanguageRouteCurrent(revision) ||
				settings->GetRunningChainHealth() != CPage1::ChainHealth::Ready)
			{
				dialog.SetDlgItemText(0x3001, Localization::Get(L"experience.exit_failed"));
				dialog.SetDlgItemText(0x3002, L"");
				return;
			}
			const auto& info = result->value;
			const CString when = CTime::GetCurrentTime().Format(L"%Y-%m-%d %H:%M:%S");
			CString details = Localization::Get(L"experience.chain") + L"  " + chainName + L"\r\n" +
				Localization::Get(L"chain.hop_exit") + L"  " + exitNode + L"\r\n" +
				L"IP  " + info.publicAddress + L"\r\n" +
				Localization::Get(L"experience.region") + L"  " + (info.country.IsEmpty() ? CString(L"—") : info.country) + L"\r\n" +
				Localization::Get(L"experience.zone") + L"  " + (info.iana.IsEmpty() ? CString(L"—") : info.iana) + L"\r\n" +
				Localization::Get(L"experience.checked_at") + L"  " + when;
			dialog.SetDlgItemText(0x3001, Localization::Get(L"experience.exit_ok"));
			dialog.SetDlgItemText(0x3002, details);
		};
	dialog.DoModal();
}

void CPage3::OnBrowseChains()
{
	auto* settings = g_MainTab ? g_MainTab->GetPage1() : nullptr;
	if (!settings) return;
	std::vector<ChainProfileGroup> groups;
	std::vector<CString> members;
	settings->GetChainGroups(groups);
	CExperienceDialog dialog(this, Localization::Get(L"experience.browse"), 470, 295);
	int group = 0;
	const int selected = m_quickProfileCombo.GetCurSel();
	if (selected >= 0 && selected < (int)m_quickGroups.size())
		for (size_t i = 0; i < groups.size(); ++i)
			if (m_quickGroups[selected].chain.id == groups[i].id) group = (int)i;
	CString chosen;
	auto describe = [&] {
		const int row = (int)dialog.SendDlgItemMessage(0x3002, CB_GETCURSEL);
		chosen = row >= 0 && row < (int)members.size() ? members[row] : CString();
		const bool usable = !chosen.IsEmpty() && !!settings->GetChainProbeRequest(chosen, false).measure;
		dialog.SetDlgItemText(0x3003, chosen.IsEmpty() ? Localization::Get(L"profile.chain_empty_group") :
			settings->DescribeSavedChain(chosen));
		dialog.Enable(IDOK, usable);
	};
	auto listChains = [&] {
		settings->GetChainGroupMembers(groups[group].id, members);
		dialog.SendDlgItemMessage(0x3002, CB_RESETCONTENT);
		for (const CString& member : members)
			dialog.SendDlgItemMessage(0x3002, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)member));
		dialog.SendDlgItemMessage(0x3002, CB_SETCURSEL, 0);
		describe();
	};
	dialog.initialize = [&] {
		dialog.Add(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0x3001, 14, 22, 189, 190);
		dialog.Add(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0x3002, 216, 22, 240, 190);
		dialog.Add(L"EDIT", L"", WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY, 0x3003, 14, 58, 442, 182);
		dialog.Button(Localization::Get(L"experience.use_chain"), IDOK, 250, 252, 112);
		dialog.Button(Localization::Get(L"experience.close"), IDCANCEL, 370, 252, 86);
		for (const auto& entry : groups)
			dialog.SendDlgItemMessage(0x3001, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)entry.name));
		dialog.SendDlgItemMessage(0x3001, CB_SETCURSEL, group);
		listChains();
	};
	dialog.command = [&](UINT id, UINT notification) {
		if (notification != CBN_SELCHANGE) return false;
		if (id == 0x3001)
		{
			group = (int)dialog.SendDlgItemMessage(0x3001, CB_GETCURSEL);
			if (group >= 0 && group < (int)groups.size()) listChains();
		}
		else if (id == 0x3002) describe();
		else return false;
		return true;
	};
	if (dialog.DoModal() == IDOK && !chosen.IsEmpty())
	{
		m_browsingChainGroup = false;
		settings->SwitchToSavedProfile(chosen, TRUE, FALSE);
		RefreshQuickProfileCombo();
		RefreshLaunchPanel();
	}
}

void CPage3::RenameChainMeasurement(const CString& from, const CString& to)
{
	const auto old = m_chainMeasurements.find(from);
	if (old == m_chainMeasurements.end()) return;
	const auto result = old->second;
	m_chainMeasurements.erase(old);
	m_chainMeasurements[to] = result;
}

void CPage3::ShowChainSpeedDialog()
{
	auto* settings = g_MainTab ? g_MainTab->GetPage1() : nullptr;
	if (!settings || m_quickNodeNames.empty()) return;
	const int current = m_quickNodeCombo.GetCurSel();
	const int group = m_quickProfileCombo.GetCurSel();
	if (group < 0 || group >= (int)m_quickGroups.size()) return;
	const CString groupKey = MakeActiveLatencyGroupKey();
	const CString chain = current >= 0 && current < (int)m_quickNodeNames.size() ? m_quickNodeNames[current] : CString();
	const std::vector<CString> members = m_quickNodeNames;
	const CString groupName = m_quickGroups[group].name;
	struct ItemResult { std::string name; Vmess::ChainProbeMeasurement measurement; CString when; };
	std::mutex pendingLock;
	std::vector<ItemResult> pending;
	Vmess::LatencyProbeSession session;
	std::map<std::string, std::string> versions;
	bool running = false, download = false;
	size_t count = 0, completed = 0, failures = 0;
	CListCtrl table;
	CExperienceDialog dialog(this, Localization::Get(L"experience.speed"), 668, 355);
	auto toggle = [&] {
		dialog.Enable(0x3002, !running && !chain.IsEmpty());
		dialog.Enable(0x3003, !running);
		dialog.Enable(0x3004, !running && !chain.IsEmpty());
		dialog.Enable(0x3005, running);
	};
	auto render = [&](bool validate) {
		table.DeleteAllItems();
		std::vector<ChainProfileGroup> groups;
		settings->GetChainGroups(groups);
		for (auto it = m_chainMeasurements.begin(); it != m_chainMeasurements.end();)
		{
			CString id;
			if (!settings->GetProfileChainGroup(it->first, id) ||
				(validate && settings->GetChainProbeRequest(it->first, false).routeKey != it->second.routeKey))
			{
				it = m_chainMeasurements.erase(it);
				continue;
			}
			const auto holding = std::find_if(groups.begin(), groups.end(), [&](const ChainProfileGroup& entry) { return entry.id == id; });
			const int row = table.InsertItem(table.GetItemCount(), holding == groups.end() ? CString() : holding->name);
			table.SetItemText(row, 1, it->first);
			const auto& value = it->second;
			CString delay, speed;
			if (value.latency) delay.Format(L"%d ms  ·  %s", value.latency, (LPCTSTR)value.latencyTime);
			if (value.download > 0)
			{
				speed.Format(L"%.1f Mbps  ·  %s", value.download, (LPCTSTR)value.downloadTime);
				if (value.limited) speed += L"  *";
			}
			table.SetItemText(row, 2, delay.IsEmpty() ? CString(L"—") : delay);
			table.SetItemText(row, 3, speed.IsEmpty() ? CString(L"—") : speed);
			++it;
		}
	};
	auto update = [&] {
		std::vector<ItemResult> ready;
		{
			std::lock_guard<std::mutex> lock(pendingLock);
			ready.swap(pending);
		}
		if (ready.empty()) return;
		for (const auto& item : ready)
		{
			++completed;
			const CString name = VmessUi::FromUtf8(item.name);
			const auto version = versions.find(item.name);
			if (version == versions.end() || !item.measurement.elapsed ||
				(download && !item.measurement.bytes) ||
				settings->GetChainProbeRequest(name, false).routeKey != version->second)
			{
				++failures;
				continue;
			}
			auto& result = m_chainMeasurements[name];
			if (result.routeKey != version->second) result = ChainMeasurementRow{};
			result.routeKey = version->second;
			if (download)
			{
				result.download = item.measurement.bytes * 8.0 / item.measurement.elapsed / 1000.0;
				result.downloadTime = item.when;
				result.limited = !!item.measurement.limited;
			}
			else
			{
				result.latency = (int)item.measurement.elapsed;
				result.latencyTime = item.when;
				CNodeLatencyCombo::LatencyInfo info;
				info.state = CNodeLatencyCombo::LATENCY_OK;
				info.delayMs = result.latency;
				m_latencyCache[groupKey].items[name] = info;
				if (MakeActiveLatencyGroupKey() == groupKey) m_quickNodeCombo.UpdateItemLatency(name, info);
			}
		}
		render(false);
		if (completed >= count) running = false;
		dialog.SetDlgItemText(0x3001, Localization::Format(L"experience.speed_progress", (unsigned)completed,
			(unsigned)count, (unsigned)failures));
		toggle();
	};
	dialog.initialize = [&] {
		dialog.Add(L"STATIC", groupName + L" / " + chain, SS_NOPREFIX, 0x3000, 14, 12, 640, 22);
		dialog.Add(L"STATIC", Localization::Get(L"experience.speed_ready"), SS_NOPREFIX, 0x3001, 14, 72, 640, 22);
		dialog.Button(Localization::Get(L"experience.speed_one"), 0x3002, 14, 37, 150);
		dialog.Button(Localization::Get(L"experience.speed_group"), 0x3003, 171, 37, 182);
		dialog.Button(Localization::Get(L"experience.speed_download"), 0x3004, 360, 37, 127);
		dialog.Button(Localization::Get(L"common.cancel"), 0x3005, 494, 37, 94);
		table.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SHOWSELALWAYS,
			dialog.Bounds(14, 98, 640, 209), &dialog, 0x3006);
		table.SetFont(dialog.Font());
		table.SetExtendedStyle(LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
		for (const auto& column : {std::make_pair(L"experience.group", 114), std::make_pair(L"experience.chain", 153),
			std::make_pair(L"experience.latency", 153), std::make_pair(L"experience.download_speed", 187)})
			table.InsertColumn(table.GetHeaderCtrl()->GetItemCount(), Localization::Get(column.first), LVCFMT_LEFT, dialog.Scale(column.second));
		dialog.Button(Localization::Get(L"experience.close"), IDCANCEL, 562, 316, 92);
		toggle(); render(true);
	};
	dialog.command = [&](UINT id, UINT notification) {
		if (notification != BN_CLICKED || id < 0x3002 || id > 0x3005) return false;
		if (id == 0x3005)
		{
			session.CancelAndJoin();
			update();
			running = false;
			dialog.SetDlgItemText(0x3001, Localization::Get(L"chain.test.cancelled"));
			toggle();
			return true;
		}
		if (running) return true;
		download = id == 0x3004;
		const auto targets = id == 0x3003 ? members : std::vector<CString>{chain};
		std::vector<Vmess::ChainProbeRequest> requests;
		versions.clear();
		for (const CString& name : targets)
		{
			auto request = settings->GetChainProbeRequest(name, download);
			if (!request.measure || request.routeKey.empty()) continue;
			versions[request.name] = request.routeKey;
			requests.push_back(std::move(request));
		}
		if (requests.empty())
		{
			dialog.SetDlgItemText(0x3001, Localization::Get(L"experience.speed_unavailable"));
			return true;
		}
		CancelLatencyProbe();
		running = true;
		count = requests.size();
		completed = failures = 0;
		dialog.SetDlgItemText(0x3001, Localization::Get(download ? L"profile.chain_download_running" : L"experience.speed_running"));
		toggle();
		const CString dir = ConfigStorage::Directory(ConfigStorage::Path()) + L"\\core-runtime";
		session.StartChainProbe(Vmess::ResolveDefaultCorePath(), (LPCTSTR)dir, std::move(requests),
			[&](const std::string& name, Vmess::ChainProbeMeasurement result) {
				std::lock_guard<std::mutex> lock(pendingLock);
				pending.push_back({name, result, CTime::GetCurrentTime().Format(L"%H:%M:%S")});
			});
		return true;
	};
	dialog.tick = update;
	dialog.closing = [&] { session.CancelAndJoin(); update(); };
	dialog.DoModal();
	session.CancelAndJoin();
}

void CPage3::BeginFilteredUpdate(bool filterChanged)
{
	if (!m_processesExpanded || !IsWindowVisible()) return;
	std::set<std::pair<DWORD, ULONGLONG>> hooked;
	if (m_filterHooked && m_processRegistry)
	{
		std::vector<HookProcessIdentityInfo> identities(64);
		for (int attempt = 0; attempt < 8; ++attempt)
		{
			DWORD count = m_processRegistry->SnapshotHooked(identities.data(), (DWORD)identities.size());
			if (count > identities.size()) { identities.resize(count + 64); continue; }
			for (DWORD i = 0; i < count; ++i)
				hooked.insert(std::make_pair(identities[i].dwProcessId, identities[i].processCreateTime));
			break;
		}
	}
	BuildProcessTree(m_filterHooked ? &hooked : NULL);
	auto isInSubset = [&](const _myPROCESSINFO& candidate) -> bool {
		return !m_filterHooked || hooked.count(std::make_pair(candidate.pid, candidate.startTimeValue)) != 0;
	};
	m_pendingProcessRows.clear();
	for (const auto& pair : m_processSortData)
	{
		const auto& info = pair.second;
		if (!isInSubset(info)) continue;
		if (m_sortState == PROCESS_SORT_NONE && m_filterText.IsEmpty() &&
			!ProcessTreeProjection::IsVisibleInSubset(info.pid, m_processSortData, m_collapsedProcessNodes, isInSubset)) continue;
		if (!m_filterText.IsEmpty())
		{
			CString text;
			text.Format(L"%lu %s %s", info.pid, info.proname, info.propath);
			text.MakeLower();
			if (text.Find(m_filterText) < 0) continue;
		}
		m_pendingProcessRows.insert(pair);
	}
	m_applyingProcesses = TRUE;
	m_processApplyIndex = static_cast<int>(m_displayedProcesses.size());
	ApplyProcessBatch(filterChanged);
	if (m_applyingProcesses)
		m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 16, NULL) != 0;
}
