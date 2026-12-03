#pragma once
#include "afxwin.h"
#include "afxmt.h"
#include "..\ProxyLaneHook\ProcessArchitecture.h"
#include "..\ProxyLaneHook\ProxyModule.h"
#include "ListCtrlEx.h"
#include "ModernUI.h"
#include "RecentApplications.h"
#include "ProxyProfileStore.h"
#include "BrowserLaunchWatch.h"
#include "LaunchPanel.h"
#include "AsyncSnapshot.h"
#include "AutomationProcessWait.h"
#include "vmess\LatencyProbe.h"
#include "TimezoneProbe.h"
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <vector>
#include <thread>
struct AutomationOptions;
struct FixedRuntimeRoute;
struct LaunchProxyTarget;
namespace ProcessActions { struct TerminationTarget; }

#define WM_WINDOW_FINDER_BEGIN    (WM_APP + 201)
#define WM_WINDOW_FINDER_UPDATE   (WM_APP + 202)
#define WM_WINDOW_FINDER_COMPLETE (WM_APP + 203)
#define WM_PROCESS_LIST_REQUEST   (WM_APP + 205)
#define WM_LATENCY_PROGRESS       (WM_APP + 210)
#define WM_TIMEZONE_PROBE_RESULT  (WM_APP + 211)
#define WM_LANGUAGE_PROBE_EXPIRED (WM_APP + 212)

#define WM_WINDOW_FINDER_CANCEL   (WM_APP + 204)

class CWindowFinderOverlay : public CWnd
{
public:
	CWindowFinderOverlay();
	BOOL ShowForWindow(HWND targetWindow, CWnd* ownerWindow);
	void HideOverlay();

protected:
	afx_msg void OnPaint();
	afx_msg BOOL OnEraseBkgnd(CDC* dc);
	afx_msg LRESULT OnNcHitTest(CPoint point);

	COLORREF m_transparentColor;

	DECLARE_MESSAGE_MAP()
};

class CWindowFinderButton : public CModernButton
{
	DECLARE_DYNAMIC(CWindowFinderButton)

public:
	CWindowFinderButton();
	BOOL IsTracking() const;
	void CancelTracking();

protected:
	virtual void DrawItem(LPDRAWITEMSTRUCT drawItemStruct);
	afx_msg void OnLButtonDown(UINT flags, CPoint point);
	afx_msg void OnLButtonUp(UINT flags, CPoint point);
	afx_msg void OnMouseMove(UINT flags, CPoint point);
	afx_msg void OnCaptureChanged(CWnd* window);
	afx_msg void OnKeyDown(UINT character, UINT repeatCount, UINT flags);
	afx_msg BOOL OnSetCursor(CWnd* window, UINT hitTest, UINT message);

	BOOL m_tracking;

	DECLARE_MESSAGE_MAP()
};

class CProcessLoadingIndicator : public CWnd
{
public:
	BOOL Create(CWnd* parent, UINT id);
	void SetAngle(float angle);
protected:
	afx_msg void OnPaint();
	afx_msg BOOL OnEraseBkgnd(CDC* dc);
	float m_angle = 0.0f;
	DECLARE_MESSAGE_MAP()
};

// CPage3 对话框

CString ChooseProxyLaneHookModule(HANDLE hProc);
CString ChooseRundll32(HANDLE hProc);
BOOL myWow64DisableWow64FsRedirection( PVOID *OldValue);
BOOL myWow64RevertWow64FsRedirection(  PVOID OldValue);


struct _myPROCESSINFO
{
	DWORD pid;
	DWORD parentPid;
	TCHAR proname[MAX_PATH];
	TCHAR propath[MAX_PATH];
	BOOL hasStartTime;
	ULONGLONG startTimeValue;
	TCHAR startTimeText[32];
	int defaultOrder;
	int treeOrder;
};

enum AppLaunchResult
{
	APP_LAUNCH_SUCCESS = 0,
	APP_LAUNCH_INVALID_TARGET,
	APP_LAUNCH_CREATE_PROCESS_FAILED,
	APP_LAUNCH_INJECTION_FAILED,
	APP_LAUNCH_UAC_CANCELLED,
	APP_LAUNCH_ELEVATED_HELPER_FAILED,
	APP_LAUNCH_PACKAGED_INJECTION_FAILED,
	APP_LAUNCH_CANCELLED,
	APP_LAUNCH_SHORTCUT_INVALID,
	APP_LAUNCH_FORWARDED,
	APP_LAUNCH_POLICY_BLOCKED,
	APP_LAUNCH_ROUTE_INVALID,
	APP_LAUNCH_PROXY_START_FAILED
};

enum AppLaunchElevationMode
{
	APP_LAUNCH_ELEVATION_AUTO = 0,
	APP_LAUNCH_ELEVATION_FORCE_ADMIN
};

class CPage3 : public CModernDialog
	, public IProxyLog
	, public IProxyTesterCallback
{
	DECLARE_DYNAMIC(CPage3)

#define TIMER_PSLIST 0x100
#define TIMER_LAUNCHED_PROCESS 0x101
#define TIMER_PROCESS_REGISTRY 0x102
#define TIMER_BROWSER_LAUNCH 0x103
#define TIMER_LAUNCH_PANEL 0x104
#define TIMER_PROCESS_RESULT 0x105
#define TIMER_PROCESS_FILTER 0x106
#define TIMER_LATENCY_POLL 0x107
#define TIMER_PROCESS_SPINNER 0x108

public:
	CPage3(CWnd* pParent = NULL);   // 标准构造函数
	virtual ~CPage3();


// 对话框数据
	enum { IDD = IDD_Page3 };

	CListCtrlEx m_ListCtrl;
	CWindowFinderButton m_btnWindowFinder;
	CModernButton m_btnInject;
	CModernButton m_btnSelectApp;
	CModernButton m_btnTerminate;
	CToolTipCtrl m_windowFinderToolTip;
	//CButton m_btnAuto;

	// 自适应布局快照
	CSize m_szInit;
	CRect m_rcListInit;
	CRect m_rcBtnInjectInit;
	CRect m_rcHintInit;

private:
	// 进程列表排序状态：不排序、升序、降序。
	enum ProcessSortState
	{
		PROCESS_SORT_NONE = 0,
		PROCESS_SORT_ASCENDING,
		PROCESS_SORT_DESCENDING
	};

	AsyncSnapshot<std::list<_myPROCESSINFO>> m_processQuery;
	std::map<DWORD, _myPROCESSINFO> m_pendingProcessRows;
	BOOL m_applyingProcesses = FALSE;
	BOOL m_pollingProcesses = FALSE;
	BOOL m_processSlowShown = FALSE;
	BOOL m_processStatusShown = FALSE;
	BOOL m_processLoading = FALSE;
	DWORD m_processSpinnerTick = 0;
	int m_processApplyIndex = 0;
	DWORD m_processQueryTick = 0;
	HWND m_pendingFinderTarget = NULL;
	DWORD m_pendingFinderPid = 0;
	ULONGLONG m_pendingFinderTime = 0;
	CSoftEdit m_processSearch;
	CToggleButton m_onlyHooked;
	CStatic m_filterEmpty;
	CModernButton m_showAllProcesses, m_launchEmpty, m_btnExitCheck, m_btnBrowseChains;
	CProcessLoadingIndicator m_processLoadingIndicator;
	CStatic m_quickProfileLabel;
	CSoftCombo m_quickProfileCombo;
	CNodeLatencyCombo m_quickNodeCombo;
	CModernButton m_btnLatencyProbe;
	CStatic m_timezoneStatus;
	CStatic m_languageStatus;
	CSoftCombo m_languageModeCombo;
	CSoftCombo m_languageTagCombo;
	CModernButton m_btnLanguageRefresh;
	BOOL m_syncingLanguage = FALSE;
	BOOL m_languageAutoFailed = FALSE;
	CSoftCombo m_timezoneModeCombo;
	CSoftCombo m_timezoneKeyCombo;
	CModernButton m_btnTimezoneRefresh;
	std::vector<CString> m_timezoneKeys;
	BOOL m_syncingTimezone = FALSE;
	DWORD m_timezoneAutoStartedTick = 0;
	BOOL m_timezoneAutoFailed = FALSE;
	BOOL m_timezoneAutoDirect = FALSE;
	BOOL m_timezoneProbeRunning = FALSE;
	BOOL m_timezoneAutoReady = FALSE;
	BOOL m_timezoneForceProbe = FALSE;
	CString m_timezoneAutoDisplay;
	ULONG m_timezoneProbeGeneration = 0;
	std::thread m_timezoneProbeThread;
	struct TimezoneProbeCacheEntry
	{
		CString routeKey;
		CString display;
		ProxyTimezonePayload payload = {};
		DWORD language = PROXY_LANGUAGE_SYSTEM;
		DWORD expiresTick = 0;
		DWORD languageExpiresTick = 0;
	};
	std::vector<TimezoneProbeCacheEntry> m_timezoneProbeCache;
	BOOL m_syncingQuickProfile = FALSE;
	BOOL m_syncingQuickNode = FALSE;
	struct QuickGroupItem
	{
		enum Kind { DIRECT = 0, SUBSCRIPTION, CUSTOM_GROUP, CHAIN_GROUP };
		Kind kind = DIRECT;
		CString name;
		ChainProfileGroup chain;
	};
	bool m_browsingChainGroup = false;
	CString m_browsedChainGroup;
	CString m_activeWhenBrowsingChain;
	std::vector<QuickGroupItem> m_quickGroups;
	std::vector<CString> m_quickNodeNames;
	struct CachedGroupLatency
	{
		DWORD updatedTick = 0;
		std::map<CString, CNodeLatencyCombo::LatencyInfo> items;
	};
	struct LatencyUiBridge
	{
		std::mutex mutex;
		HWND hwnd = NULL;
		uint64_t generation = 0;
		std::vector<std::pair<CString, int>> pendingItems;
		bool mihomoCompleted = false;
	};
	struct ActiveNativeTester
	{
		IProxyTester* tester = NULL;
		CString key;
		DWORD startTick = 0;
		uint64_t generation = 0;
		bool completed = false;
		int delayMs = -1;
	};
	std::map<CString, CachedGroupLatency> m_latencyCache;
	struct ChainMeasurementRow
	{
		std::string routeKey;
		int latency = 0;
		double download = 0;
		bool limited = false;
		CString latencyTime, downloadTime;
	};
	std::map<CString, ChainMeasurementRow> m_chainMeasurements;
	Vmess::LatencyProbeSession m_latencySession;
	std::shared_ptr<LatencyUiBridge> m_latencyBridge;
	IGlobalProxy* m_latencyTestProxy = NULL;
	std::vector<ActiveNativeTester> m_nativeTesters;
	uint64_t m_latencyGeneration = 0;
	bool m_automaticLatencyReady = false;
	CString m_lastAutomaticLatencyGroup;
	CString m_inFlightLatencyGroup;
	std::vector<CString> m_inFlightItemKeys;
	bool m_mihomoProbeExpected = false;
	CString MakeActiveLatencyGroupKey() const;
	void ApplyLatencyCacheToCombo(const CString& groupKey);
	void StartNativeRouteProbe(const CString& profileName, const ProxyInfo& firstHop, const ProxyChain& chain, uint64_t gen);
	void CheckFinalizeLatencyProbe();
	void RequestLatencyProbe(bool force, const CString& onlyNode = CString());
	void PollLatencyProbe();
	afx_msg LRESULT OnLatencyProgress(WPARAM generation, LPARAM);
	afx_msg LRESULT OnLatencyRefresh(WPARAM itemIndex, LPARAM comboHwnd);
public:
	void EnableAutomaticLatencyProbes();
	void CancelLatencyProbe();
	void InvalidateLatencyCache(LPCTSTR groupKey = NULL);
	void RenameChainMeasurement(const CString& from, const CString& to);
	void DeleteChainMeasurement(const CString& name) { m_chainMeasurements.erase(name); }
	void OnTimezoneRouteChanged(BOOL forceProbe = FALSE);
	void OnProxyTesterCallback(IProxyTester* pTester, int nErrorCode, WPARAM wParam, LPARAM lParam);
private:
	CString m_filterText;
	bool m_filterHooked = false;
	afx_msg void OnProcessFilterChanged();
	afx_msg void OnQuickProfileDropdown();
	afx_msg void OnQuickProfileSelChange();
	afx_msg void OnQuickNodeDropdown();
	afx_msg void OnQuickNodeSelChange();
	afx_msg void OnLatencyProbeClicked();
	afx_msg void OnExitCheck();
	afx_msg void OnBrowseChains();
	afx_msg void OnShowAllProcesses();
	afx_msg void OnLaunchFromEmpty();
	void ShowChainSpeedDialog();
	void LayoutQuickProfileControls();
	void RefreshTimezoneControls();
	void RefreshLanguageControls();
	LRESULT OnLanguageProbeExpired(WPARAM, LPARAM);
	afx_msg void OnLanguageSelectionChanged();
	afx_msg void OnLanguageRefreshClicked();
	void PopulateTimezoneKeys();
	void StartTimezoneProbe();
	LRESULT OnTimezoneProbeResult(WPARAM, LPARAM);
	afx_msg void OnTimezoneModeSelChange();
	afx_msg void OnTimezoneKeySelChange();
	afx_msg void OnTimezoneRefreshClicked();
	void BeginFilteredUpdate(bool filterChanged);
	void PollProcessList();
	void ApplyProcessBatch(bool filterChanged = false);
	void CancelProcessRefresh();
	void SortDisplayedProcesses();
	void PublishProcessAccessibility(bool structureChanged);
	afx_msg LRESULT OnProcessAccessibilityChanged(WPARAM force, LPARAM);
	afx_msg LRESULT OnProcessAccessibilityRequest(WPARAM, LPARAM);
	CString ProcessDisplayName(const _myPROCESSINFO& info) const;
	LRESULT FinishWindowFinder(HWND targetWindow, DWORD expectedPid, ULONGLONG expectedTime);
	afx_msg void OnShowWindow(BOOL show, UINT status);
	afx_msg void OnDestroy();
	afx_msg LRESULT OnProcessListRequest(WPARAM, LPARAM);
	int m_sortColumn;
	ProcessSortState m_sortState;
	std::map<DWORD, _myPROCESSINFO> m_processSortData;
	struct DisplayedProcess {
		DWORD pid;
		ULONGLONG startTime;
		CString columns[3];
	};
	// Mirrors native row order. Refresh comparisons must not send a message for
	// every cell: UI Automation hooks can make even same-thread SendMessage slow.
	std::vector<DisplayedProcess> m_displayedProcesses;
	std::map<DWORD, CString> m_processTreePrefixes;
	std::set<DWORD> m_processTreeParents;
	std::map<DWORD, ULONGLONG> m_collapsedProcessNodes;
	std::map<DWORD, ULONGLONG> m_expandedProcessNodes;
	CString m_processNameSearchText;
	DWORD m_processNameSearchTick;
	HWND m_finderTargetWindow;
	CWindowFinderOverlay m_finderOverlay;
	BOOL m_terminating;
	DWORD m_launchedProcessId;
	ULONGLONG m_launchedProcessTime;
	DWORD m_launchSelectionTick;
	IProxyProcessRegistry* m_processRegistry;
	std::vector<BrowserLaunchWatch::Observation> m_browserLaunches;
	std::vector<BrowserLaunchWatch::Observation> m_browserNotifications;
	BOOL m_browserNotificationActive = FALSE;
	BOOL m_showingBrowserWarning = FALSE;
	BOOL IsBrowserCandidateHooked(const BrowserLaunchWatch::Identity& identity) const;
	BrowserLaunchWatch::Observation CaptureBrowserCandidates(LPCTSTR path, BOOL shellLaunch);
	BOOL ConfirmAppLaunchWithExistingInstances(LPCTSTR targetPath, BOOL packaged,
		const CString& arguments = CString(), const LaunchProxyTarget* target = nullptr);
	BOOL ConfirmBrowserLaunchWithExistingInstances(LPCTSTR path, const CString& arguments,
		const LaunchProxyTarget* target = nullptr);
	std::vector<BrowserLaunchWatch::Identity> m_pendingBrowserSelection;
	void WatchBrowserLaunch(BrowserLaunchWatch::Observation observation, DWORD pid, ULONGLONG time, DWORD started);
	void CheckBrowserLaunches();
	void ApplyBrowserProcessAction(const CString& name,
		const std::vector<BrowserLaunchWatch::Identity>& targets, BOOL terminate);

	static int CALLBACK CompareProcessItems(LPARAM leftParam, LPARAM rightParam, LPARAM sortParam);
	void BuildProcessTree(const std::set<std::pair<DWORD, ULONGLONG>>* filterSubset = NULL);
	void AppendProcessTree(
		DWORD pid,
		const CString& displayPrefix,
		const CString& childPrefix,
		std::map<DWORD, std::vector<DWORD> >& children,
		std::set<DWORD>& visited,
		int& treeOrder);
	void ApplyProcessSort();
	void UpdateProcessNameDisplay();
	afx_msg void OnProcessListClick(NMHDR* notifyHeader, LRESULT* result);
	void UpdateSortIndicator();
	BOOL SelectFirstProcessByNamePrefix(const CString& prefix);
	void ClearWindowFinderHighlight();
	void UpdateWindowFinderHighlight(HWND targetWindow);
	BOOL SelectProcessByPid(DWORD processId);
	BOOL SelectProcessesByPid(const std::vector<DWORD>& processIds);
	void CollectDescendantProcessIds(
		DWORD rootProcessId,
		std::vector<DWORD>& descendants) const;
	void RestoreProcessPageSubtitle();
	void RefreshLaunchedProcess(DWORD pid, HANDLE process = NULL, ULONGLONG creationTime = 0);
	BOOL TrySelectLaunchedProcess();
	void CancelLaunchSelection();
	void LayoutProcessPage();

	// Launch area: one-click recent apps and the main launch action.
	CLaunchPanel m_launchPanel;
	CModernButton m_processToggle;
	CModernButton m_btnStopProxy;
	CModernButton m_btnTestProxy;
	// Set by the test button: the launch header shows the test result in place
	// of its explanation until the proxy starts or the test status resets.
	BOOL m_showTestStatus = FALSE;
	BOOL m_processesExpanded;
	std::vector<RecentApplications::Entry> m_recentEntries;
	RecentApplications::Load* m_recentLoad;
	BOOL m_recentConsumed;
	BOOL m_recentReadFailed;
	BOOL m_recentLaunching;
	CString m_recentProfileId;
	void ReloadRecentApplications(BOOL force);
	void RefreshLaunchPanel();
	BOOL HasConfiguredProxy() const;
	void SetProcessesExpanded(BOOL expanded);
	void DrawProcessLoadingIndicator();

public:

	void OnPageActivated();
	int UpdatePslist(BOOL bRefresh);
	BOOL ProxyProcess(DWORD dwPid);
	BOOL IsProcessHooked(DWORD dwPid) const;
	BOOL GetRunningHookedProcesses(std::vector<_myPROCESSINFO>& processes);
	BOOL HasBrowserNotification() const { return m_browserNotificationActive; }
	void OpenBrowserNotification();
	void DismissBrowserNotification();
	void ClearBrowserNotifications();

	void OnDropAppFile(TCHAR *pFileName);
	AppLaunchResult LaunchAutomationApplication(const AutomationOptions& options, AutomationProcessIdentity* process = NULL,
		std::shared_ptr<FixedRuntimeRoute> route = {});
	int FixedProxyCommand(const AutomationOptions& options, AutomationProcessIdentity& process);
	AppLaunchResult LaunchAndProxyApp(
		LPCTSTR fileName,
		const std::vector<CString>& extraArguments,
		BOOL strictInjection,
		AppLaunchElevationMode elevationMode = APP_LAUNCH_ELEVATION_AUTO,
		const CString& initialArguments = CString(),
		const CString& initialWorkingDirectory = CString(), AutomationProcessIdentity* process = NULL,
		BOOL literalArguments = FALSE, int showWindow = -1, BOOL shellLaunch = FALSE,
		const std::shared_ptr<FixedRuntimeRoute>& route = {});
	AppLaunchResult LaunchPackagedAppById(LPCTSTR aumid, const CString& arguments, AppLauncherResult* outcome = NULL, AutomationProcessIdentity* process = NULL,
		const std::shared_ptr<FixedRuntimeRoute>& route = {});
	BOOL GetAppLauncherHostInfo(AppLauncherHostInfo* info) override;
	BOOL LaunchAppFromShell(const AppLauncherRequest& request, AppLauncherResult& result) override;
	AppLaunchResult LaunchInteractiveApplication(const InstalledApplications::Application& app,
		AppLaunchElevationMode elevationMode = APP_LAUNCH_ELEVATION_AUTO,
		const RecentApplications::Entry* saved = NULL,
		const std::shared_ptr<FixedRuntimeRoute>& route = {});
	AppLaunchResult LaunchRecentApplication(const RecentApplications::Entry& entry,
		const std::shared_ptr<FixedRuntimeRoute>& route = {});
	BOOL FindRunningApp(const AutomationOptions& options, std::vector<ProcessActions::TerminationTarget>& targets);
	void PickApplicationToLaunch(bool returnToHooked);
	void ShowApplicationLaunchResult(const CString& name, AppLaunchResult result);
	CString InjectionFailureMessage() const;
private:
	DWORD m_launchInjectionError = ERROR_SUCCESS;
	std::mutex m_elevatedRouteLock;
	CString m_elevatedRoutePath;
	std::shared_ptr<FixedRuntimeRoute> m_elevatedRoute;
public:
	AppLaunchResult LaunchPackagedAppAndProxy(
		LPCTSTR fileName,
		const CString& manifestDir,
		const std::vector<CString>& extraArguments,
		const CString& initialArguments = CString(), AutomationProcessIdentity* process = NULL,
		const std::shared_ptr<FixedRuntimeRoute>& route = {});
	AppLaunchResult InjectNewProcess(LPHookNewProcessInfo lphnpi);
	BOOL ShouldProxyChildProcess(LPHookNewProcessInfo lphnpi);
	BOOL BindElevatedFixedRoute(const HookNewProcessInfo& child) override;
	void RefreshQuickProfileCombo();

	//////////////////////////////////////////////////////////////////////////

	////重载IProxyLog的成员函数
	void LogText(LPCWSTR lpText);
	void LogNewProxyTask(const LPPRCClient lpC);
	BOOL ShouldInjectNewProcess(LPHookNewProcessInfo lphnpi);
	void OnChildInjectionResult(LPHookNewProcessInfo lphnpi, BOOL succeeded) {};
	void OnHookWsock(LPHookWSockResult res);
	void OnHookLogtext(LPHookLogtext log) {};



protected:
	virtual void DoDataExchange(CDataExchange* pDX);    // DDX/DDV 支持
	virtual BOOL OnInitDialog();
	virtual BOOL PreTranslateMessage(MSG* message);



	DECLARE_MESSAGE_MAP()
public:
	afx_msg void OnSize(UINT nType, int cx, int cy);

	afx_msg void OnBnClickedOk();
	afx_msg void OnBnClickedCancel();
	afx_msg void OnBnClickedInjectdll();
	afx_msg void OnBnClickedSelectApp();
	afx_msg void OnBnClickedTerminateProcess();
	afx_msg void OnProcessSelectionChanged(NMHDR* header, LRESULT* result);
	afx_msg void OnTimer(UINT_PTR nIDEvent);
	afx_msg LRESULT OnLaunchPanelTile(WPARAM index, LPARAM);
	afx_msg LRESULT OnLaunchPanelProfile(WPARAM, LPARAM);
	afx_msg LRESULT OnLaunchPanelEdit(WPARAM, LPARAM);
	afx_msg LRESULT OnLaunchPanelShortcut(WPARAM, LPARAM);
	afx_msg LRESULT OnLaunchPanelBinding(WPARAM, LPARAM);
	afx_msg void OnBnClickedProcessToggle();
	afx_msg void OnBnClickedStopProxy();
	afx_msg void OnBnClickedTestProxy();
	afx_msg LRESULT OnRecentApplicationsChanged(WPARAM, LPARAM);
	afx_msg void OnLvnColumnClickProcessList(NMHDR* notifyHeader, LRESULT* result);
	afx_msg void OnNMCustomdrawProcessList(NMHDR* notifyHeader, LRESULT* result);
	afx_msg LRESULT OnWindowFinderBegin(WPARAM, LPARAM);
	afx_msg LRESULT OnWindowFinderUpdate(WPARAM, LPARAM);
	afx_msg LRESULT OnWindowFinderComplete(WPARAM, LPARAM);
	afx_msg LRESULT OnWindowFinderCancel(WPARAM, LPARAM);
};
