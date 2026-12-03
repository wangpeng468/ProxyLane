#pragma once
#include "ChainRouteView.h"
#include "vmess/LatencyProbe.h"

#include "..\ProxyLaneHook\ProxyModule.h"
#include "..\ProxyLaneHook\ProxyDataHandle.h"
#include "afxwin.h"
#include "ModernUI.h"
#include "ProxyController.h"
#include "ProxyProfileStore.h"
#include "TimezoneCatalog.h"
#include "TimezoneProbe.h"
#include "TunConflict.h"
#include "SshAuthControls.h"
#include "vmess\VmessControls.h"
#include "vmess\SubscriptionControls.h"
#include "vmess\CoreManager.h"
#include "vmess\LatencyProbe.h"
#include "AsyncSnapshot.h"
#include "ProxyBadgeOverlay.h"
#include "RecentApplications.h"
#include "AutomationOptions.h"
#include <afxmt.h>
#include <atomic>
#include <memory>
#include <vector>


struct FixedRuntimeCore
{
	CString directory;
	std::string key;
	std::unique_ptr<Vmess::CoreManager> manager;
	~FixedRuntimeCore();
};

struct FixedRuntimeRoute
{
	ProxyInfo proxy{};
	ProxyChain chain;
	LaunchProxyTarget target;
	InstalledApplications::Application application;
	ProxySettingsInfo settings{};
	ProxyTimezonePayload timezone{};
	DWORD language = PROXY_LANGUAGE_SYSTEM;
	DWORD autoProfileExpires = 0;
	bool autoTimezone = false, autoLanguage = false;
	AsyncSnapshot<TimezoneProbe::Result> autoProfile;
	void RefreshAutoProfile();
	std::vector<CString> targetPatterns, childPatterns;
	int targetFilterMode = TARGETFILTER_MODE_BYPASS;
	int childFilterMode = CHILDFILTER_MODE_EXCLUDE;
	CString label, detail;
	std::shared_ptr<FixedRuntimeCore> core;
	bool isChain = false;
	bool stopped = false;
};

// CPage1 对话框

class CPage1 : public CModernDialog
	, public IProxySettings
	, public IProxyTesterCallback
{
	DECLARE_DYNAMIC(CPage1)

public:
	void PreloadRecentApplications();
	CPage1(CWnd* pParent = NULL);   // 标准构造函数
	virtual ~CPage1();

// 对话框数据
	enum { IDD = IDD_Page1 };

	CProfileCombo m_cfgls;
	CProfileCombo m_configScope;
	CModernButton m_manageChainGroups, m_newChain, m_renameChain, m_deleteChain, m_replaceExit;
	CStatic m_chainConfigLabel;
	std::vector<CString> m_scopeProfiles;
	std::vector<CString> m_scopeGroups;
	bool m_emptyChainGroup = false;
	bool m_syncingScope = false;
	CSoftCombo m_cbProxyType;
	CSoftEdit     m_edit_HostName;
	CSoftEdit     m_edit_Port;
	CSoftEdit     m_edit_User;
	CSoftEdit     m_edit_Pass;
	CSoftCombo m_cbTransport;
	CSoftEdit     m_editTransportPsk;
    CSshAuthControls m_sshAuth;
    afx_msg void OnSshAuthChanged();
    afx_msg void OnImportSshKey();
	CVmessControls m_vmessControls;
	CSubscriptionControls m_subscriptionControls;
	afx_msg void OnVmessImportUri();
	afx_msg void OnVmessViewLog();
	afx_msg void OnVmessStopCore();
	afx_msg void OnVmessFieldChanged();
	afx_msg void OnVmessLayoutChanged();
	afx_msg void OnSubRefreshClicked();
	afx_msg void OnSubNodeChanged();
	afx_msg void OnSubUrlChanged();
	enum { VmessCoreStateMessage = WM_APP + 52 };
	afx_msg LRESULT OnVmessCoreStateChanged(WPARAM, LPARAM);
	CModernButton m_OK;
	CModernButton m_Cancel;
	CModernButton m_btnSaveProfile;
	CModernButton m_btnSaveProfileOnly;
	CModernButton m_btnProfileMenu;
 CModernButton m_btnAdvanced;
 bool m_advancedOpen = false;
	// Profile type, fixed when the profile is created: one server, or a chain
	// of saved server profiles in order.
	BOOL m_chainMode = FALSE;
	std::vector<CString> m_chainHops;
	std::vector<CString> m_chainNodes;
	CString m_chainGroup;
	std::vector<ChainProfileGroup> m_chainGroups;
	void RefreshChainGroupCombo();
	void SelectChainGroup(const CString& id);
	void OnScopeDropdown();
	void OnScopeSelected();
	void OnScopeNameEdited();
	void OnManageChainGroups();
	void OnReplaceChainExit();
	void OnChainGroupOperation(bool create, LPCTSTR groupId = nullptr, CWnd* owner = nullptr, CString* savedId = nullptr);
	bool MoveSavedChain(const CString& profile, const CString& groupId);
	void OnCopyChain();
	void OnRenameProfile();
	static constexpr UINT CopyChainCommandId = 0x2437;
	void OnMoveChain();
	void PickChainHop(int replace);
	CChainRouteView m_chainView;
	CModernButton m_btnChainAdd;
	afx_msg void OnChainAdd();
	afx_msg void OnChainEdit();
	afx_msg void OnChainRemove();
	void OnChainMove(int from, int to);
	CChainRouteView::Node ChainNode(int index) const;
	void SetChainMode(BOOL chain);
	void RefreshChainView(int select = -1);
	void UpdateChainButtons();
	void ClearChainProgress();
	void UpdateChainProgress(bool follow = false);
	CString ChainStageText(int index, int stage) const;
	bool ChainNodeNegotiated(int index) const;
	bool ChainLinkFailed(int index) const;
	CString ChainLinkText(int index) const;
	std::vector<ProxyTestHopProgress> m_chainProgress;
	std::vector<CString> m_chainErrors;
	DWORD m_chainStarted = 0, m_chainElapsed = 0;
	bool m_chainProgressRunning = false;
	int m_chainFollowed = -1;
	int m_chainFailureCode = 0;
    int m_singleTestStage = PTS_WAITING;
	CString m_chainConclusion;
	// The current UI's route: the first hop in `first`; chain is empty for one server.
	BOOL GetRoute(LPProxyInfo first, ProxyChain* chain, ResolvedProxyChain* resolved = nullptr);
	BOOL PrepareChainCore(const CString& name, const ResolvedProxyChain& route, LPProxyInfo proxy,
		BOOL showErrors, BOOL hotSwitch);
	static Vmess::ChainProbeRequest MakeChainProbe(const CString& name, ResolvedProxyChain route, bool download);
	Vmess::LatencyProbeSession m_chainConnectionTest;
	bool m_managedChainTesting = false;
	afx_msg LRESULT OnManagedChainTestResult(WPARAM generation, LPARAM elapsed);
 afx_msg void OnNewProfile();
	afx_msg void OnNewChainProfile();
	void NewProfile(BOOL chain, LPCTSTR explicitName = nullptr);
	// Type tags and detail lines of the picker rows, and the edited profile's tag.
	void RefreshProfileEntries();
	void UpdateProfileTag();
 afx_msg void OnToggleAdvanced();
 void ExpandConfiguredOptions();
 void UpdateAdvancedCaption();
 BOOL SavePendingProfile();

private:
	enum ProxyTestPhase
	{
		PROXY_TEST_NONE = 0,
		PROXY_TEST_TCP,
		PROXY_TEST_UDP,
		PROXY_TEST_IPV6
	};

	enum Ipv6TestResult
	{
		IPV6_TEST_NOT_RUN = 0,
		IPV6_TEST_AVAILABLE,
		IPV6_TEST_TARGET_FAILED,
		IPV6_TEST_UNKNOWN,
		IPV6_TEST_UNSUPPORTED,
		IPV6_TEST_INVALID_CONFIG
	};

	ProxyInfo m_ProxyInfo;
	ProxyChain m_runtimeChain;	// empty = single upstream; guarded by m_runtimeLock
	ProxySettingsInfo m_runtimeSettings;
	mutable CCriticalSection m_runtimeLock;
	std::map<std::pair<DWORD, ULONGLONG>, std::shared_ptr<FixedRuntimeRoute>> m_fixedRoutes;
	BOOL m_runtimeSettingsValid;
	ProxyTimezonePayload m_runtimeTimezone;
	int m_runtimeTimezoneMode = TIMEZONE_MODE_OFF;
	CString m_runtimeTimezoneKey;
	int m_timezoneMode;
	CString m_manualTimezoneKey;
	int m_languageOverrideMode = 0;
	CString m_manualLanguageTag;
	DWORD m_runtimeLanguage = PROXY_LANGUAGE_SYSTEM;
	int m_runtimeLanguageMode = 0;
	CString m_runtimeLanguageTag;
	DWORD m_runtimeLanguageExpires = 0;
	ULONGLONG m_runtimeRouteRevision = 0;
	bool m_runtimeRouteChanging = false;
	bool m_runtimeLanguageRefreshRequested = false;
	CString m_settingsValidationKey;
	CString m_settingsValidationName;	// the chain hop a validation error is about
	CString SettingsValidationMessage() const;
	BOOL m_runtimeDirty;

	IGlobalProxy* m_pTestProxy;
	IProxyTester* m_pProxyTester;
	// Same deferred completion pattern as the node editor: never enter a
	// modal result loop while a transport callback still owns the stack.
	enum { ProxyTestCompletedMessage = WM_APP + 51 };
	UINT_PTR m_testGeneration = 0;
	bool m_testCompletionPending = false;
	int m_testCompletionCode = 0;
	WPARAM m_testCompletionParam = 0;
	CStringA m_testCompletionDetail;
	afx_msg LRESULT OnProxyTestCompleted(WPARAM generation, LPARAM);
	void HandleProxyTesterCallback(IProxyTester*, int, WPARAM, LPARAM);
	BOOL m_bIsTesting;
	int m_proxyTestPhase;
	int m_testIpv6Result;
	int m_testIpv6Error = 0;
	CString m_testIpv6Address;
	BOOL m_testUdpRequested;
	BOOL m_testTcpPassed = FALSE;
	BOOL m_testUdpPassed = FALSE;
	int m_testUdpError = 0;
	CString m_testTcpTarget;
    bool m_testDohQuerying = false;
	INT_PTR ShowProxyTestResult(const CString& details, LPCTSTR actionKey = NULL);
	ProxyInfo m_testProxyInfo;
	ProxyChain m_testChain;	// empty = testing a single upstream
	std::vector<CString> m_testChainNames;
	BOOL m_profileDirty;
	BOOL m_loadingProfile;
	CString m_loadedProfileName;
	CString m_draftProfileName;
	// Fresh settings file: guide the user until a profile is saved or enabled.
	BOOL m_firstRunGuide = FALSE;
	void EndFirstRunGuide();

	BOOL m_bDisableLLMNR;
	BOOL m_bDisableMDNS;
	BOOL m_bHookLanIP;
	TunConflict::Watcher m_tunWatcher;
	TunConflict::ActiveAdapter m_tunAcknowledged;
	bool m_tunWatching = false;
	bool m_tunDecision = false;
	bool m_tunFakeIpNotified = false; // Guarded by m_runtimeLock.
	UINT_PTR m_tunRecoveryGeneration = 0;
	Vmess::CoreTarget m_tunCoreTarget;
	bool m_tunCoreTargetValid = false;
	bool ConfirmTunStart(bool monitored, TunConflict::ActiveAdapter& adapter);
	void UpdateTunWatch(bool enabled, const TunConflict::ActiveAdapter& adapter = {});
	void CheckRunningTun();
	bool RestartTunTransport(const CString& profile, const TunConflict::ActiveAdapter& adapter, bool vmess,
		bool subscription, bool managedChain, const Vmess::SessionEndpoint* endpoint = nullptr);
	afx_msg LRESULT OnTunRouteChanged(WPARAM generation, LPARAM fromFakeIp);
	afx_msg LRESULT OnTunRecovered(WPARAM generation, LPARAM succeeded);
	CProxyController m_proxyController;
	CProxyProfileStore m_profileStore;
	std::unique_ptr<Vmess::CoreManager> m_vmessCore;
	BOOL m_runningVmess = FALSE;
	BOOL m_runningSubscription = FALSE;
	bool m_runningManagedChain = false;
	bool m_runtimeChainUnavailable = false; // Guarded by m_runtimeLock.
	CString m_runtimeChainFailure;
	CString m_failedChainSource;
	CString m_failedChainNode;
	bool m_runtimeIsChain = false;
	bool m_switchingChainTransport = false;
	CfgProxyItem m_runningChainProfile{};
	std::vector<ResolvedChainNode> m_runningChainNodes;
	CString m_runningChainGroupName;
	Vmess::SubscriptionConfig m_currentSubscription;
	std::vector<Vmess::SubscriptionNode> m_currentSubNodes;
	AsyncSnapshot<Vmess::SubscriptionRefreshResult> m_subRefreshQuery;
	bool m_subRefreshShowPopup = false;
	CString m_vmessValidationMessage;
	CString m_lastRunningProfileName;
	CString m_lastRunningSubName;
	CString m_lastRunningSubNodeName;
	CString m_timezoneCoreRouteRevision;
	CString m_lastRunningSubNodeType;
	CString m_lastRunningMethod;
	CString m_lastRunningEndpoint;
	CString m_lastRunningRouting;
	bool m_lastRunningIsChain = false;
	std::atomic<DWORD> m_lastProxyFailureTick{ 0 };
	std::atomic<int> m_consecutiveProxyFailures{ 0 };
	std::atomic<bool> m_lastProxyFailureSevere{ false };
	void SnapshotRunningConnectionDetails(bool isVmess, const Vmess::VmessNode* vmessNode,
		bool isSubscription, const CString& subName, const Vmess::SubscriptionNode* subNode,
		const ProxyInfo& proxyInfo, const ProxyChain& chain, const ProxySettingsInfo& settings,
		const ResolvedProxyChain* chainDetails = nullptr);
	void RefreshRunningChain(const CString& source);
	CString GetSelectedProtocolType() const;
	void SelectProtocolType(const CString& type);
	BOOL IsVmessSelected() const;
	BOOL IsSubscriptionSelected() const;
	BOOL ReadAndValidateVmessFromUi(Vmess::VmessNode& outNode);
	BOOL ResolveSubscriptionTargetFromUi(Vmess::CoreTarget& outTarget, Vmess::SubscriptionNode& outNodeInfo);
	BOOL EnsureCoreAndResolveProxy(const CString& profileName, const Vmess::CoreTarget& target,
		LPProxyInfo outProxy, BOOL showErrors, BOOL notifyHotSwitch);
	void StartSubscriptionRefresh(const CString& profileName, const Vmess::SubscriptionConfig& sub, bool showErrorPopup);
	void HandleSubscriptionRefreshComplete(const Vmess::SubscriptionRefreshResult& res);
	int m_activeTab;
	int m_scrollY;
	BOOL m_inLayout;
	CCardFrame m_cardProxy;
	CCardFrame m_cardOptions;
	CCardFrame m_cardChildFilter;
	CCardFrame m_cardTargetFilter;
	void LayoutSettingsPage();
	void UpdateWorkflowCard();
	void SetProfileDirty(BOOL dirty);
	void SetRuntimeDirty(BOOL dirty);
	BOOL GetProxySettingsFromUi(LPProxySettingsInfo lpPSI);
	BOOL ApplyRuntimeSettings();
	bool CanApplyChainToHookedApps(BOOL showErrors);
	CString GetCurrentProfileName();
	BOOL SaveCurrentProfile(LPCTSTR profileName = NULL, bool refreshSubscription = true);
	void SaveEditedProfile(bool apply);
	void RestoreProfileSelection();
	void ShowProfileNotice(LPCTSTR primary, LPCTSTR secondary, CStatusLabel::Tone tone);
	BOOL RefreshProfileNames(bool chainGroupOnly = false);
	void SelectProfileFromDisk(const CString& name);
	BOOL StartProxyTestPhase(const PRCClient& client, int phase,
		LPCTSTR statusKey);
	BOOL StartIpv6ProxyTest();
	BOOL SupportsIpv6ProxyTest();
	int ClassifyIpv6TestResult(int errorCode) const;

public:

	BOOL GetSettings(OUT LPProxyInfo lpPI);
	BOOL LoadProfileByName(LPCTSTR profileName);
	BOOL SwitchToSavedProfile(LPCTSTR profileName, BOOL hotSwitchIfRunning, BOOL startIfStopped = FALSE);
	enum class ChainHealth { Ready, Recovering, Unavailable };
	ChainHealth GetRunningChainHealth(CString* reason = nullptr) const;
	void RetryRunningChain();
	void ReplaceUnavailableChainHop();
	BOOL StartProxy(BOOL showErrors);
	int StartAutomationProxy(const AutomationOptions& options);
	bool ChooseFixedProxy(LaunchProxyTarget& target, const CString& notice, bool* restart);
	CString RunningProxyLabel() const;
	BOOL StartProxyFromUi();
	BOOL StopProxy(bool shutdown = false);
	void DisconnectUnifiedProcesses();
	BOOL IsProxyRunning() const;
	bool CanAutomaticallyProbeLatency() const;
	BOOL IsVmessCoreBlockingLaunch(CString* reason = NULL) const;
	void RecordVmessLaunchedProcess(DWORD pid, ULONGLONG createTime, LPCTSTR name);
	void RestoreLastSessionState();
	CProxyBadgeOverlay::BadgeState GetProxyBadgeState(DWORD pid = 0);
	bool ChangeFixedRuntimeRoute(const LaunchProxyTarget& target, const std::vector<std::pair<DWORD, ULONGLONG>>& processes,
		const InstalledApplications::Application& application);
	std::shared_ptr<FixedRuntimeRoute> GetFixedRuntimeRoute(DWORD pid, ULONGLONG created);
	bool ChangeBadgeFixedRoute(DWORD pid, ULONGLONG created, const LaunchProxyTarget* target);
	bool ApplyFixedRuntimeRoute(const std::shared_ptr<FixedRuntimeRoute>& route,
		const std::vector<std::pair<DWORD, ULONGLONG>>& processes);
	int PrepareFixedRuntimeRoute(const LaunchProxyTarget& target, std::shared_ptr<FixedRuntimeRoute>& route);
	bool SetFixedRuntimeRoute(DWORD pid, ULONGLONG created, const std::shared_ptr<FixedRuntimeRoute>& route);
	bool MatchesRuntimeRoute(DWORD pid, ULONGLONG created, const LaunchProxyTarget* target);
	BOOL GetProcessProfile(DWORD pid, ULONGLONG created, LPProxySettingsInfo settings,
		LPProxyTimezonePayload timezone, DWORD* language) override;
	std::shared_ptr<FixedRuntimeRoute> InheritFixedRuntimeRoute(DWORD pid, ULONGLONG created);
	void PruneFixedRuntimeRoutes();
	void ReportProxyRuntimeFailure(bool connectingProxy, bool isTcp, DWORD error);
	void ReportProxyRuntimeTrafficFlow();
	void ClearProxyRuntimeFailure();
	CString QuicUdpWarning(); // UI thread: active settings, or selected draft while stopped.
	BOOL ConfirmDiscardUnsavedChanges();
	BOOL HasUnsavedProfileChanges() const { return m_profileDirty; }
	BOOL IsFirstRunGuideActive() const { return m_firstRunGuide; }
	CString GetSelectedProfileName() { return GetCurrentProfileName(); }
	BOOL GetTimezoneForProfile(LPCTSTR profileName, int& mode, CString& manualKey) const;
	BOOL GetLanguageForProfile(const CString& profile, int& mode, CString& tag);
	BOOL SetLanguageForProfile(const CString& profile, int mode, const CString& tag);
	BOOL SetRuntimeLanguage(DWORD language, DWORD expires, ULONGLONG routeRevision);
	BOOL IsRuntimeLanguageRouteCurrent(ULONGLONG routeRevision);
	BOOL SetTimezoneForProfile(LPCTSTR profileName, int mode, LPCTSTR manualKey);
	CString GetRunningTimezoneNode() const { return m_timezoneCoreRouteRevision; }
	BOOL GetRuntimeTimezoneRoute(ProxyInfo& proxy, ProxyChain& chain, ULONGLONG& revision) const;
	BOOL GetRunningChainExit(CString& chainName, CString& exitNode) const;
	BOOL SetRuntimeTimezonePayload(const ProxyTimezonePayload& payload);
	void ResetRuntimeTimezoneForRouteChange();
	CString GetSelectedProfileSummary();
	// Connection test of the selected profile, mirrored by the applications page.
	BOOL IsProxyTesting() const { return m_bIsTesting; }
	CString GetProxyTestStatus(CStatusLabel::Tone& tone) const;
	CString GetSelectedRecentProfileId();
	void GetSavedProfileNames(std::vector<CString>& names);
	struct CustomProfileEntry
	{
		CString name;
		CString typeTag;
	};
	enum { RenameCustomGroupId = 0x2470 };
	afx_msg void OnRenameCustomGroup();
	CString GetCustomGroupName() const;
	void SetCustomGroupName(const CString& name);
	BOOL ClassifyProfile(LPCTSTR profileName, bool& outIsDirect, bool& outIsSubscription, bool& outIsCustom, CString& outTypeTag) const;
	void GetCustomProfiles(std::vector<CustomProfileEntry>& outEntries) const;
	void GetChainGroups(std::vector<ChainProfileGroup>& groups) const;
	void GetChainGroupMembers(const CString& group, std::vector<CString>& profiles) const;
	CString DescribeSavedChain(const CString& profile) const;
	bool GetProfileChainGroup(LPCTSTR profile, CString& group) const;
	BOOL TryRememberedChain(const ChainProfileGroup& group);
	Vmess::ChainProbeRequest GetChainProbeRequest(const CString& profile, bool download) const;
	BOOL GetSubscriptionNodesForProfile(LPCTSTR profileName, std::vector<Vmess::SubscriptionNode>& outNodes, CString& outSelectedNode) const;
	BOOL SwitchSubscriptionNode(LPCTSTR profileName, LPCTSTR nodeName, BOOL startIfStopped);
	BOOL GetSubscriptionProbeInfo(LPCTSTR profileName, std::string& outCachePathUtf8, uint16_t& outLiveApiPort, std::string& outLiveApiSecret) const;
	struct NativeProbeRoute
	{
		CString profileName;
		ProxyInfo firstHop;
		ProxyChain chain;
	};
	void GetCustomProfileProbeSpec(
		std::vector<Vmess::CustomMihomoProbeEntry>& outMihomoEntries,
		std::vector<NativeProbeRoute>& outNativeRoutes) const;

	//重载IProxySettings的成员函数////////////////////////////////////////////
	BOOL GetProxyInfo(const LPPRCClient pPRCC, LPProxyInfo lpPI);
	BOOL GetTcpProxyRoute(const LPPRCClient client, LPProxyInfo proxy, LPProxySettingsInfo settings,
		LPProxyInfo chain, INT capacity, INT* count) override;
	BOOL GetProxySettings(LPProxySettingsInfo lpPSI);
	BOOL GetProxyTimezoneInfo(LPProxyTimezonePayload payload);
	DWORD GetProxyLanguage() override;
	BOOL IsSystemProxyIsolationEnabled() override;
	INT GetProxyChain(const LPPRCClient pPRCC, LPProxyInfo lpHops, INT nCapacity);

	//IProxyTesterCallback
	void OnProxyTesterCallback(IProxyTester *pTester, int nErrorCode, WPARAM wParam, LPARAM lParam);
	//////////////////////////////////////////////////////////////////////////

protected:
	virtual void DoDataExchange(CDataExchange* pDX);    // DDX/DDV 支持
	virtual BOOL OnInitDialog();
	virtual BOOL UsesSecondaryText(UINT controlId) const;
	afx_msg LRESULT OnRecentApplicationsChanged(WPARAM, LPARAM);
	afx_msg void OnTimer(UINT_PTR timer);

	DECLARE_MESSAGE_MAP()
public:
	afx_msg void OnSize(UINT nType, int cx, int cy);
	afx_msg void OnVScroll(UINT code, UINT position, CScrollBar* scrollBar);
	afx_msg BOOL OnMouseWheel(UINT flags, short delta, CPoint point);
	afx_msg void OnBnClickedOk();
	afx_msg void OnBnClickedCancel();
	afx_msg void OnDestroy();
	CModernButton m_btnTest;
	afx_msg void OnBnClickedTestproxy();
	CToggleButton m_btnHookTCP;
	CToggleButton m_btnHookUDP;
	CToggleButton m_btnBlockUDP;
	CToggleButton m_btnBlockIPv6;
	CToggleButton m_btnBlockPing;
	CToggleButton m_btnTimezone;
	CToggleButton m_btnLanguage;
	CToolTipCtrl m_blockPingTip;
	CString m_blockPingTipText;
	CString m_timezoneHint;
	void RefreshTimezoneCheckbox();
	BOOL PreTranslateMessage(MSG* message) override;
	CToggleButton m_btnDNSLocal;
	CToggleButton m_btnDNSRemote;
    CToggleButton m_btnDNSDoh;
    CModernButton m_btnDohPreset;
    CSoftEdit m_editDohUrl, m_editDohBootstrap;
    BOOL ApplyDohSettings(ProxyInfo& proxy);
	CToggleButton m_btnRedirectPrivateDNS;
	CSoftEdit   m_editRedirectDNS;
	CToggleButton m_btnHookChildProcess;
	CSoftEdit   m_editChildFilter;
	CToggleButton m_radioChildFilterExclude;
	CToggleButton m_radioChildFilterInclude;
	CSoftEdit   m_editTargetFilter;
	CToggleButton m_radioTargetFilterBypass;
	CToggleButton m_radioTargetFilterProxy;
	CToggleButton m_radioTabBasic;
	CToggleButton m_radioTabChild;
	CToggleButton m_radioTabTarget;
	CStatic       m_staticWebRtcHint;
	CModernButton m_btnRecommendOptions;
	afx_msg void OnApplyRecommendedOptions();
	CStatusLabel m_staticTestProxy;
	afx_msg void OnEnChangeEditAddr();
	afx_msg void OnProfileFieldChanged();
    afx_msg void OnProtocolChanged();
	afx_msg void OnDnsSettingsChanged();
    afx_msg void OnDohPreset();
	afx_msg void OnCbnEditchangeComboCfgs();
	afx_msg void OnCfgoptLoad();
	afx_msg void OnCfgoptSave();
	afx_msg void OnCfgoptSaveOnly();
	afx_msg void OnCfgoptDelete();
	afx_msg void OnProfileMenu();
	afx_msg void OnImportAllConfig();
 void ImportConfigFile(const CString& path);
	BOOL CanImportAllConfig();
	afx_msg void OnCopyProfile();
	afx_msg void OnPasteProfile();
	void UILoadCfg(CfgProxyItem *item);
	BOOL SelectSavedProfile(CfgProxyItem& item);
	void RememberUnifiedProxy();
	void UIGetCfg(CfgProxyItem *item);
	afx_msg void OnCbnSelchangeComboCfgs();
	afx_msg void OnCbnDropdownComboCfgs();
	afx_msg void OnBnClickedHookChildProcess();
	afx_msg void OnTimezoneClicked();
	afx_msg void OnLanguageClicked();
	void UpdateChildFilterEnable();
	void UpdateDnsRedirectEnable();
	BOOL ValidateDnsRedirectSettings(BOOL showError);
	void PublishChildFilterSnapshot();
	void PublishTargetFilterSnapshot();
	void PublishProfileSnapshots();
	afx_msg void OnBnClickedTabBasic();
	afx_msg void OnBnClickedTabChild();
	afx_msg void OnBnClickedTabTarget();
	void ShowTab(int nTab);
	void UpdateProxyTestStatus();
	void UpdateProxyStateUi();
	void UpdateTransportEnable();
	BOOL BuildTimezonePayload(ProxyTimezonePayload& payload) const;
	void ResetAutoLanguageRouteLocked(bool changing = false);
};
