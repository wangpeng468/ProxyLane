// Page1.cpp : 实现文件
//

#include "stdafx.h"
#include "ExperienceDialog.h"
#include "AppProxyBinding.h"
#include "ConfigStorage.h"
#include "SshProfile.h"
#include "ProxyLane.h"
#include "Page1.h"
#include "ProxyLaneDlg.h"
#include "TunConflictPolicy.h"
#include "../ProxyLaneHook/DohPolicy.h"
#include "ProxyTestResultDialog.h"
#include "ProxyTestError.h"
#include "ChainProgressPresentation.h"
#include "MainTab.h"
#include "Page2.h"
#include "Page3.h"
#include "Page4.h"
#include "IniFile.h"
#include "ProfileIniSection.h"
#include "Base64.h"
#include "Localization.h"
#include "..\ProxyLaneHook\DnsRedirectPolicy.h"
#include "..\ProxyLaneHook\ProxyTransportPolicy.h"
#include "vmess\CoreCrypto.h"
#include "vmess\VmessLogDialog.h"
#include "vmess\VmessUiHelpers.h"
#include "ProxyBadgeGeometry.h"
#include "ProcessActions.h"
#include "ProxyOptionPreset.h"
#include <vector>
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")

static_assert(IDC_RADIO_DNSDOH > CSshAuthControls::ImportId ||
    IDC_STATIC_DOH_BOOTSTRAP < CSshAuthControls::LabelId,
    "DoH and dynamically created SSH controls share the settings dialog; IDs must not overlap");

CIniFile g_ini;

// 子进程注入过滤运行时快照（启动代理或“保存并应用”时由 UI 提交）
struct ChildInjectFilterSnapshot
{
	BOOL bEnabled;                       // 等同于 bHookChildProcess
	int  nMode;                          // CHILDFILTER_MODE_*
	std::vector<CString> patterns;       // 通配符行
};
ChildInjectFilterSnapshot g_ChildInjectFilter = { FALSE, CHILDFILTER_MODE_INCLUDE };

// 目标地址过滤运行时快照（每次新连接在 GetProxyInfo 中匹配）
struct TargetInjectFilterSnapshot
{
	int  nMode;                          // TARGETFILTER_MODE_*
	std::vector<CString> patterns;       // 通配符行（host:port 或 ip:port）
};
TargetInjectFilterSnapshot g_TargetInjectFilter = { TARGETFILTER_MODE_BYPASS };
CCriticalSection g_childFilterLock;


// 把多行规则文本拆为 patterns 数组（trim、跳空行、跳 '#' 注释）
static void SplitFilterPatterns(const CString& multi, std::vector<CString>& out)
{
	out.clear();
	int start = 0;
	int len = multi.GetLength();
	for (int i = 0; i <= len; i++)
	{
		TCHAR c = (i < len) ? multi[i] : _T('\n');
		if (c == _T('\r') || c == _T('\n') || i == len)
		{
			if (i > start)
			{
				CString line = multi.Mid(start, i - start);
				line.TrimLeft();
				line.TrimRight();
				if (!line.IsEmpty() && line[0] != _T('#'))
					out.push_back(line);
			}
			if (c == _T('\r') && i + 1 < len && multi[i + 1] == _T('\n'))
				i++;
			start = i + 1;
		}
	}
}

// CPage1 对话框

IMPLEMENT_DYNAMIC(CPage1, CModernDialog)

CPage1::CPage1(CWnd* pParent /*=NULL*/)
	: CModernDialog(CPage1::IDD, pParent)
	, m_runtimeSettingsValid(FALSE)
	, m_timezoneMode(TIMEZONE_MODE_OFF)
	, m_runtimeDirty(FALSE)
	, m_profileDirty(FALSE)
	, m_loadingProfile(TRUE)
	, m_profileStore(g_ini)
	, m_activeTab(0)
	, m_scrollY(0)
	, m_inLayout(FALSE)
{
	m_pTestProxy = 0;
	m_pProxyTester = 0;
	m_bIsTesting = FALSE;
	m_proxyTestPhase = PROXY_TEST_NONE;
	m_testIpv6Result = IPV6_TEST_NOT_RUN;
	m_testUdpRequested = FALSE;
	m_testTcpPassed = FALSE;
    m_testDohQuerying = false;
	m_testUdpPassed = FALSE;
	m_testUdpError = 0;
	m_ProxyInfo.reserved = 0;
	memset(&m_runtimeSettings, 0, sizeof(m_runtimeSettings));
	memset(&m_runtimeTimezone, 0, sizeof(m_runtimeTimezone));
}

CPage1::~CPage1()
{
	if (m_pProxyTester)
	{
		m_pProxyTester->Release();
		m_pProxyTester = NULL;
	}
	if (m_pTestProxy)
	{
		ReleaseGlobalProxyInstance();
		m_pTestProxy = NULL;
	}
}

void CPage1::DoDataExchange(CDataExchange* pDX)
{
	CDialog::DoDataExchange(pDX);
	DDX_Control(pDX, IDOK, m_OK);
	DDX_Control(pDX, IDCANCEL, m_Cancel);

	DDX_Control(pDX, IDC_CB_PROXYTYPE, m_cbProxyType);
	DDX_Control(pDX, IDC_EDIT_ADDR, m_edit_HostName);
	DDX_Control(pDX, IDC_EDIT_PORT, m_edit_Port);
	DDX_Control(pDX, IDC_EDIT_USER, m_edit_User);
	DDX_Control(pDX, IDC_EDIT_PASS, m_edit_Pass);
	DDX_Control(pDX, IDC_COMBO_TRANSPORT, m_cbTransport);
	DDX_Control(pDX, IDC_EDIT_TRANSPORT_PSK, m_editTransportPsk);
	DDX_Control(pDX, IDC_TestProxy, m_btnTest);
	DDX_Control(pDX, IDC_CHECK_HOOKTCP, m_btnHookTCP);
	DDX_Control(pDX, IDC_CHECK_HOOK_UDP, m_btnHookUDP);
	DDX_Control(pDX, IDC_CHECK_BLOCKUDP, m_btnBlockUDP);
	DDX_Control(pDX, IDC_CHECK_BLOCK_IPV6, m_btnBlockIPv6);
	DDX_Control(pDX, IDC_CHECK_BLOCK_PING, m_btnBlockPing);
	DDX_Control(pDX, IDC_RADIO_DNSLOCAL, m_btnDNSLocal);
	DDX_Control(pDX, IDC_RADIO_DNSREMOTE, m_btnDNSRemote);
    DDX_Control(pDX, IDC_RADIO_DNSDOH, m_btnDNSDoh);
    DDX_Control(pDX, IDC_STATIC_DOH_URL, m_btnDohPreset);
    DDX_Control(pDX, IDC_EDIT_DOH_URL, m_editDohUrl);
    DDX_Control(pDX, IDC_EDIT_DOH_BOOTSTRAP, m_editDohBootstrap);
	DDX_Control(pDX, IDC_CHECK_REDIRECT_PRIVATE_DNS, m_btnRedirectPrivateDNS);
	DDX_Control(pDX, IDC_EDIT_REDIRECT_DNS, m_editRedirectDNS);
	DDX_Control(pDX, IDC_CHECK_HOOKCHILDPROCESS, m_btnHookChildProcess);
	DDX_Control(pDX, IDC_EDIT_CHILDFILTER, m_editChildFilter);
	DDX_Control(pDX, IDC_RADIO_CHILDFILTER_EXCLUDE, m_radioChildFilterExclude);
	DDX_Control(pDX, IDC_RADIO_CHILDFILTER_INCLUDE, m_radioChildFilterInclude);
	DDX_Control(pDX, IDC_EDIT_TARGETFILTER, m_editTargetFilter);
	DDX_Control(pDX, IDC_RADIO_TARGETFILTER_BYPASS, m_radioTargetFilterBypass);
	DDX_Control(pDX, IDC_RADIO_TARGETFILTER_PROXY, m_radioTargetFilterProxy);
	DDX_Control(pDX, IDC_RADIO_TAB_BASIC, m_radioTabBasic);
	DDX_Control(pDX, IDC_RADIO_TAB_CHILD, m_radioTabChild);
	DDX_Control(pDX, IDC_RADIO_TAB_TARGET, m_radioTabTarget);
	DDX_Control(pDX, IDC_STATIC_TestProxy, m_staticTestProxy);
	DDX_Control(pDX, IDC_COMBO_CFGS, m_cfgls);
	DDX_Control(pDX, IDC_BUTTON_SAVE_PROFILE, m_btnSaveProfile);
	DDX_Control(pDX, IDC_BUTTON_SAVE_PROFILE_ONLY, m_btnSaveProfileOnly);
	DDX_Control(pDX, IDC_BUTTON_PROFILE_MENU, m_btnProfileMenu);
	DDX_Control(pDX, IDC_STATIC_PROXY_GROUP, m_cardProxy);
	DDX_Control(pDX, IDC_STATIC_GROUP_OTHER, m_cardOptions);
	DDX_Control(pDX, IDC_STATIC_CHILDFILTER_GROUP, m_cardChildFilter);
	DDX_Control(pDX, IDC_STATIC_TARGETFILTER_GROUP, m_cardTargetFilter);
}


BEGIN_MESSAGE_MAP(CPage1, CModernDialog)
 ON_COMMAND(0x2401, &CPage1::OnNewProfile)
 ON_BN_CLICKED(0x2402, &CPage1::OnToggleAdvanced)
	ON_COMMAND(0x240B, &CPage1::OnNewChainProfile)
	ON_BN_CLICKED(0x2406, &CPage1::OnChainAdd)

	ON_WM_SIZE()
	ON_WM_VSCROLL()
	ON_WM_MOUSEWHEEL()
	ON_BN_CLICKED(IDOK, &CPage1::OnBnClickedOk)
	ON_BN_CLICKED(IDCANCEL, &CPage1::OnBnClickedCancel)
	ON_WM_DESTROY()
	ON_BN_CLICKED(IDC_TestProxy, &CPage1::OnBnClickedTestproxy)
	ON_BN_CLICKED(IDC_BUTTON_SAVE_PROFILE, &CPage1::OnCfgoptSave)
	ON_BN_CLICKED(IDC_BUTTON_SAVE_PROFILE_ONLY, &CPage1::OnCfgoptSaveOnly)
	ON_BN_CLICKED(IDC_BUTTON_PROFILE_MENU, &CPage1::OnProfileMenu)
	ON_MESSAGE(WM_APP + 325, &CPage1::OnManagedChainTestResult)
	ON_CBN_DROPDOWN(0x24B0, &CPage1::OnScopeDropdown)
	ON_CBN_SELCHANGE(0x24B0, &CPage1::OnScopeSelected)
	ON_CBN_EDITCHANGE(0x24B0, &CPage1::OnScopeNameEdited)
	ON_BN_CLICKED(0x24B1, &CPage1::OnManageChainGroups)
	ON_BN_CLICKED(0x24B2, &CPage1::OnNewChainProfile)
	ON_BN_CLICKED(0x24B3, &CPage1::OnRenameProfile)
	ON_BN_CLICKED(0x24B4, &CPage1::OnCfgoptDelete)
	ON_BN_CLICKED(0x24B6, &CPage1::OnReplaceChainExit)
	ON_COMMAND(IDC_BUTTON_IMPORT_CONFIG, &CPage1::OnImportAllConfig)
	ON_COMMAND(IDC_BUTTON_COPY_PROFILE, &CPage1::OnCopyProfile)
	ON_COMMAND(IDC_BUTTON_PASTE_PROFILE, &CPage1::OnPasteProfile)
	ON_COMMAND(RenameCustomGroupId, &CPage1::OnRenameCustomGroup)
	ON_EN_CHANGE(IDC_EDIT_ADDR, &CPage1::OnEnChangeEditAddr)
	ON_EN_CHANGE(IDC_EDIT_PORT, &CPage1::OnProfileFieldChanged)
	ON_EN_CHANGE(IDC_EDIT_USER, &CPage1::OnProfileFieldChanged)
	ON_EN_CHANGE(IDC_EDIT_PASS, &CPage1::OnProfileFieldChanged)
	ON_EN_CHANGE(IDC_EDIT_TRANSPORT_PSK, &CPage1::OnProfileFieldChanged)
    ON_CBN_SELCHANGE(CSshAuthControls::AuthId, &CPage1::OnSshAuthChanged)
    ON_BN_CLICKED(CSshAuthControls::ImportId, &CPage1::OnImportSshKey)
	ON_BN_CLICKED(CVmessControls::ImportUriId, &CPage1::OnVmessImportUri)
	ON_BN_CLICKED(CVmessControls::ViewLogId, &CPage1::OnVmessViewLog)
	ON_BN_CLICKED(CVmessControls::StopCoreId, &CPage1::OnVmessStopCore)
	ON_EN_CHANGE(CVmessControls::UuidEditId, &CPage1::OnVmessFieldChanged)
	ON_CBN_SELCHANGE(CVmessControls::SecurityComboId, &CPage1::OnVmessFieldChanged)
	ON_CBN_SELCHANGE(CVmessControls::NetworkComboId, &CPage1::OnVmessLayoutChanged)
	ON_BN_CLICKED(CVmessControls::TlsCheckId, &CPage1::OnVmessLayoutChanged)
	ON_BN_CLICKED(CVmessControls::DisableQuicCheckId, &CPage1::OnVmessFieldChanged)
	ON_EN_CHANGE(CVmessControls::HostEditId, &CPage1::OnVmessFieldChanged)
	ON_EN_CHANGE(CVmessControls::PathEditId, &CPage1::OnVmessFieldChanged)
	ON_EN_CHANGE(CVmessControls::SniEditId, &CPage1::OnVmessFieldChanged)
	ON_EN_CHANGE(CVmessControls::AlpnEditId, &CPage1::OnVmessFieldChanged)
	ON_CBN_SELCHANGE(CVmessControls::FpComboId, &CPage1::OnVmessFieldChanged)
	ON_CBN_EDITCHANGE(CVmessControls::FpComboId, &CPage1::OnVmessFieldChanged)
	ON_BN_CLICKED(CSubscriptionControls::RefreshBtnId, &CPage1::OnSubRefreshClicked)
	ON_CBN_SELCHANGE(CSubscriptionControls::NodeComboId, &CPage1::OnSubNodeChanged)
	ON_EN_CHANGE(CSubscriptionControls::UrlEditId, &CPage1::OnSubUrlChanged)
	ON_MESSAGE(VmessCoreStateMessage, &CPage1::OnVmessCoreStateChanged)
	ON_EN_CHANGE(IDC_EDIT_CHILDFILTER, &CPage1::OnProfileFieldChanged)
	ON_EN_CHANGE(IDC_EDIT_TARGETFILTER, &CPage1::OnProfileFieldChanged)
	ON_CBN_SELCHANGE(IDC_CB_PROXYTYPE, &CPage1::OnProtocolChanged)
	ON_CBN_SELCHANGE(IDC_COMBO_TRANSPORT, &CPage1::OnProfileFieldChanged)
	ON_CBN_EDITCHANGE(IDC_COMBO_CFGS, &CPage1::OnCbnEditchangeComboCfgs)
	ON_BN_CLICKED(IDC_CHECK_HOOKTCP, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_CHECK_HOOK_UDP, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_CHECK_BLOCKUDP, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_CHECK_BLOCK_IPV6, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_CHECK_BLOCK_PING, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(0x2472, &CPage1::OnTimezoneClicked)
	ON_BN_CLICKED(0x2478, &CPage1::OnLanguageClicked)
	ON_BN_CLICKED(IDC_RADIO_DNSLOCAL, &CPage1::OnDnsSettingsChanged)
	ON_BN_CLICKED(IDC_RADIO_DNSREMOTE, &CPage1::OnDnsSettingsChanged)
    ON_BN_CLICKED(IDC_RADIO_DNSDOH, &CPage1::OnDnsSettingsChanged)
    ON_BN_CLICKED(IDC_STATIC_DOH_URL, &CPage1::OnDohPreset)
    ON_EN_CHANGE(IDC_EDIT_DOH_URL, &CPage1::OnProfileFieldChanged)
    ON_EN_CHANGE(IDC_EDIT_DOH_BOOTSTRAP, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_CHECK_REDIRECT_PRIVATE_DNS, &CPage1::OnDnsSettingsChanged)
	ON_EN_CHANGE(IDC_EDIT_REDIRECT_DNS, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_RADIO_CHILDFILTER_EXCLUDE, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_RADIO_CHILDFILTER_INCLUDE, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_RADIO_TARGETFILTER_BYPASS, &CPage1::OnProfileFieldChanged)
	ON_BN_CLICKED(IDC_RADIO_TARGETFILTER_PROXY, &CPage1::OnProfileFieldChanged)
	ON_COMMAND(IDC_BUTTON_DELETE_PROFILE, &CPage1::OnCfgoptDelete)
	ON_COMMAND(0x2436, &CPage1::OnRenameProfile)
	ON_COMMAND(CPage1::CopyChainCommandId, &CPage1::OnCopyChain)
	ON_CBN_SELCHANGE(IDC_COMBO_CFGS, &CPage1::OnCbnSelchangeComboCfgs)
	ON_CBN_DROPDOWN(IDC_COMBO_CFGS, &CPage1::OnCbnDropdownComboCfgs)
	ON_BN_CLICKED(IDC_CHECK_HOOKCHILDPROCESS, &CPage1::OnBnClickedHookChildProcess)
	ON_BN_CLICKED(IDC_RADIO_TAB_BASIC, &CPage1::OnBnClickedTabBasic)
	ON_BN_CLICKED(IDC_RADIO_TAB_CHILD, &CPage1::OnBnClickedTabChild)
	ON_BN_CLICKED(IDC_RADIO_TAB_TARGET, &CPage1::OnBnClickedTabTarget)
	ON_BN_CLICKED(0x2471, &CPage1::OnApplyRecommendedOptions)
	ON_MESSAGE(WM_RECENT_APPLICATIONS_CHANGED, &CPage1::OnRecentApplicationsChanged)
	ON_MESSAGE(ProxyTestCompletedMessage, &CPage1::OnProxyTestCompleted)
	ON_WM_TIMER()
	ON_MESSAGE(TunConflict::RouteChanged, &CPage1::OnTunRouteChanged)
	ON_MESSAGE(WM_APP + 318, &CPage1::OnTunRecovered)
END_MESSAGE_MAP()

BOOL CPage1::PreTranslateMessage(MSG* message)
{
	if (m_blockPingTip.GetSafeHwnd()) m_blockPingTip.RelayEvent(message);
	return CModernDialog::PreTranslateMessage(message);
}

BOOL CPage1::OnInitDialog()
{
	CModernDialog::OnInitDialog();
	if (m_blockPingTip.Create(this, TTS_ALWAYSTIP | TTS_NOPREFIX))
	{
		m_blockPingTipText = Localization::Get(L"page1.block_ping_hint");
		m_blockPingTip.SetMaxTipWidth(UiTheme::ScaleForWindow(m_hWnd, 420));
		m_blockPingTip.AddTool(&m_btnBlockPing, m_blockPingTipText);
	}

    m_btnDohPreset.SetVisualStyle(CModernButton::STYLE_GHOST);
    m_btnDohPreset.SetBackdropColor(RGB(255, 255, 255));
    m_editDohUrl.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)L"https://dns.google/dns-query");
    m_editDohBootstrap.SendMessage(EM_SETCUEBANNER, TRUE,
        (LPARAM)(LPCWSTR)Localization::Get(L"page1.doh_bootstrap"));

 m_btnAdvanced.Create(L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x2402);
 m_btnAdvanced.SetFont(&m_uiFont);
 m_btnAdvanced.SetWindowPos(&m_edit_Port, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
 m_btnAdvanced.SetBackdropColor(UiTheme::PageBackground());
 m_btnAdvanced.SetVisualStyle(CModernButton::STYLE_GHOST);
 UpdateAdvancedCaption();

	// The chain editor, created hidden; layout shows it for chain profiles.
	// Tab order follows the optional-section toggle.
	{
		CWnd* after = &m_btnAdvanced;
		auto order = [&after](CWnd& control) {
			control.SetWindowPos(after, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
			after = &control;
		};
		m_configScope.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL |
			CBS_DROPDOWN | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS, CRect(), this, 0x24B0);
		m_configScope.SetFont(&m_uiFont);
		COMBOBOXINFO scopeInfo = {sizeof(scopeInfo)};
		if (::GetComboBoxInfo(m_configScope, &scopeInfo)) ::SendMessage(scopeInfo.hwndItem, EM_SETREADONLY, TRUE, 0);
		order(m_configScope);
		m_chainConfigLabel.Create(Localization::Get(L"experience.chain"), WS_CHILD | SS_CENTERIMAGE | SS_NOPREFIX,
			CRect(), this, 0x24B5);
		m_chainConfigLabel.SetFont(&m_uiFont);
		CModernButton* tools[] = {&m_manageChainGroups, &m_newChain, &m_renameChain, &m_deleteChain};
		LPCTSTR labels[] = {L"experience.manage", L"experience.new_chain", L"experience.rename", L"experience.delete"};
		for (int i = 0; i < _countof(tools); ++i)
		{
			tools[i]->Create(Localization::Get(labels[i]), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x24B1 + i);
			tools[i]->SetFont(&m_uiFont);
			tools[i]->SetVisualStyle(CModernButton::STYLE_SECONDARY);
			tools[i]->SetBackdropColor(UiTheme::Surface());
			order(*tools[i]);
		}
		m_replaceExit.Create(Localization::Get(L"experience.replace_exit"), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
			CRect(), this, 0x24B6);
		m_replaceExit.SetFont(&m_uiFont);
		m_replaceExit.SetVisualStyle(CModernButton::STYLE_SECONDARY);
        m_chainView.Create(this, 0x2405);
        m_chainView.SetFont(&m_uiFont);
        m_chainView.onAction = [this](CChainRouteView::Action action, int from, int to) {
            if (action == CChainRouteView::Selection) UpdateChainButtons();
            else if (action == CChainRouteView::Edit) OnChainEdit();
            else if (action == CChainRouteView::Remove) OnChainRemove();
            else if (action == CChainRouteView::Move) OnChainMove(from, to);
        };
        order(m_chainView);
        m_btnChainAdd.Create(Localization::Get(L"page1.chain_add"), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
            CRect(), this, 0x2406);
        m_btnChainAdd.SetFont(&m_uiFont);
        m_btnChainAdd.SetBackdropColor(UiTheme::PageBackground());
        m_btnChainAdd.SetVisualStyle(CModernButton::STYLE_SECONDARY);
        order(m_btnChainAdd);
	}

	m_OK.SetVisualStyle(CModernButton::STYLE_PRIMARY);
	m_Cancel.SetVisualStyle(CModernButton::STYLE_DANGER);
	m_staticTestProxy.SetInlineStyle(TRUE);
	m_btnTest.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnSaveProfile.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnSaveProfileOnly.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnProfileMenu.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	UpdateProxyStateUi();

	m_cbProxyType.AddString(Localization::Get(L"profile.tag_subscription"));
	m_cbProxyType.AddString(_T("NOPROXY"));
	m_cbProxyType.AddString(_T("SOCKS5"));
	m_cbProxyType.AddString(_T("VMESS"));
	m_cbProxyType.AddString(L"SSH");
	m_cbProxyType.AddString(_T("HTTP"));
	m_cbTransport.AddString(Localization::Get(_T("transport.plain")));
	m_cbTransport.AddString(Localization::Get(_T("transport.gonc_tls_psk")));
	m_cbTransport.SetCurSel(PROXY_TRANSPORT_PLAIN);
    m_sshAuth.Create(this, &m_uiFont);
    m_sshAuth.OrderAfter(&m_edit_Port);
	m_vmessControls.Create(this, &m_uiFont);
	m_vmessControls.OrderAfter(&m_edit_Port);
	m_subscriptionControls.Create(this, &m_uiFont);
	m_subscriptionControls.OrderAfter(&m_cbProxyType);
	m_staticWebRtcHint.Create(Localization::Get(L"page1.webrtc_hint"),
		WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, CRect(), this, 0x2470);
	m_staticWebRtcHint.SetFont(&m_uiFont);
	m_staticWebRtcHint.SetWindowPos(&m_editDohBootstrap, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	m_btnRecommendOptions.Create(Localization::Get(L"page1.apply_recommended"),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x2471);
	m_btnRecommendOptions.SetFont(&m_uiFont);
	m_btnRecommendOptions.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnRecommendOptions.SetBackdropColor(UiTheme::Surface());
	m_btnRecommendOptions.SetWindowPos(&m_staticWebRtcHint, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	m_btnTimezone.Create(Localization::Get(L"page1.timezone_follow"),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), this, 0x2472);
	m_btnTimezone.SetFont(&m_uiFont);
	m_btnLanguage.Create(Localization::Get(L"process_language.enable"),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), this, 0x2478);
	m_btnLanguage.SetFont(&m_uiFont);
	if (m_blockPingTip.GetSafeHwnd())
	{
		m_timezoneHint = Localization::Get(L"timezone.new_process_hint");
		m_blockPingTip.AddTool(&m_btnTimezone, m_timezoneHint);
	}
	m_btnTimezone.SetWindowPos(&m_staticWebRtcHint, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	{
		Vmess::CoreManagerOptions opts;
		opts.coreExePath = Vmess::ResolveDefaultCorePath();
		const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
		if (!cfgDir.IsEmpty())
		{
			const std::wstring configRoot(static_cast<LPCWSTR>(cfgDir));
			opts.runtimeDir = configRoot + L"\\core-runtime";
			opts.sessionStorePath = configRoot + L"\\vmess-session.json";
		}
		m_vmessCore.reset(new Vmess::CoreManager(opts));
		HWND hwnd = m_hWnd;
		m_vmessCore->SetStateCallback([hwnd](const Vmess::CoreStatusSnapshot&) {
			if (hwnd && ::IsWindow(hwnd))
				::PostMessage(hwnd, VmessCoreStateMessage, 0, 0);
		});
		m_vmessControls.SetCoreStatus(m_vmessCore->GetSnapshot());
	}
	UpdateTransportEnable();

	g_ini.SetIniFileName(_T(""));

	list<CfgProxyItem> cfgls;
	CString lastSelectedName;
	m_profileStore.LoadAll(cfgls, lastSelectedName);

	for (list<CfgProxyItem>::iterator it=cfgls.begin(); it!=cfgls.end(); it++)
	{
		CfgProxyItem &item = *it;

		m_cfgls.AddString(item.strName);
	}
	RefreshProfileEntries();

	UILoadCfg(NULL);

	if (!lastSelectedName.IsEmpty())
	{
		int idx = m_cfgls.FindStringExact(-1, lastSelectedName);
		if (idx >= 0)
		{
			m_cfgls.SetCurSel(idx);
			OnCfgoptLoad();
		}
	}

	m_bHookLanIP = g_ini.GetInt(_T("options"), _T("HookLanIP"), 1);
	m_bDisableLLMNR = g_ini.GetInt(_T("options"), _T("DisableLLMNR"), 1);
	m_bDisableMDNS = g_ini.GetInt(_T("options"), _T("DisableMDNS"), 1);

	ShowTab(0);
	LayoutSettingsPage();
	m_loadingProfile = FALSE;
	SetProfileDirty(FALSE);

	// First run: offer a named draft that still has to be saved once.
	if (m_cfgls.GetCount() == 0)
	{
		m_draftProfileName = _T("proxy");
		m_cfgls.SetWindowText(m_draftProfileName);
		SetProfileDirty(TRUE);
	}

	// A freshly created settings file holds only the Test placeholder
	// (127.0.0.1:7890) and Direct. Point the user at the server fields until a
	// profile is saved or enabled; MainTab opens this page while the guide is on.
	if (ConfigStorage::CreatedDefaults() || m_cfgls.GetCount() == 0)
	{
		m_firstRunGuide = TRUE;
		UpdateTransportEnable();
		LayoutSettingsPage();
	}

	return TRUE;
}

void CPage1::OnSize(UINT nType, int cx, int cy)
{
	CModernDialog::OnSize(nType, cx, cy);
	LayoutSettingsPage();
}

LRESULT CPage1::OnRecentApplicationsChanged(WPARAM, LPARAM)
{
	// The applications page owns the recent-app view; this page only keeps the
	// shared cache warm for the profile that is about to run.
	PreloadRecentApplications();
	return 0;
}

void CPage1::PreloadRecentApplications()
{
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	RecentApplications::Preload(running ? g_MainTab->GetRunningProfileName() : GetCurrentProfileName(),
		RecentApplications::DefaultPath(), running ? g_MainTab->GetRunningRecentProfileId() : CString());
}

void CPage1::OnTimer(UINT_PTR timer)
{
	if (timer == TunConflict::DebounceTimer)
	{
		KillTimer(timer);
		CheckRunningTun();
		return;
	}
	if (timer == 0x311) { KillTimer(0x311); PreloadRecentApplications(); }
	if (timer == 0x312) { UpdateChainProgress(); return; }
	if (timer == 0x313)
	{
		if (auto result = m_subRefreshQuery.Take())
		{
			KillTimer(0x313);
			HandleSubscriptionRefreshComplete(result->value);
		}
		else if (!m_subRefreshQuery.HasPendingResult())
		{
			KillTimer(0x313);
		}
		return;
	}
	CModernDialog::OnTimer(timer);
}

void CPage1::UpdateWorkflowCard()
{
	// Only the "apps need attention" marker of the navigation remains.
	if (g_MainTab)
		g_MainTab->SetPageAttention(CMainTab::PAGE_APPLICATIONS, IsProxyRunning());
}

void CPage1::LayoutSettingsPage()
{
	if (!GetSafeHwnd() || !m_cfgls.GetSafeHwnd() || !m_OK.GetSafeHwnd() || !m_btnAdvanced.GetSafeHwnd() || m_inLayout)
		return;
	CRect client;
	GetClientRect(&client);
	if (client.Width() <= 0 || client.Height() <= 0)
		return;
	m_inLayout = TRUE;
    m_sshAuth.Show(false);
	m_vmessControls.HideAll();
	m_subscriptionControls.HideAll();
	// WM_SETREDRAW TRUE also sets WS_VISIBLE, so only use it on a page that is shown.
	const BOOL freezeRedraw = IsWindowVisible();
	if (freezeRedraw) SetRedraw(FALSE);
	const int scroll = m_scrollY;

	auto S = [this](int value) { return UiTheme::ScaleForWindow(m_hWnd, value); };
	auto place = [this](UINT id, int x, int y, int width, int height)
	{
		CWnd* control = GetDlgItem(id);
		// Positions are in content coordinates; the page may be scrolled.
		if (control && control->GetSafeHwnd())
			control->SetWindowPos(NULL, x, y - m_scrollY, max(0, width), max(0, height), SWP_NOZORDER | SWP_NOACTIVATE);
	};
	auto textWidth = [this](UINT id) -> int
	{
		CWnd* control = GetDlgItem(id);
		if (!control || !control->GetSafeHwnd()) return 0;
		CString text;
		control->GetWindowText(text);
		CClientDC dc(control);
		CFont* font = control->GetFont();
		CFont* oldFont = font ? dc.SelectObject(font) : NULL;
		const int width = dc.GetTextExtent(text).cx;
		if (oldFont) dc.SelectObject(oldFont);
		return width;
	};

	const int margin = S(8);
	const int gap = S(8);
	const int gapX = S(12);
	const int pad = S(16);
	const int fieldH = S(26);
	const int labelH = S(18);
	const int rowStep = labelH + S(2) + fieldH + S(8);
	const int contentW = min(client.Width() - margin * 2, S(780));
	const int x0 = margin;
	const int innerX = x0 + pad;
	const int innerW = contentW - pad * 2;
	int y = S(64);

	// Selected combo fields should line up with the edit controls.
	m_cfgls.SetItemHeight(-1, fieldH - S(6));
	m_cfgls.SetItemHeight(0, S(40));
	m_configScope.SetItemHeight(-1, fieldH - S(6));
	m_configScope.SetItemHeight(0, S(40));
	m_cbProxyType.SetItemHeight(-1, fieldH - S(6));
	m_cbTransport.SetItemHeight(-1, fieldH - S(6));

	// Profile row. With enough width it shares the title row to save height.
	{
		const int saveW = max(S(84), textWidth(IDC_BUTTON_SAVE_PROFILE) + S(24));
		const int menuW = max(S(92), textWidth(IDC_BUTTON_PROFILE_MENU) + S(30));
		const int labelW = textWidth(IDC_STATIC_CONFIG_LABEL) + S(6);
		const int menuX = x0 + contentW - menuW;
		const int saveX = menuX - gap - saveW;
		const bool showSaveOnly = (m_btnSaveProfileOnly.GetStyle() & WS_VISIBLE) != 0;
		const int saveOnlyW = max(S(68), textWidth(IDC_BUTTON_SAVE_PROFILE_ONLY) + S(24));
		const int saveOnlyX = saveX - gap - saveOnlyW;
		const int buttonX = showSaveOnly ? saveOnlyX : saveX;
		const int manageWidth = textWidth(0x24B1) + S(28);
		const int manageX = x0 + contentW - manageWidth;
		CRect titleRect(0, 0, 0, 0);
		if (CWnd* title = GetDlgItem(IDC_STATIC_PAGE_TITLE))
		{
			title->GetWindowRect(&titleRect);
			ScreenToClient(&titleRect);
		}
		const int firstInlineX = titleRect.left + textWidth(IDC_STATIC_PAGE_TITLE) + S(16);
		const int inlineFieldsWidth = labelW + S(8) + S(205) + gap;
		const int inlineLeft = max(firstInlineX, min(x0 + S(228), buttonX - inlineFieldsWidth));
		// Decide on the width without the scroll bar, otherwise showing the bar
		// can push this row down, which in turn keeps the bar visible.
		const int barWidth = (GetStyle() & WS_VSCROLL) ? ::GetSystemMetrics(SM_CXVSCROLL) : 0;
		const BOOL inlineProfile = firstInlineX + inlineFieldsWidth <= buttonX + barWidth;
		const int rowY = inlineProfile ? S(10) : y;
		const int manageY = rowY + fieldH + S(4);
		if (!titleRect.IsRectEmpty())
		{
			const int titleRight = inlineProfile ? inlineLeft - gap : x0 + contentW;
			place(IDC_STATIC_PAGE_TITLE, titleRect.left, S(4), max(0, titleRight - titleRect.left), S(36));
			if (CWnd* subtitle = GetDlgItem(IDC_STATIC_PAGE_SUBTITLE))
			{
				CRect subtitleRect;
				subtitle->GetWindowRect(&subtitleRect);
				ScreenToClient(&subtitleRect);
				const int subtitleRight = inlineProfile ? manageX - gap : x0 + contentW;
				place(IDC_STATIC_PAGE_SUBTITLE, subtitleRect.left, S(38), subtitleRight - subtitleRect.left, S(18));
			}
		}
		const int left = inlineProfile ? inlineLeft : x0 + S(2);
		place(IDC_STATIC_CONFIG_LABEL, left, rowY + (fieldH - labelH) / 2, labelW, labelH);
		const int comboX = left + labelW + S(8);
		const int comboWidth = buttonX - gap - comboX;
		place(0x24B0, comboX, rowY, comboWidth, S(260));
		place(0x24B1, manageX, manageY, manageWidth, fieldH);
		m_manageChainGroups.ShowWindow(SW_SHOWNA);
		m_configScope.SetDroppedWidth(max(comboWidth, S(360)));
		// Rows carry a detail line; give the list room for addresses.
		m_cfgls.SetDroppedWidth(max(buttonX - gap - comboX, S(360)));
		if (showSaveOnly)
			place(IDC_BUTTON_SAVE_PROFILE_ONLY, saveOnlyX, rowY, saveOnlyW, fieldH);
		place(IDC_BUTTON_SAVE_PROFILE, saveX, rowY, saveW, fieldH);
		place(IDC_BUTTON_PROFILE_MENU, menuX, rowY, menuW, fieldH);
		y = manageY + fieldH + gap;
	}
	m_cfgls.ShowWindow(m_chainMode ? SW_SHOWNA : SW_HIDE);

	// Proxy server card.
	const int serverTop = y;
	{
		int row = serverTop + S(34);
		if (CWnd* hint = GetDlgItem(IDC_STATIC_UPSTREAM_HINT))
		{
			CString text;
			hint->GetWindowText(text);
			hint->ShowWindow(text.IsEmpty() ? SW_HIDE : SW_SHOWNA);
			if (!text.IsEmpty())
			{
				CClientDC dc(hint);
				CFont* font = hint->GetFont();
				CFont* oldFont = font ? dc.SelectObject(font) : NULL;
				CRect bounds(0, 0, max(1, innerW), 0);
				dc.DrawText(text, bounds, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT);
				if (oldFont) dc.SelectObject(oldFont);
				const int hintHeight = max(labelH, bounds.Height());
				place(IDC_STATIC_UPSTREAM_HINT, innerX, row, innerW, hintHeight);
				row += hintHeight + S(12);
			}
		}
		const UINT serverIds[] = { IDC_STATIC_TYPE_LABEL, IDC_CB_PROXYTYPE, IDC_STATIC_HOST_LABEL,
			IDC_EDIT_ADDR, IDC_STATIC_PORT_LABEL, IDC_EDIT_PORT, 0x2402 };
		const UINT chainIds[] = { 0x2405, 0x2406, 0x24B2, 0x24B3, 0x24B4, 0x24B5, 0x24B6 };
		for (int i = 0; i < _countof(serverIds); ++i)
			if (CWnd* control = GetDlgItem(serverIds[i]))
				control->ShowWindow(m_chainMode ? SW_HIDE : SW_SHOW);
		for (int i = 0; i < _countof(chainIds); ++i)
			if (CWnd* control = GetDlgItem(chainIds[i]))
				control->ShowWindow(m_chainMode ? SW_SHOW : SW_HIDE);
		if (m_chainMode)
		{
			const UINT optionalIds[] = { IDC_STATIC_USER_LABEL, IDC_EDIT_USER, IDC_STATIC_PASSWORD_LABEL, IDC_EDIT_PASS,
				IDC_STATIC_TRANSPORT_LABEL, IDC_COMBO_TRANSPORT, IDC_STATIC_PSK_LABEL, IDC_EDIT_TRANSPORT_PSK };
			for (int i = 0; i < _countof(optionalIds); ++i)
				if (CWnd* control = GetDlgItem(optionalIds[i]))
					control->ShowWindow(SW_HIDE);
			const int listH = m_chainView.PreferredHeight();
			const int chainLabelW = textWidth(0x24B5) + gap;
			const int newW = max(S(105), textWidth(0x24B2) + S(12));
			const int renameW = max(S(72), textWidth(0x24B3) + S(12));
			const int deleteW = max(S(62), textWidth(0x24B4) + S(12));
			const int commandsW = newW + renameW + deleteW + 2 * gap;
			const bool wrapCommands = innerW < chainLabelW + S(125) + commandsW + gap;
			const int pickerW = min(S(250), innerW - chainLabelW - (wrapCommands ? 0 : commandsW + gap));
			place(0x24B5, innerX, row, chainLabelW, fieldH);
			place(IDC_COMBO_CFGS, innerX + chainLabelW, row, pickerW, S(240));
			if (wrapCommands) row += fieldH + gap;
			const int actionsX = wrapCommands ? innerX : innerX + chainLabelW + pickerW + gap;
			place(0x24B2, actionsX, row, newW, fieldH);
			place(0x24B3, actionsX + newW + gap, row, renameW, fieldH);
			place(0x24B4, actionsX + newW + renameW + 2 * gap, row, deleteW, fieldH);
			row += fieldH + S(8);
            place(0x2405, innerX, row, innerW, listH);
            row += listH + S(4);
			const int addW = max(S(90), textWidth(0x2406) + S(24));
			place(0x2406, innerX, row, addW, fieldH);
			place(0x24B6, innerX + addW + gap, row, max(S(118), textWidth(0x24B6) + S(18)), fieldH);
			row += fieldH + S(6);
		}
		const int typeW = S(104), portW = S(64), endpointGap = S(8);
		const int advancedW = textWidth(0x2402) + S(16);
		const int minHostW = max(S(112), textWidth(IDC_STATIC_HOST_LABEL) + S(8));
		const bool inlineAdvanced = innerW >= typeW + minHostW + portW + advancedW + endpointGap * 3;
		// Reserve room for the optional toggle before growing the address field.
		// Cap its width in both layouts so wrapping never creates an oversized edit.
		const int hostW = min(S(220), inlineAdvanced
			? innerW - typeW - portW - advancedW - endpointGap * 3
			: innerW - typeW - endpointGap);
		if (!m_chainMode)
		{
		const bool vmessSelected = IsVmessSelected() != FALSE;
		const bool subSelected = IsSubscriptionSelected() != FALSE;
		place(IDC_STATIC_TYPE_LABEL, innerX, row, typeW, labelH);
		place(IDC_CB_PROXYTYPE, innerX, row + labelH + S(2), typeW, S(260));
		if (subSelected)
		{
			const UINT hideServerIds[] = { IDC_STATIC_HOST_LABEL, IDC_EDIT_ADDR, IDC_STATIC_PORT_LABEL, IDC_EDIT_PORT, 0x2402 };
			for (int i = 0; i < _countof(hideServerIds); ++i)
				if (CWnd* control = GetDlgItem(hideServerIds[i]))
					control->ShowWindow(SW_HIDE);
			const UINT advancedIds[] = { IDC_STATIC_USER_LABEL, IDC_EDIT_USER, IDC_STATIC_PASSWORD_LABEL, IDC_EDIT_PASS,
				IDC_STATIC_TRANSPORT_LABEL, IDC_COMBO_TRANSPORT, IDC_STATIC_PSK_LABEL, IDC_EDIT_TRANSPORT_PSK };
			for (int i = 0; i < _countof(advancedIds); ++i)
				if (CWnd* control = GetDlgItem(advancedIds[i]))
					control->ShowWindow(SW_HIDE);
			row = m_subscriptionControls.Layout(innerX, row, m_scrollY, innerW, typeW + endpointGap, gapX, labelH, fieldH);
			row = m_vmessControls.Layout(false, true, innerX, row, m_scrollY, innerW, gapX, labelH, fieldH);
		}
		else
		{
		place(IDC_STATIC_HOST_LABEL, innerX + typeW + endpointGap, row, hostW, labelH);
		place(IDC_EDIT_ADDR, innerX + typeW + endpointGap, row + labelH + S(2), hostW, fieldH);
		// Keep the optional-section toggle beside the port, including at narrow
		// widths where the pair moves together to the next row.
		if (!inlineAdvanced) row += rowStep;
		const int portX = inlineAdvanced ? innerX + typeW + hostW + endpointGap * 2 : innerX;
		place(IDC_STATIC_PORT_LABEL, portX, row, portW, labelH);
		place(IDC_EDIT_PORT, portX, row + labelH + S(2), portW, fieldH);
		place(0x2402, portX + portW + endpointGap, row + labelH + S(2), advancedW, fieldH);

		// Combined optional section follows lijing6006/ProxyLane PR #3.
		row += rowStep;
		if (CWnd* advBtn = GetDlgItem(0x2402))
			advBtn->ShowWindow(vmessSelected ? SW_HIDE : SW_SHOW);
		const UINT advancedIds[] = { IDC_STATIC_USER_LABEL, IDC_EDIT_USER, IDC_STATIC_PASSWORD_LABEL, IDC_EDIT_PASS,
			IDC_STATIC_TRANSPORT_LABEL, IDC_COMBO_TRANSPORT, IDC_STATIC_PSK_LABEL, IDC_EDIT_TRANSPORT_PSK };
		for (int i = 0; i < _countof(advancedIds); ++i)
			if (CWnd* control = GetDlgItem(advancedIds[i]))
				control->ShowWindow(!vmessSelected && m_advancedOpen && !m_chainMode ? SW_SHOW : SW_HIDE);
		if (vmessSelected)
		{
			row = m_vmessControls.Layout(true, false, innerX, row, m_scrollY, innerW, gapX, labelH, fieldH);
		}
		else if (m_advancedOpen && !m_chainMode)
		{
			CString authProtocol; m_cbProxyType.GetWindowText(authProtocol);
            if (authProtocol == L"SSH") {
                m_sshAuth.Show(true);
                m_sshAuth.Layout(innerX, row - m_scrollY, innerW, gapX, labelH, fieldH);
                row += rowStep;
            }
            const int half = (innerW - gapX) / 2;
			place(IDC_STATIC_USER_LABEL, innerX, row, half, labelH);
			place(IDC_EDIT_USER, innerX, row + labelH + S(2), half, fieldH);
			place(IDC_STATIC_PASSWORD_LABEL, innerX + half + gapX, row, half, labelH);
			place(IDC_EDIT_PASS, innerX + half + gapX, row + labelH + S(2), half, fieldH);

			row += rowStep;
			CString protocol; m_cbProxyType.GetWindowText(protocol);
            const bool ssh = protocol == L"SSH";
            GetDlgItem(IDC_STATIC_TRANSPORT_LABEL)->ShowWindow(ssh ? SW_HIDE : SW_SHOW);
            m_cbTransport.ShowWindow(ssh ? SW_HIDE : SW_SHOW);
            const int transportW = S(200);
            const int pskOffset = ssh ? 0 : transportW + gapX;
            const int pskW = innerW - pskOffset;
            if (!ssh) {
                place(IDC_STATIC_TRANSPORT_LABEL, innerX, row, transportW, labelH);
                place(IDC_COMBO_TRANSPORT, innerX, row + labelH + S(2), transportW, S(260));
            }
            place(IDC_STATIC_PSK_LABEL, innerX + pskOffset, row, pskW, labelH);
            place(IDC_EDIT_TRANSPORT_PSK, innerX + pskOffset, row + labelH + S(2), pskW, fieldH);
			row += rowStep;
		}
		if (!vmessSelected && m_vmessControls.IsCoreActive())
		{
			row = m_vmessControls.Layout(false, false, innerX, row, m_scrollY, innerW, gapX, labelH, fieldH);
		}
		}
		}

		row += S(2);
		const int buttonH = S(30);
		const int testW = max(S(110), textWidth(IDC_TestProxy) + S(24));
		// Enable and Disable share one slot (only the one matching the state is
		// shown), sized for the wider caption so the row does not shift on toggle.
		const int stateW = max(S(88), max(textWidth(IDOK), textWidth(IDCANCEL)) + S(24));
		const int stateX = innerX + innerW - stateW;
		const int testX = stateX - gap - testW;
		// On a narrow page the test status gets its own line above the buttons.
		const BOOL statusOwnRow = testX - gap - innerX < S(120);
		if (statusOwnRow)
		{
			place(IDC_STATIC_TestProxy, innerX, row, innerW, S(28));
			row += S(34);
		}
		else
		{
			place(IDC_STATIC_TestProxy, innerX, row, testX - gap - innerX, buttonH);
		}
		place(IDC_TestProxy, max(innerX, testX), row, testW, buttonH);
		place(IDOK, max(innerX, stateX), row, stateW, buttonH);
		place(IDCANCEL, max(innerX, stateX), row, stateW, buttonH);
		y = row + buttonH + S(14);
		place(IDC_STATIC_PROXY_GROUP, x0, serverTop, contentW, y - serverTop);
		y += S(12);
	}

	// Section switcher.
	{
		const UINT ids[] = { IDC_RADIO_TAB_BASIC, IDC_RADIO_TAB_CHILD, IDC_RADIO_TAB_TARGET };
		int x = x0 + S(4);
		for (int i = 0; i < _countof(ids); ++i)
		{
			const int width = textWidth(ids[i]) + S(30);
			place(ids[i], x, y, width, S(24));
			x += width + S(14);
		}
		y += S(24) + S(6);
	}

	// Section card: the three option groups share one frame rectangle.
	{
		const int top = y;
		// 24px switches on a 38px pitch leave visible air between option rows.
		const int rowH = S(38);
		const int checkH = S(24);
		int row = top + S(34);
        // Size switches by their label plus the track; wrap whole controls on
        // narrow windows rather than losing the end of a setting's name.
        auto flow = [&](std::initializer_list<UINT> ids, int extra, int start) {
            int left = start;
            for (UINT id : ids) {
                const int w = min(innerW, textWidth(id) + S(extra));
                if (left > innerX && left + w > innerX + innerW) { row += rowH; left = innerX; }
                place(id, left, row, w, checkH); left += w + S(12);
            }
            row += rowH;
        };
        flow({IDC_CHECK_HOOKTCP, IDC_CHECK_HOOK_UDP, IDC_CHECK_HOOKCHILDPROCESS}, 44, innerX);
        flow({IDC_CHECK_BLOCKUDP, IDC_CHECK_BLOCK_IPV6, IDC_CHECK_BLOCK_PING, 0x2472, 0x2478}, 44, innerX);
        const int dnsLabelW = textWidth(IDC_STATIC_DNS_LABEL) + S(12);
        place(IDC_STATIC_DNS_LABEL, innerX, row + S(4), dnsLabelW, labelH);
        const int dnsOptionsW = textWidth(IDC_RADIO_DNSLOCAL) + textWidth(IDC_RADIO_DNSREMOTE)
            + textWidth(IDC_RADIO_DNSDOH) + S(24 * 3 + 12 * 2);
        int dnsLeft = innerX + dnsLabelW;
        if (dnsLabelW + dnsOptionsW > innerW) { row += rowH; dnsLeft = innerX; }
        flow({IDC_RADIO_DNSLOCAL, IDC_RADIO_DNSREMOTE, IDC_RADIO_DNSDOH}, 24, dnsLeft);
        const int redirectW = min(innerW, textWidth(IDC_CHECK_REDIRECT_PRIVATE_DNS) + S(44));
        place(IDC_CHECK_REDIRECT_PRIVATE_DNS, innerX, row, redirectW, checkH);
        if (innerW - redirectW - S(12) < S(120)) {
            row += rowH;
            place(IDC_EDIT_REDIRECT_DNS, innerX, row, innerW, fieldH);
        } else {
            place(IDC_EDIT_REDIRECT_DNS, innerX + redirectW + S(12), row - (fieldH - checkH) / 2,
                innerW - redirectW - S(12), fieldH);
        }
        const bool doh = m_btnDNSDoh.GetCheck() == BST_CHECKED;
        for (UINT id : {IDC_STATIC_DOH_URL, IDC_EDIT_DOH_URL, IDC_EDIT_DOH_BOOTSTRAP})
            GetDlgItem(id)->ShowWindow(m_activeTab == 0 && doh ? SW_SHOW : SW_HIDE);
        GetDlgItem(IDC_CHECK_REDIRECT_PRIVATE_DNS)->ShowWindow(m_activeTab == 0 && !doh ? SW_SHOW : SW_HIDE);
        GetDlgItem(IDC_EDIT_REDIRECT_DNS)->ShowWindow(m_activeTab == 0 && !doh ? SW_SHOW : SW_HIDE);
        if (doh) {
            const int labelW = textWidth(IDC_STATIC_DOH_URL) + S(16);
            const int fieldsX = innerX + labelW;
            const int fieldsW = max(0, innerW - labelW - gapX);
            const int urlW = fieldsW / 2;
            place(IDC_STATIC_DOH_URL, innerX, row, labelW - S(4), fieldH);
            place(IDC_EDIT_DOH_URL, fieldsX, row, urlW, fieldH);
            place(IDC_EDIT_DOH_BOOTSTRAP, fieldsX + urlW + gapX, row, fieldsW - urlW, fieldH);
        }
        int basicBottom = row + max(fieldH, checkH);
        {
            const int hintTop = basicBottom + S(10);
            int hintH = S(48);
            if (m_staticWebRtcHint.GetSafeHwnd())
            {
                CString hintText;
                m_staticWebRtcHint.GetWindowText(hintText);
                CClientDC dc(&m_staticWebRtcHint);
                CFont* oldFont = dc.SelectObject(&m_uiFont);
                CRect bounds(0, 0, max(1, innerW), 0);
                dc.DrawText(hintText, bounds, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT);
                dc.SelectObject(oldFont);
                hintH = max(S(36), bounds.Height() + S(4));
            }
            place(0x2470, innerX, hintTop, innerW, hintH);
            const int recBtnTop = hintTop + hintH + S(8);
            const int recBtnH = S(30);
            const int recBtnW = min(innerW, max(S(150), textWidth(0x2471) + S(24)));
            place(0x2471, innerX, recBtnTop, recBtnW, recBtnH);
            basicBottom = recBtnTop + recBtnH;
        }
        const int height = m_activeTab == 0 ? basicBottom + S(16) - top
            : max(S(220), client.Height() - margin - top);
        const CRect frame(x0, top, x0 + contentW, top + height);
        place(IDC_STATIC_GROUP_OTHER, frame.left, frame.top, frame.Width(), frame.Height());
        place(IDC_STATIC_CHILDFILTER_GROUP, frame.left, frame.top, frame.Width(), frame.Height());
        place(IDC_STATIC_TARGETFILTER_GROUP, frame.left, frame.top, frame.Width(), frame.Height());

		// Child process and target filters share the same arrangement.
		const int filterRadioTop = top + S(34);
		const int hintH = S(36);
		const int hintY = frame.bottom - pad - hintH + S(4);
		const int editY = filterRadioTop + S(32);
		const int editH = max(S(48), hintY - S(6) - editY);
		place(IDC_RADIO_CHILDFILTER_EXCLUDE, innerX, filterRadioTop, S(190), checkH);
		place(IDC_RADIO_CHILDFILTER_INCLUDE, innerX + S(200), filterRadioTop, S(200), checkH);
		place(IDC_EDIT_CHILDFILTER, innerX, editY, innerW, editH);
		place(IDC_STATIC_CHILDFILTER_HINT, innerX, hintY, innerW, hintH);
		place(IDC_RADIO_TARGETFILTER_BYPASS, innerX, filterRadioTop, S(190), checkH);
		place(IDC_RADIO_TARGETFILTER_PROXY, innerX + S(200), filterRadioTop, S(200), checkH);
		place(IDC_EDIT_TARGETFILTER, innerX, editY, innerW, editH);
		place(IDC_STATIC_TARGETFILTER_HINT, innerX, hintY, innerW, hintH);
		y = frame.bottom + margin;
	}

	// Scroll range follows the content; showing or hiding the bar changes the
	// client width, which needs one more pass.
	const int maxScroll = max(0, y - client.Height());
	SCROLLINFO info = { sizeof(info), SIF_RANGE | SIF_PAGE | SIF_POS, 0, y - 1, static_cast<UINT>(client.Height()),
		min(scroll, maxScroll) };
	SetScrollInfo(SB_VERT, &info, TRUE);
	CRect after;
	GetClientRect(&after);
	if (freezeRedraw) SetRedraw(TRUE);
	m_inLayout = FALSE;
	if (scroll > maxScroll || after.Width() != client.Width())
	{
		m_scrollY = min(scroll, maxScroll);
		LayoutSettingsPage();
		return;
	}
	RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME);
}

void CPage1::OnVScroll(UINT code, UINT position, CScrollBar* scrollBar)
{
	SCROLLINFO info = { sizeof(info), SIF_ALL };
	GetScrollInfo(SB_VERT, &info);
	const int line = UiTheme::ScaleForWindow(m_hWnd, 40);
	int next = m_scrollY;
	switch (code)
	{
	case SB_LINEUP: next -= line; break;
	case SB_LINEDOWN: next += line; break;
	case SB_PAGEUP: next -= static_cast<int>(info.nPage) - line; break;
	case SB_PAGEDOWN: next += static_cast<int>(info.nPage) - line; break;
	case SB_THUMBTRACK:
	case SB_THUMBPOSITION: next = info.nTrackPos; break;
	case SB_TOP: next = 0; break;
	case SB_BOTTOM: next = info.nMax; break;
	default: CModernDialog::OnVScroll(code, position, scrollBar); return;
	}
	next = max(0, min(next, info.nMax - static_cast<int>(info.nPage) + 1));
	if (next != m_scrollY)
	{
		m_scrollY = next;
		LayoutSettingsPage();
	}
}

BOOL CPage1::OnMouseWheel(UINT flags, short delta, CPoint point)
{
	SCROLLINFO info = { sizeof(info), SIF_ALL };
	GetScrollInfo(SB_VERT, &info);
	const int maxScroll = max(0, info.nMax - static_cast<int>(info.nPage) + 1);
	if (maxScroll <= 0)
		return CModernDialog::OnMouseWheel(flags, delta, point);
	const int next = max(0, min(maxScroll, m_scrollY - delta * UiTheme::ScaleForWindow(m_hWnd, 60) / WHEEL_DELTA));
	if (next != m_scrollY)
	{
		m_scrollY = next;
		LayoutSettingsPage();
	}
	return TRUE;
}

BOOL CPage1::UsesSecondaryText(UINT controlId) const
{
	if (CVmessControls::IsSecondaryLabelId(controlId) ||
		CSubscriptionControls::IsSecondaryLabelId(controlId))
		return TRUE;
	switch (controlId)
	{
	case CSshAuthControls::LabelId:
    case CSshAuthControls::KeyLabelId:
	case IDC_STATIC_TYPE_LABEL:
	case IDC_STATIC_HOST_LABEL:
	case IDC_STATIC_PORT_LABEL:
	case IDC_STATIC_USER_LABEL:
	case IDC_STATIC_PASSWORD_LABEL:
	case IDC_STATIC_TRANSPORT_LABEL:
	case IDC_STATIC_PSK_LABEL:
	case IDC_STATIC_DNS_LABEL:
	case IDC_STATIC_CHILDFILTER_HINT:
	case IDC_STATIC_TARGETFILTER_HINT:
	case IDC_STATIC_UPSTREAM_HINT:
	case 0x2470:
		return TRUE;
	}
	return CModernDialog::UsesSecondaryText(controlId);
}

BOOL CPage1::GetProxyInfo(const LPPRCClient pPRCC, LPProxyInfo lpPI)
{
	if (!pPRCC || !lpPI)
		return FALSE;

	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	const auto fixed = m_fixedRoutes.find({pPRCC->dwPid, pPRCC->processCreateTime});
	if (fixed != m_fixedRoutes.end())
	{
		if (fixed->second->isChain && pPRCC->sType == SOCK_DGRAM) return FALSE;
		const auto& route = *fixed->second;
		*lpPI = route.proxy;
		if (route.stopped) return TRUE;
		if (route.core)
		{
			const auto state = route.core->manager->GetSnapshot();
			if (state.state != Vmess::CoreState::Ready || !state.endpoint.IsValid()) return FALSE;
			lpPI->nProxyPort = state.endpoint.port;
			lpPI->strProxyUser = VmessUi::FromUtf8(state.endpoint.user);
			lpPI->strProxyPass = VmessUi::FromUtf8(state.endpoint.pass);
		}
	}
	else if (!m_runtimeSettingsValid || m_switchingChainTransport ||
		(m_runtimeIsChain && (m_runtimeRouteChanging || pPRCC->sType == SOCK_DGRAM)))
		return FALSE;
	else *lpPI = m_ProxyInfo;
	if (!m_tunFakeIpNotified && lpPI->GetProxyType() != PROXYTYPE_NOPROXY &&
		TunConflict::FakeIp(ntohl(pPRCC->dstAddr.GetdwIP())) &&
		::PostMessage(m_hWnd, TunConflict::RouteChanged, 0, 1))
		m_tunFakeIpNotified = true;

	// RFC 1928 permits an all-zero endpoint when the client cannot reliably
	// report the address and port used to reach a remote SOCKS server.  The
	// ProxyLane UDP relay uses a separate ephemeral socket, so its local
	// endpoint may be unusable across NAT or on a multi-homed host.
	if (pPRCC->sType == SOCK_DGRAM && lpPI->GetProxyType() == PROXYTYPE_SOCKS5)
	{
		pPRCC->uaFlag = UAF_SET_ADDR | UAF_SET_PORT;
		pPRCC->udpAddr.SetIPLong(0);
		pPRCC->udpAddr.SetPort(0);
	}

	// 目标地址过滤：按 UI 配置决定本连接是走代理还是直连（NOPROXY）
	const auto& patterns = fixed != m_fixedRoutes.end() ? fixed->second->targetPatterns : g_TargetInjectFilter.patterns;
	const int filterMode = fixed != m_fixedRoutes.end() ? fixed->second->targetFilterMode : g_TargetInjectFilter.nMode;
	if (!patterns.empty())
	{
		// 构造匹配 key：与日志一致 —— 有 hostname 用 hostname:port，否则 ip:port
		CString strKey;
		DWORD nIP = pPRCC->dstAddr.GetdwIP();
		const BYTE* p = (BYTE*)&nIP;
		int nPort = pPRCC->dstAddr.GetPort();
		if (pPRCC->szDomainName[0])
		{
			CString strHost(pPRCC->szDomainName);
			strKey.Format(_T("%s:%d"), (LPCTSTR)strHost, nPort);
		}
		else
		{
			if (pPRCC->dstAddr.IsIPv6())
			{
				TCHAR addressText[INET6_ADDRSTRLEN] = { 0 };
#ifdef _UNICODE
				ProxyInetNtopW(AF_INET6, (PVOID)pPRCC->dstAddr.GetAddr6(),
					addressText, _countof(addressText));
#else
				ProxyInetNtopA(AF_INET6, (PVOID)pPRCC->dstAddr.GetAddr6(),
					addressText, _countof(addressText));
#endif
				strKey.Format(_T("[%s]:%d"), addressText, nPort);
			}
			else
				strKey.Format(_T("%u.%u.%u.%u:%d"), p[0], p[1], p[2], p[3], nPort);
		}

		BOOL bMatched = FALSE;
		for (const auto& pat : patterns)
		{
#ifdef _UNICODE
			if (PathMatchSpecW(strKey, pat))
#else
			if (PathMatchSpecA(strKey, pat))
#endif
			{
				bMatched = TRUE;
				break;
			}
		}

		// BYPASS 模式：匹配的放行；PROXY 模式：仅匹配的走代理
		BOOL bGoProxy = (filterMode == TARGETFILTER_MODE_PROXY) ? bMatched : !bMatched;
		if (!bGoProxy)
		{
			// 放行连接使用独立的直连配置，不继承代理的加密传输设置
			ProxyTransportPolicy::UseDirectConnection(*lpPI);
		}
	}

	return fixed != m_fixedRoutes.end() || !m_runtimeChainUnavailable || lpPI->GetProxyType() == PROXYTYPE_NOPROXY;
}

BOOL CPage1::GetTcpProxyRoute(const LPPRCClient client, LPProxyInfo proxy, LPProxySettingsInfo settings,
	LPProxyInfo chain, INT capacity, INT* count)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	if (!client || !GetProxyInfo(client, proxy)) return FALSE;
	if (!GetProcessProfile(client->dwPid, client->processCreateTime, settings, nullptr, nullptr) &&
		!GetProxySettings(settings)) return FALSE;
	*count = proxy->GetProxyType() == PROXYTYPE_NOPROXY ? 0 : GetProxyChain(client, chain, capacity);
	return TRUE;
}

INT CPage1::GetProxyChain(const LPPRCClient pPRCC, LPProxyInfo lpHops, INT nCapacity)
{
	// The caller asks only for a connection GetProxyInfo routed through a
	// proxy, so the target filter has already had its say.
	if (!pPRCC)
		return 0;
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	const auto fixed = m_fixedRoutes.find({pPRCC->dwPid, pPRCC->processCreateTime});
	if (fixed != m_fixedRoutes.end())
	{
		const auto& chain = fixed->second->chain;
		const INT size = static_cast<INT>(chain.size());
		if (lpHops && nCapacity >= size) std::copy(chain.begin(), chain.end(), lpHops);
		return size;
	}
	if (pPRCC->sType != SOCK_STREAM && !DohPolicy::Intercept(*pPRCC, m_ProxyInfo)) return 0;
	if (!m_runtimeSettingsValid || m_runtimeChain.size() < 2)
		return 0;
	const INT hops = (INT)m_runtimeChain.size();
	if (lpHops && nCapacity >= hops)
		std::copy(m_runtimeChain.begin(), m_runtimeChain.end(), lpHops);
	return hops;
}

BOOL CPage1::GetProxySettings(LPProxySettingsInfo lpPSI)
{
	if (!lpPSI)
		return FALSE;

	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid)
		return FALSE;

	*lpPSI = m_runtimeSettings;
	return TRUE;
}

BOOL CPage1::GetProcessProfile(DWORD pid, ULONGLONG created, LPProxySettingsInfo settings,
	LPProxyTimezonePayload timezone, DWORD* language)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	const auto it = m_fixedRoutes.find({pid, created});
	if (it == m_fixedRoutes.end()) return FALSE;
	auto& route = *it->second;
	if (timezone || language) route.RefreshAutoProfile();
	if (settings) *settings = route.settings;
	if (timezone) *timezone = route.timezone;
	if (language) *language = route.language;
	return TRUE;
}

BOOL CPage1::IsSystemProxyIsolationEnabled()
{
	return g_ini.GetInt(L"options", L"IsolateSystemProxy", 1) != 0;
}

BOOL CPage1::GetProxyTimezoneInfo(LPProxyTimezonePayload payload)
{
	if (!payload)
		return FALSE;
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid)
		return FALSE;
	*payload = m_runtimeTimezone;
	return IsValidTimezonePayload(*payload);
}

DWORD CPage1::GetProxyLanguage()
{
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid) return PROXY_LANGUAGE_SYSTEM;
	if (m_runtimeLanguageMode == 1 && m_runtimeLanguage != PROXY_LANGUAGE_SYSTEM &&
		static_cast<LONG>(m_runtimeLanguageExpires - GetTickCount()) <= 0)
	{
		if (!m_runtimeLanguageRefreshRequested && g_MainTab)
		{
			auto page = g_MainTab->GetPage3();
			if (page)
				m_runtimeLanguageRefreshRequested = ::PostMessage(page->GetSafeHwnd(), WM_LANGUAGE_PROBE_EXPIRED, 0, 0) != FALSE;
		}
		return PROXY_LANGUAGE_SYSTEM;
	}
	return m_runtimeLanguage;
}

static DWORD ManualProxyLanguage(int mode, const CString& tag)
{
	if (mode != 2) return PROXY_LANGUAGE_SYSTEM;
	if (tag == L"zh-CN") return PROXY_LANGUAGE_CHINESE;
	if (tag == L"en-US") return PROXY_LANGUAGE_ENGLISH;
	return PROXY_LANGUAGE_SYSTEM;
}

BOOL CPage1::BuildTimezonePayload(ProxyTimezonePayload& payload) const
{
	ZeroMemory(&payload, sizeof(payload));
	payload.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
	payload.size = sizeof(payload);
	if (m_timezoneMode != TIMEZONE_MODE_MANUAL || m_manualTimezoneKey.IsEmpty())
		return TRUE;
	if (TimezoneCatalog::Load(m_manualTimezoneKey, payload))
		return TRUE;
	// Preserve an imported or edited key that is unavailable on this machine,
	// while keeping new processes on the real system timezone.
	return TRUE;
}

BOOL CPage1::GetProxySettingsFromUi(LPProxySettingsInfo lpPSI)
{
	if (!lpPSI)
		return FALSE;

	ProxySettingsInfo psi;
	memset(&psi, 0, sizeof(psi));

	psi.bHookTCP = m_btnHookTCP.GetCheck() == BST_CHECKED;
	psi.bHookUDP = m_btnHookUDP.GetCheck() == BST_CHECKED;
	psi.bBlockUDP = m_btnBlockUDP.GetCheck() == BST_CHECKED;
	psi.bBlockIPv6 = m_btnBlockIPv6.GetCheck() == BST_CHECKED;
	psi.bBlockPing = m_btnBlockPing.GetCheck() == BST_CHECKED;
	psi.bHookCreateProcess = m_btnHookChildProcess.GetCheck();
	psi.nDNSOption = m_btnDNSDoh.GetCheck() ? PSI_DNSOPT_DOH : m_btnDNSLocal.GetCheck() ? PSI_DNSOPT_LOCAL : PSI_DNSOPT_REMOTE;
	psi.bHookLanIP = m_bHookLanIP;
	psi.bDisableLLMNR = m_bDisableLLMNR;
	psi.bDisableMDNS = m_bDisableMDNS;
	psi.bRedirectPrivateDNS = m_btnDNSRemote.GetCheck() == BST_CHECKED &&
		m_btnRedirectPrivateDNS.GetCheck() == BST_CHECKED;
	psi.redirectDNSAddr.Clear();
	CString redirectDNS;
	m_editRedirectDNS.GetWindowText(redirectDNS);
	CStringA redirectDNSA(redirectDNS);
	if (!psi.redirectDNSAddr.SetIP(redirectDNSA) ||
		!DnsRedirectPolicy::IsValidPublicResolver(psi.redirectDNSAddr))
	{
		psi.bRedirectPrivateDNS = FALSE;
		psi.redirectDNSAddr.Clear();
	}

	*lpPSI = psi;
	return TRUE;
}

BOOL CPage1::GetSettings(OUT LPProxyInfo lpPI)
{
	m_settingsValidationKey = _T("profile.invalid_endpoint");
	m_settingsValidationName.Empty();
	m_vmessValidationMessage.Empty();

	CString szType, szHost, szPort, szUser, szPass, szTransportPsk;

	szType = GetSelectedProtocolType();
	if (szType.IsEmpty())
	{
		m_settingsValidationKey = L"profile.unsupported_type";
		return FALSE;
	}
	if (szType != L"NOPROXY" && szType != L"SOCKS5" && szType != L"HTTP" && szType != L"SSH" && szType != L"VMESS" && szType != L"SUBSCRIPTION")
	{
		m_settingsValidationKey = L"profile.unsupported_type";
		return FALSE;
	}
	m_edit_HostName.GetWindowText(szHost);
	m_edit_Port.GetWindowText(szPort);
	m_edit_User.GetWindowText(szUser);
	m_edit_Pass.GetWindowText(szPass);
	m_editTransportPsk.GetWindowText(szTransportPsk);
	const int transportMode = m_cbTransport.GetCurSel() ==
		PROXY_TRANSPORT_GONC_TLS_PSK
		? PROXY_TRANSPORT_GONC_TLS_PSK : PROXY_TRANSPORT_PLAIN;
	ProxyInfo pi;
	pi.szItemName = _T("myproxy");
	pi.strProxyType = szType;
	pi.strProxyHost = szHost;
	pi.nProxyPort = _ttoi(szPort);
	pi.strProxyUser = szUser;
	pi.strProxyPass = szPass;
	pi.reserved = transportMode;

	if (szType == L"SUBSCRIPTION")
	{
		CString url = m_subscriptionControls.ReadUrl();
		CString lowerUrl = url;
		lowerUrl.MakeLower();
		if (url.IsEmpty() || (lowerUrl.Left(7) != L"http://" && lowerUrl.Left(8) != L"https://"))
		{
			m_settingsValidationKey = L"sub.err_url_invalid";
			return FALSE;
		}
		pi.strProxyHost = _T("");
		pi.nProxyPort = 0;
		pi.strProxyUser = _T("");
		pi.strProxyPass = _T("");
		pi.reserved = PROXY_TRANSPORT_PLAIN;
		SecureZeroMemory(pi.strTransportPsk.szbuf, sizeof(pi.strTransportPsk.szbuf));
		*lpPI = pi;
		return TRUE;
	}

	if (szType == L"VMESS")
	{
		Vmess::VmessNode vmessNode;
		if (!ReadAndValidateVmessFromUi(vmessNode))
			return FALSE;
		pi.strProxyUser = _T("");
		pi.strProxyPass = _T("");
		pi.reserved = PROXY_TRANSPORT_PLAIN;
		SecureZeroMemory(pi.strTransportPsk.szbuf, sizeof(pi.strTransportPsk.szbuf));
		*lpPI = pi;
		return TRUE;
	}

	if (szType.CompareNoCase(_T("NOPROXY")) == 0)
	{
		// Keep the explicit profile type, but discard irrelevant proxy settings.
		pi.strProxyHost = _T("");
		pi.nProxyPort = 0;
		pi.strProxyUser = _T("");
		pi.strProxyPass = _T("");
		pi.reserved = PROXY_TRANSPORT_PLAIN;
		SecureZeroMemory(pi.strTransportPsk.szbuf, sizeof(pi.strTransportPsk.szbuf));
		*lpPI = pi;
		return TRUE;
	}

	if (!szHost.GetLength() || !szPort.GetLength() || _ttoi(szPort) <= 0 || _ttoi(szPort) > 65535)
		return FALSE;
    if (szType == L"SSH") {
        if (!m_sshAuth.Apply(pi)) { m_settingsValidationKey = L"ssh.key_required"; return FALSE; }
        szTransportPsk.Trim();
        if (szUser.IsEmpty() || !SshProfile::Encode(szUser, pi.strProxyUser.szbuf) ||
            !SshProfile::Encode(szPass, pi.strProxyPass.szbuf) ||
            !SshProfile::ValidFingerprint(szTransportPsk) ||
            !SshProfile::Encode(szTransportPsk, pi.strTransportPsk.szbuf)) {
            m_settingsValidationKey = L"profile.ssh_invalid"; return FALSE;
        }
    }
	if (transportMode == PROXY_TRANSPORT_GONC_TLS_PSK)
	{
		if (!ProxySupportsOptionalModules())
		{
			m_settingsValidationKey = _T("profile.secure_transport_unavailable");
			return FALSE;
		}
		if (!ProxyTransportPolicy::SupportsGoncTlsPsk(pi.GetProxyType()))
		{
			m_settingsValidationKey = _T("profile.secure_transport_unsupported");
			return FALSE;
		}
		if (szTransportPsk.IsEmpty())
		{
			m_settingsValidationKey = _T("profile.psk_required");
			return FALSE;
		}
	}
	if (transportMode == PROXY_TRANSPORT_GONC_TLS_PSK)
	{
#ifdef _UNICODE
		int required = WideCharToMultiByte(CP_UTF8, 0, szTransportPsk,
			szTransportPsk.GetLength(), NULL, 0, NULL, NULL);
		if (required <= 0 || required >= (int)sizeof(pi.strTransportPsk.szbuf))
			return FALSE;
		WideCharToMultiByte(CP_UTF8, 0, szTransportPsk,
			szTransportPsk.GetLength(), pi.strTransportPsk.szbuf, required,
			NULL, NULL);
		pi.strTransportPsk.szbuf[required] = '\0';
#else
		if (szTransportPsk.GetLength() >= (int)sizeof(pi.strTransportPsk.szbuf))
			return FALSE;
		strcpy_s(pi.strTransportPsk.szbuf, szTransportPsk);
#endif
	}

	*lpPI = pi;
	return TRUE;
}

BOOL CPage1::GetRoute(LPProxyInfo first, ProxyChain* chain, ResolvedProxyChain* details)
{
	chain->clear();
	if (details) *details = {};
	if (!m_chainMode)
        return GetSettings(first) && ApplyDohSettings(*first);

	CfgProxyItem item{};
	item.chainHops = m_chainHops;
	item.chainNodes = m_chainNodes;
	ResolvedProxyChain resolved;
	m_settingsValidationName.Empty();
	if (!m_profileStore.ResolveProfileChain(item, resolved, m_settingsValidationKey, m_settingsValidationName))
		return FALSE;
	*chain = std::move(resolved.native);
	for (size_t i = 0; i < chain->size(); ++i)
	{
		if ((*chain)[i].reserved == PROXY_TRANSPORT_GONC_TLS_PSK && !ProxySupportsOptionalModules())
		{
			m_settingsValidationKey = _T("profile.secure_transport_unavailable");
			m_settingsValidationName = m_chainHops[i];
			chain->clear();
			return FALSE;
		}
	}
	if (chain->empty())
	{
		*first = ProxyInfo{};
		first->strProxyType = L"SUBSCRIPTION";
	}
	else
		*first = chain->front();
    if (!ApplyDohSettings(*first)) return FALSE;
    if (!chain->empty()) chain->front() = *first;
	if (details) *details = std::move(resolved);
    return TRUE;
}

BOOL CPage1::PrepareChainCore(const CString& name, const ResolvedProxyChain& route,
	LPProxyInfo proxy, BOOL showErrors, BOOL hotSwitch)
{
	if (route.managed.empty()) return TRUE;
	Vmess::CoreTarget target;
	target.kind = Vmess::CoreTarget::Kind::Chain;
	target.chain = route.managed;
	const auto identity = Vmess::ChainRouteIdentity(target.chain);
	if (!identity.empty())
		Vmess::ComputeBufferSha256Hex(identity.data(), identity.size(), target.chainIdentity);
	const ProxyInfo settings = *proxy;
	if (!EnsureCoreAndResolveProxy(name, target, proxy, showErrors, hotSwitch))
		return FALSE;
	proxy->dohEnabled = settings.dohEnabled;
	proxy->dohUrl = settings.dohUrl;
	proxy->dohBootstrap = settings.dohBootstrap;
	proxy->dohBlockIPv6 = settings.dohBlockIPv6;
	return TRUE;
}

Vmess::ChainProbeRequest CPage1::MakeChainProbe(const CString& name, ResolvedProxyChain route, bool download)
{
	Vmess::ChainProbeRequest request;
	request.name = VmessUi::ToUtf8(name);
	std::string identity;
	if (!route.managed.empty())
		identity = Vmess::ChainRouteIdentity(route.managed);
	else for (const auto& hop : route.native)
	{
		// ProxyInfo string buffers can contain unused bytes after the terminator.
		const char* fields[] = {hop.strProxyType.szbuf, hop.strProxyHost.szbuf, hop.strProxyUser.szbuf,
			hop.strProxyPass.szbuf, hop.strTransportPsk.szbuf, hop.strSshKeyFile.szbuf,
			hop.strSshKeyDigest.szbuf, hop.dohUrl.szbuf, hop.dohBootstrap.szbuf};
		const DWORD values[] = {static_cast<DWORD>(hop.nProxyPort), hop.reserved, hop.sshAuth,
			hop.dohEnabled, static_cast<DWORD>(hop.dohBlockIPv6)};
		identity.append(reinterpret_cast<const char*>(values), sizeof(values));
		for (const char* field : fields) identity.append(field, strlen(field) + 1);
	}
	if (!identity.empty())
	{
		Vmess::ComputeBufferSha256Hex(identity.data(), identity.size(), request.routeKey);
		SecureZeroMemory(&identity[0], identity.size());
	}
	request.managed = std::move(route.managed);
	request.measure = [native = std::move(route.native), download](const Vmess::SessionEndpoint& endpoint, HANDLE cancel) {
		ProxyInfo local{};
		const ProxyInfo* hops = native.data();
		int count = static_cast<int>(native.size());
		if (endpoint.IsValid())
		{
			local.strProxyType = L"SOCKS5";
			local.strProxyHost = L"127.0.0.1";
			local.nProxyPort = endpoint.port;
			local.strProxyUser = VmessUi::FromUtf8(endpoint.user);
			local.strProxyPass = VmessUi::FromUtf8(endpoint.pass);
			hops = &local;
			count = 1;
		}
		Vmess::ChainProbeMeasurement result;
		MeasureProxyChainHttps(hops, count, download, cancel, &result.elapsed, &result.bytes, &result.limited);
		return result;
	};
	return request;
}

Vmess::ChainProbeRequest CPage1::GetChainProbeRequest(const CString& profile, bool download) const
{
	CfgProxyItem item{};
	item.strName = profile;
	ResolvedProxyChain route;
	CString error, name;
	if (!m_profileStore.Load(item) || !item.bChain || !m_profileStore.ResolveProfileChain(item, route, error, name))
	{
		Vmess::ChainProbeRequest failed;
		failed.name = VmessUi::ToUtf8(profile);
		return failed;
	}
	return MakeChainProbe(profile, std::move(route), download);
}

BOOL CPage1::ApplyDohSettings(ProxyInfo& proxy)
{
    proxy.dohEnabled = m_btnDNSDoh.GetCheck() == BST_CHECKED;
    proxy.dohUrl.szbuf[0] = proxy.dohBootstrap.szbuf[0] = 0;
    proxy.dohBlockIPv6 = m_btnBlockIPv6.GetCheck() == BST_CHECKED;
    if (!proxy.dohEnabled) return TRUE;
    m_settingsValidationName.Empty();
    m_settingsValidationKey = L"profile.doh_unavailable";
    if (!ProxySupportsOptionalModules()) return FALSE;
    m_settingsValidationKey = L"profile.doh_requires_proxy";
    if (proxy.GetProxyType() == PROXYTYPE_NOPROXY &&
        _stricmp(proxy.strProxyType, "VMESS") != 0 &&
        _stricmp(proxy.strProxyType, "SUBSCRIPTION") != 0)
        return FALSE;
    m_settingsValidationKey = L"profile.invalid_doh";
    CString url, ips;
    m_editDohUrl.GetWindowText(url); m_editDohBootstrap.GetWindowText(ips);
    url.Trim(); ips.Trim();
    for (int i=0; i<url.GetLength(); ++i) if (url[i] > 127) return FALSE;
    for (int i=0; i<ips.GetLength(); ++i) if (ips[i] > 127) return FALSE;
    std::vector<_SockAddr> endpoints;
    if (!DohPolicy::Parse(CStringA(url), CStringA(ips), proxy.dohBlockIPv6 != FALSE, endpoints)) return FALSE;
    proxy.dohUrl = url; proxy.dohBootstrap = ips;
    return TRUE;
}

CString CPage1::SettingsValidationMessage() const
{
	if (!m_vmessValidationMessage.IsEmpty())
		return m_vmessValidationMessage;
	// Chain errors name the hop; the others take no argument.
	return m_settingsValidationName.IsEmpty()
		? Localization::Get(m_settingsValidationKey)
		: Localization::Format(m_settingsValidationKey, (LPCTSTR)m_settingsValidationName);
}

void CPage1::OnBnClickedOk()
{
	StartProxyFromUi();
}

BOOL CPage1::StartProxyFromUi()
{
	// Explicit enable buttons and tray actions remember the startup profile;
	// automation and application launches use StartProxy directly.
	if (IsProxyRunning())
		return TRUE;
	if (!StartProxy(TRUE))
		return FALSE;
	m_profileStore.SetLastSelected(GetCurrentProfileName());
	return TRUE;
}

BOOL CPage1::LoadProfileByName(LPCTSTR profileName)
{
	if (!profileName || !profileName[0])
		return FALSE;

	CfgProxyItem item;
	int index = m_cfgls.FindStringExact(-1, profileName);
	item.strName = profileName;
	if (index != CB_ERR) m_cfgls.GetLBText(index, item.strName);
	if (!m_profileStore.Load(item))
		return FALSE;

	return SelectSavedProfile(item);
}

BOOL CPage1::SelectSavedProfile(CfgProxyItem& item)
{
	int index = m_cfgls.FindStringExact(-1, item.strName);
	if (index == CB_ERR) index = m_cfgls.AddString(item.strName);
	if (index < 0) return FALSE;
	m_cfgls.SetCurSel(index);
	UILoadCfg(&item);
	return TRUE;
}

int CPage1::StartAutomationProxy(const AutomationOptions& options)
{
	if (IsProxyRunning()) return AUTOMATION_EXIT_SUCCESS;
	LaunchProxyTarget target = options.proxyTarget;
	auto lookup = AppProxyBinding::Lookup::Missing;
	if (options.proxyMode == LaunchProxyMode::Unified)
		lookup = AppProxyBinding::ReadUnified(target);

	if (lookup == AppProxyBinding::Lookup::Invalid) return AUTOMATION_EXIT_ROUTE_INVALID;
	if (lookup == AppProxyBinding::Lookup::Found)
	{
		CfgProxyItem item{};
		if (!AppProxyBinding::LoadProfile(target, item))
			return AUTOMATION_EXIT_ROUTE_INVALID;
		if (!SelectSavedProfile(item)) return AUTOMATION_EXIT_ROUTE_INVALID;
		if (item.bSubscription)
		{
			const auto count = std::count_if(m_currentSubNodes.begin(), m_currentSubNodes.end(),
				[&](const Vmess::SubscriptionNode& node) { return node.name == item.subscription.selectedNode; });
			if (count != 1 || m_subscriptionControls.GetSelectedNodeName() != target.node)
				return AUTOMATION_EXIT_ROUTE_INVALID;
		}
	}
	else
	{
		const CString name = options.proxyMode == LaunchProxyMode::Named ? options.profileName :
			ProfileIniSection::FromReference(g_ini.GetString(L"options", L"lastselected"));
		if (!LoadProfileByName(name))
			return options.proxyMode == LaunchProxyMode::Named ? AUTOMATION_EXIT_PROFILE_INVALID : AUTOMATION_EXIT_ROUTE_INVALID;
	}
	return StartProxy(FALSE) ? AUTOMATION_EXIT_SUCCESS : AUTOMATION_EXIT_PROXY_START_FAILED;
}

void CPage1::RememberUnifiedProxy()
{
	if (!theApp.IsUnifiedCommandServerActive()) return;
	LaunchProxyTarget target;
	if (!AppProxyBinding::MakeTarget(m_lastRunningProfileName, m_lastRunningSubNodeName, target) ||
		!AppProxyBinding::SaveUnified(target))
		g_MainTab->AddLogText(0, L"Could not save the last active unified proxy.\r\n");
}

CString CPage1::RunningProxyLabel() const
{
	if (m_lastRunningSubNodeName.IsEmpty()) return m_lastRunningProfileName;
	return m_lastRunningProfileName + L" / " + m_lastRunningSubNodeName;
}

void FixedRuntimeRoute::RefreshAutoProfile()
{
	if ((!autoTimezone && !autoLanguage) || proxy.GetProxyType() == PROXYTYPE_NOPROXY) return;
	if (const auto result = autoProfile.Take())
	{
		if (autoTimezone && result->value.zone.enabled) timezone = result->value.zone;
		if (autoLanguage) language = result->value.language;
		autoProfileExpires = GetTickCount() + 30UL * 60 * 1000;
	}
	if (autoProfileExpires && static_cast<LONG>(autoProfileExpires - GetTickCount()) > 0) return;
	if (autoTimezone) timezone.enabled = FALSE;
	if (autoLanguage) language = PROXY_LANGUAGE_SYSTEM;
	const auto routeProxy = proxy;
	const auto routeChain = chain;
	const bool wantZone = autoTimezone, wantLanguage = autoLanguage;
	autoProfile.Request([routeProxy, routeChain, wantZone, wantLanguage](TimezoneProbe::Result& result) {
		result = TimezoneProbe::QueryViaProxy(routeProxy, &routeChain, wantZone, wantLanguage);
		return result.zone.enabled || result.language != PROXY_LANGUAGE_SYSTEM;
	});
}

FixedRuntimeCore::~FixedRuntimeCore()
{
	manager.reset();
	if (!directory.IsEmpty())
	{
		DeleteFile(directory + L"\\cache.db");
		RemoveDirectory(directory);
	}
}

bool CPage1::ChangeFixedRuntimeRoute(const LaunchProxyTarget& target,
	const std::vector<std::pair<DWORD, ULONGLONG>>& processes, const InstalledApplications::Application& application)
{
	if (processes.empty()) return true;
	std::shared_ptr<FixedRuntimeRoute> route;
	if (PrepareFixedRuntimeRoute(target, route) != AUTOMATION_EXIT_SUCCESS) return false;
	route->application = application;
	return ApplyFixedRuntimeRoute(route, processes);
}

std::shared_ptr<FixedRuntimeRoute> CPage1::GetFixedRuntimeRoute(DWORD pid, ULONGLONG created)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	const auto route = m_fixedRoutes.find({pid, created});
	return route == m_fixedRoutes.end() ? nullptr : route->second;
}

bool CPage1::ChangeBadgeFixedRoute(DWORD pid, ULONGLONG created, const LaunchProxyTarget* target)
{
	const auto old = GetFixedRuntimeRoute(pid, created);
	if (!old || (!target && old->stopped)) return false;
	const auto& application = old->application;
	std::shared_ptr<FixedRuntimeRoute> route;
	if (target)
	{
		if (PrepareFixedRuntimeRoute(*target, route) != AUTOMATION_EXIT_SUCCESS) return false;
		if (!AppProxyBinding::Save(application, target, {LaunchProxyTarget{}})) return false;
	}
	else
	{
		route = std::make_shared<FixedRuntimeRoute>();
		route->target = old->target;
		route->label = old->label;
		route->detail = old->detail;
		route->settings = old->settings;
		route->settings.bRedirectPrivateDNS = FALSE;
		route->timezone = old->timezone;
		route->language = old->language;
		route->childPatterns = old->childPatterns;
		route->childFilterMode = old->childFilterMode;
		route->stopped = true;
	}
	route->application = application;
	std::vector<std::pair<DWORD, ULONGLONG>> processes;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		for (const auto& entry : m_fixedRoutes)
		{
			const auto& other = entry.second->application;
			const bool sameApp = application.IsPackaged() ?
				application.aumid.CompareNoCase(other.aumid) == 0 :
				!application.path.IsEmpty() && application.path.CompareNoCase(other.path) == 0;
			if (entry.second == old || sameApp) processes.push_back(entry.first);
		}
	}
	const bool applied = ApplyFixedRuntimeRoute(route, processes);
	if (applied && target) g_MainTab->GetPage3()->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
	return applied;
}

bool CPage1::ApplyFixedRuntimeRoute(const std::shared_ptr<FixedRuntimeRoute>& route,
	const std::vector<std::pair<DWORD, ULONGLONG>>& processes)
{
	auto* reception = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : nullptr;
	if (!reception) return false;
	std::vector<std::shared_ptr<FixedRuntimeRoute>> previous;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		for (const auto& process : processes)
		{
			auto& current = m_fixedRoutes[process];
			previous.push_back(std::move(current));
			current = route;
		}
	}
	for (int type = 0; type < 2; ++type)
		if (auto* manager = reception->GetPTMInstance(type))
			for (const auto& process : processes) manager->DisconnectProcess(process.first, process.second);
	if (auto* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED);
	return true;
}

int CPage1::PrepareFixedRuntimeRoute(const LaunchProxyTarget& target, std::shared_ptr<FixedRuntimeRoute>& prepared)
{
	CfgProxyItem item{};
	if (!AppProxyBinding::LoadProfile(target, item)) return AUTOMATION_EXIT_ROUTE_INVALID;
	ProxyInfo proxy = item.pi;
	ProxyChain chain;
	Vmess::CoreTarget managed;
	bool needsCore = item.bVmess || item.bSubscription;
	if (item.bChain)
	{
		ResolvedProxyChain resolved;
		CString error, name;
		if (!m_profileStore.ResolveProfileChain(item, resolved, error, name)) return AUTOMATION_EXIT_ROUTE_INVALID;
		needsCore = !resolved.managed.empty();
		if (needsCore)
		{
			managed.kind = Vmess::CoreTarget::Kind::Chain;
			managed.chain = std::move(resolved.managed);
			const auto identity = Vmess::ChainRouteIdentity(managed.chain);
			if (!Vmess::ComputeBufferSha256Hex(identity.data(), identity.size(), managed.chainIdentity)) return AUTOMATION_EXIT_ROUTE_INVALID;
		}
		else { chain = std::move(resolved.native); proxy = chain.front(); }
	}
	else if (item.bVmess) managed = Vmess::CoreTarget::FromVmess(item.vmess);
	else if (item.bSubscription)
	{
		std::vector<Vmess::SubscriptionNode> nodes;
		CString ignored;
		if (!GetSubscriptionNodesForProfile(item.strName, nodes, ignored) ||
			std::count_if(nodes.begin(), nodes.end(), [&](const Vmess::SubscriptionNode& node) {
				return node.name == item.subscription.selectedNode;
			}) != 1) return AUTOMATION_EXIT_ROUTE_INVALID;
		const CString root = ConfigStorage::Directory(ConfigStorage::Path());
		const auto path = Vmess::GetSubscriptionCachePath((LPCWSTR)root, item.subscription.id);
		managed = Vmess::CoreTarget::FromSubscription(VmessUi::ToUtf8(path.c_str()), item.subscription.selectedNode);
	}
	else if (proxy.GetProxyType() == PROXYTYPE_SSH)
	{
		if (!SshProfile::Encode(item.strTransportPsk, proxy.strTransportPsk.szbuf)) return AUTOMATION_EXIT_ROUTE_INVALID;
	}
	else if (item.nTransportMode == PROXY_TRANSPORT_GONC_TLS_PSK)
	{
		if (!ProxySupportsOptionalModules() || !SshProfile::Encode(item.strTransportPsk, proxy.strTransportPsk.szbuf)) return AUTOMATION_EXIT_ROUTE_INVALID;
		proxy.reserved = PROXY_TRANSPORT_GONC_TLS_PSK;
	}
	proxy.dohEnabled = item.dnsOpt == PSI_DNSOPT_DOH;
	proxy.dohBlockIPv6 = item.bBlockIPv6;
	if (proxy.dohEnabled)
	{
		std::vector<_SockAddr> endpoints;
		if (!ProxySupportsOptionalModules() || (!needsCore && proxy.GetProxyType() == PROXYTYPE_NOPROXY) ||
			!DohPolicy::Parse(CStringA(item.strDohUrl), CStringA(item.strDohBootstrap), item.bBlockIPv6 != FALSE, endpoints)) return AUTOMATION_EXIT_ROUTE_INVALID;
		proxy.dohUrl = item.strDohUrl;
		proxy.dohBootstrap = item.strDohBootstrap;
	}
	auto route = std::make_shared<FixedRuntimeRoute>();
	if (needsCore)
	{
		std::string identity;
		if (item.bSubscription)
		{
			std::string cacheDigest;
			if (!Vmess::ComputeFileSha256Hex(VmessUi::FromUtf8(managed.subscriptionCachePathUtf8).GetString(), cacheDigest))
				return AUTOMATION_EXIT_ROUTE_INVALID;
			identity = cacheDigest + managed.subscriptionNodeName;
		}
		else identity = item.bChain ? managed.chainIdentity : Vmess::SerializeNodeJson(managed.vmessNode);
		TunConflict::ActiveAdapter adapter;
		if (TunConflict::Read(adapter)) identity += "\n" + VmessUi::ToUtf8(adapter.outboundInterface);
		std::string key;
		if (!Vmess::ComputeBufferSha256Hex(identity.data(), identity.size(), key))
			return AUTOMATION_EXIT_PROXY_START_FAILED;
		{
			CSingleLock lock(&m_runtimeLock, TRUE);
			for (const auto& mapping : m_fixedRoutes)
			{
				const auto& core = mapping.second->core;
				if (core && core->key == key && mapping.second->target.profileId == target.profileId &&
					core->manager->IsReady())
				{
					route->core = core;
					break;
				}
			}
		}
		Vmess::SessionEndpoint endpoint;
		if (route->core) endpoint = route->core->manager->GetSnapshot().endpoint;
		else
		{
			GUID id;
			WCHAR suffix[40];
			if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, suffix, _countof(suffix)))
				return AUTOMATION_EXIT_PROXY_START_FAILED;
			auto core = std::make_shared<FixedRuntimeCore>();
			core->key = std::move(key);
			core->directory = ConfigStorage::Directory(ConfigStorage::Path()) + L"\\core-runtime-app-" + suffix;
			Vmess::CoreManagerOptions options;
			options.runtimeDir = (LPCWSTR)core->directory;
			core->manager.reset(new Vmess::CoreManager(std::move(options)));
			const auto result = core->manager->StartOrSwitch(VmessUi::ToUtf8(item.strName), managed);
			if (!result.ok) return AUTOMATION_EXIT_PROXY_START_FAILED;
			endpoint = result.endpoint;
			route->core = std::move(core);
		}
		proxy.reserved = PROXY_TRANSPORT_PLAIN;
		proxy.strProxyType = L"SOCKS5";
		proxy.strProxyHost = L"127.0.0.1";
		proxy.nProxyPort = endpoint.port;
		proxy.strProxyUser = VmessUi::FromUtf8(endpoint.user);
		proxy.strProxyPass = VmessUi::FromUtf8(endpoint.pass);
	}
	if (!chain.empty()) chain.front() = proxy;
	route->proxy = proxy;
	route->chain = std::move(chain);
	route->isChain = item.bChain != FALSE;
	route->target = target;
	route->label = target.node.IsEmpty() ? item.strName : target.node;
	route->detail = AppProxyBinding::Description(target);
	route->targetFilterMode = item.nTargetFilterMode;
	SplitFilterPatterns(item.strTargetFilter, route->targetPatterns);
	route->childFilterMode = item.nChildFilterMode;
	SplitFilterPatterns(item.strChildFilter, route->childPatterns);
	auto& settings = route->settings;
	settings.bHookTCP = item.bHookTCP;
	settings.bHookUDP = item.bHookUDP && !item.bChain && ProxyTransportPolicy::SupportsUdpProxy(proxy.GetProxyType());
	settings.bBlockUDP = item.bBlockUDP || item.bChain;
	settings.bBlockIPv6 = item.bBlockIPv6;
	settings.bBlockPing = item.bBlockPing;
	settings.bHookCreateProcess = item.bHookChildProcess;
	settings.nDNSOption = item.dnsOpt;
	settings.bHookLanIP = m_bHookLanIP;
	settings.bDisableLLMNR = m_bDisableLLMNR;
	settings.bDisableMDNS = m_bDisableMDNS;
	settings.redirectDNSAddr.Clear();
	settings.bRedirectPrivateDNS = item.bRedirectPrivateDNS && item.dnsOpt == PSI_DNSOPT_REMOTE &&
		settings.redirectDNSAddr.SetIP(CStringA(item.strRedirectDNS)) &&
		DnsRedirectPolicy::IsValidPublicResolver(settings.redirectDNSAddr);
	route->timezone.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
	route->timezone.size = sizeof(route->timezone);
	if (item.timezoneMode == TIMEZONE_MODE_MANUAL && !item.manualTimezoneKey.IsEmpty())
		TimezoneCatalog::Load(item.manualTimezoneKey, route->timezone);
	route->language = ManualProxyLanguage(item.languageOverrideMode, item.manualLanguageTag);
	route->autoTimezone = item.timezoneMode == TIMEZONE_MODE_AUTO;
	route->autoLanguage = item.languageOverrideMode == 1;
	route->RefreshAutoProfile();

	if (!m_proxyController.Start(this, g_MainTab->GetPage2(), g_MainTab->GetPage3()))
		return AUTOMATION_EXIT_PROXY_START_FAILED;
	prepared = std::move(route);
	return AUTOMATION_EXIT_SUCCESS;
}

bool CPage1::SetFixedRuntimeRoute(DWORD pid, ULONGLONG created, const std::shared_ptr<FixedRuntimeRoute>& route)
{
	if (!pid || !created || !route) return false;
	std::shared_ptr<FixedRuntimeRoute> previous;
	CSingleLock lock(&m_runtimeLock, TRUE);
	auto& current = m_fixedRoutes[{pid, created}];
	previous = std::move(current);
	current = route;
	return true;
}

bool CPage1::MatchesRuntimeRoute(DWORD pid, ULONGLONG created, const LaunchProxyTarget* target)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	const auto it = m_fixedRoutes.find({pid, created});
	if (it == m_fixedRoutes.end()) return !target;
	if (!target) return false;
	const auto& actual = it->second->target;
	return actual.profileId == target->profileId && actual.subscriptionId == target->subscriptionId &&
		actual.node == target->node;
}

std::shared_ptr<FixedRuntimeRoute> CPage1::InheritFixedRuntimeRoute(DWORD pid, ULONGLONG created)
{
	if (!pid || !created) return {};
	CSingleLock lock(&m_runtimeLock, TRUE);
	if (m_fixedRoutes.empty()) return {};
	const auto own = m_fixedRoutes.find({pid, created});
	if (own != m_fixedRoutes.end()) return own->second;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot)) return {};
	for (const auto& child : snapshot.processes)
	{
		if (child.pid != pid || child.creationTime != created) continue;
		const auto time = snapshot.creationTimes.find(child.parentPid);
		if (time == snapshot.creationTimes.end() || time->second > created) return {};
		const auto route = m_fixedRoutes.find({child.parentPid, time->second});
		if (route == m_fixedRoutes.end()) return {};
		m_fixedRoutes[{pid, created}] = route->second;
		return route->second;
	}
	return {};
}

void CPage1::PruneFixedRuntimeRoutes()
{
	std::vector<std::shared_ptr<FixedRuntimeRoute>> removed;
	CSingleLock lock(&m_runtimeLock, TRUE);
	if (m_fixedRoutes.empty()) return;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot)) return;
	for (auto it = m_fixedRoutes.begin(); it != m_fixedRoutes.end(); )
	{
		const auto time = snapshot.creationTimes.find(it->first.first);
		if (time != snapshot.creationTimes.end() && time->second == it->first.second) { ++it; continue; }
		removed.push_back(it->second);
		it = m_fixedRoutes.erase(it);
	}
}

bool CPage1::ChooseFixedProxy(LaunchProxyTarget& target, const CString& notice, bool* restart)
{
	std::vector<CString> profiles;
	if (!m_profileStore.ListNames(profiles) || profiles.empty()) return false;
	CfgProxyItem current{};
	if (!AppProxyBinding::LoadProfile(target, current))
		current.strName = IsProxyRunning() ? m_lastRunningProfileName : GetSelectedProfileName();
	const CString currentNode = target.node;
	const UINT profileId = 100, nodeId = 101, restartId = 102;
	const int buttonY = notice.IsEmpty() ? 132 : 177;
	CExperienceDialog dialog(this, Localization::Get(L"app_proxy.fixed"), 410, buttonY + 42);
	HWND profileCombo = NULL, nodeCombo = NULL;
	BOOL subscription = FALSE;
	std::vector<CString> nodeNames;
	const auto updateNodes = [&]() {
		nodeNames.clear();
		::SendMessageW(nodeCombo, CB_RESETCONTENT, 0, 0);
		const int index = static_cast<int>(::SendMessageW(profileCombo, CB_GETCURSEL, 0, 0));
		if (index < 0 || static_cast<size_t>(index) >= profiles.size()) return;
		std::vector<Vmess::SubscriptionNode> nodes;
		CString selected;
		subscription = GetSubscriptionNodesForProfile(profiles[index], nodes, selected);
		if (profiles[index] == current.strName && !currentNode.IsEmpty()) selected = currentNode;
		std::map<std::string, size_t> counts;
		for (const auto& node : nodes) ++counts[node.name];
		int selectedIndex = -1;
		for (const auto& node : nodes)
		{
			if (counts[node.name] != 1) continue;
			const CString name = VmessUi::FromUtf8(node.name);
			if (name.IsEmpty()) continue;
			if (name == selected) selectedIndex = static_cast<int>(nodeNames.size());
			nodeNames.push_back(name);
			::SendMessageW(nodeCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)name));
		}
		::SendMessageW(nodeCombo, CB_SETCURSEL, selectedIndex >= 0 ? selectedIndex : 0, 0);
		dialog.Enable(nodeId, subscription && !nodeNames.empty());
		dialog.Enable(IDOK, !subscription || !nodeNames.empty());
		if (restart) dialog.Enable(restartId, !subscription || !nodeNames.empty());
	};
	dialog.initialize = [&]() {
		dialog.Add(L"STATIC", Localization::Get(L"app_proxy.profile"), 0, 0, 14, 12, 378, 19);
		profileCombo = dialog.Add(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, profileId, 14, 34, 382, 176);
		dialog.Add(L"STATIC", Localization::Get(L"app_proxy.node"), 0, 0, 14, 70, 378, 19);
		nodeCombo = dialog.Add(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, nodeId, 14, 92, 382, 176);
		if (!notice.IsEmpty()) dialog.Add(L"STATIC", notice, SS_NOPREFIX, 103, 14, 124, 382, 46);
		if (restart) dialog.Button(Localization::Get(L"app_proxy.restart_apply"), restartId, 14, buttonY, 160);
		dialog.Button(Localization::Get(L"app_proxy.apply"), IDOK, 216, buttonY, 84);
		dialog.Button(Localization::Get(L"app_proxy.cancel"), IDCANCEL, 312, buttonY, 84);
		int selected = 0;
		for (size_t i = 0; i < profiles.size(); ++i)
		{
			::SendMessageW(profileCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)profiles[i]));
			if (profiles[i].CompareNoCase(current.strName) == 0) selected = static_cast<int>(i);
		}
		::SendMessageW(profileCombo, CB_SETCURSEL, selected, 0);
		updateNodes();
	};
	CString chosenProfile, chosenNode;
	dialog.command = [&](UINT id, UINT notification) {
		if (id == profileId && notification == CBN_SELCHANGE) updateNodes();
		if ((id != IDOK && (id != restartId || !restart)) || !dialog.GetDlgItem(id)->IsWindowEnabled()) return false;
		const auto index = static_cast<size_t>(::SendMessageW(profileCombo, CB_GETCURSEL, 0, 0));
		const auto nodeIndex = static_cast<size_t>(::SendMessageW(nodeCombo, CB_GETCURSEL, 0, 0));
		if (index >= profiles.size() || (subscription && nodeIndex >= nodeNames.size())) return true;
		chosenProfile = profiles[index];
		chosenNode = subscription ? nodeNames[nodeIndex] : CString();
		if (restart) *restart = id == restartId;
		dialog.EndDialog(IDOK);
		return true;
	};
	if (dialog.DoModal() != IDOK) return false;
	if (AppProxyBinding::MakeTarget(chosenProfile, chosenNode, target)) return true;
	MessageBox(Localization::Get(L"app_proxy.invalid_target"), Localization::Get(L"app_proxy.fixed"),
		MB_OK | MB_ICONWARNING);
	return false;
}

void CPage1::GetSavedProfileNames(std::vector<CString>& names)
{
	m_profileStore.ListNames(names);
}

CString CPage1::GetCustomGroupName() const
{
	CString custom = g_ini.GetString(L"options", L"CustomGroupName");
	custom.Trim();
	if (custom.IsEmpty())
		return Localization::Get(L"profile.group_custom");
	return custom;
}

void CPage1::SetCustomGroupName(const CString& name)
{
	CString clean = name;
	clean.Trim();
	clean.Replace(_T("\r"), _T(""));
	clean.Replace(_T("\n"), _T(""));
	g_ini.SetString(L"options", L"CustomGroupName", clean);
	if (g_MainTab)
	{
		if (CPage3* page3 = g_MainTab->GetPage3())
			page3->RefreshQuickProfileCombo();
	}
}

BOOL CPage1::ClassifyProfile(
	LPCTSTR profileName,
	bool& outIsDirect,
	bool& outIsSubscription,
	bool& outIsCustom,
	CString& outTypeTag) const
{
	outIsDirect = false;
	outIsSubscription = false;
	outIsCustom = false;
	outTypeTag.Empty();
	if (!profileName || !profileName[0])
		return FALSE;

	CfgProxyItem item;
	item.strName = profileName;
	if (!m_profileStore.Load(item))
		return FALSE;

	if (item.bSubscription)
	{
		outIsSubscription = true;
		outTypeTag = Localization::Get(L"profile.tag_subscription");
		return TRUE;
	}
	if (item.bChain)
	{
		outTypeTag = Localization::Get(L"profile.tag_chain");
		return TRUE;
	}
	if (item.bVmess)
	{
		outIsCustom = true;
		outTypeTag = L"VMESS";
		return TRUE;
	}
	const int type = item.pi.GetProxyType();
	if (type == PROXYTYPE_NOPROXY)
	{
		outIsDirect = true;
		outTypeTag = Localization::Get(L"profile.tag_direct");
		return TRUE;
	}
	outIsCustom = true;
	outTypeTag = (type == PROXYTYPE_SSH) ? L"SSH" : (type == PROXYTYPE_SOCKS5 ? L"SOCKS5" : L"HTTP");
	return TRUE;
}

BOOL CPage1::GetSubscriptionProbeInfo(
	LPCTSTR profileName,
	std::string& outCachePathUtf8,
	uint16_t& outLiveApiPort,
	std::string& outLiveApiSecret) const
{
	outCachePathUtf8.clear();
	outLiveApiPort = 0;
	outLiveApiSecret.clear();
	if (!profileName || !profileName[0])
		return FALSE;

	CfgProxyItem item;
	item.strName = profileName;
	if (!m_profileStore.Load(item) || !item.bSubscription || item.subscription.id.empty())
		return FALSE;

	const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
	const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
		std::wstring(static_cast<LPCWSTR>(cfgDir)), item.subscription.id);
	if (cachePath.empty() || GetFileAttributesW(cachePath.c_str()) == INVALID_FILE_ATTRIBUTES)
		return FALSE;

	outCachePathUtf8 = VmessUi::ToUtf8(CString(cachePath.c_str()));
	if (outCachePathUtf8.empty())
		return FALSE;

	if (m_vmessCore)
		m_vmessCore->TryGetActiveSubscriptionController(outCachePathUtf8, outLiveApiPort, outLiveApiSecret);
	return TRUE;
}

void CPage1::GetCustomProfileProbeSpec(
	std::vector<Vmess::CustomMihomoProbeEntry>& outMihomoEntries,
	std::vector<NativeProbeRoute>& outNativeRoutes) const
{
	outMihomoEntries.clear();
	outNativeRoutes.clear();

	auto tryConvertMihomoSingle = [](const CfgProxyItem& item, const CString& name, Vmess::CustomMihomoProbeEntry& out) -> bool {
		if (item.bVmess)
		{
			out = Vmess::CustomMihomoProbeEntry();
			out.type = Vmess::CustomMihomoProbeEntry::VMESS;
			out.name = VmessUi::ToUtf8(name);
			out.vmess = item.vmess;
			return true;
		}
		if (item.bChain || item.bSubscription || item.nTransportMode == PROXY_TRANSPORT_GONC_TLS_PSK)
			return false;
		ProxyInfo pi = item.pi;
		const int type = pi.GetProxyType();
		if (type != PROXYTYPE_SOCKS5 && type != PROXYTYPE_HTTP11 && type != PROXYTYPE_HTTP10)
			return false;
		out = Vmess::CustomMihomoProbeEntry();
		out.type = (type == PROXYTYPE_SOCKS5) ? Vmess::CustomMihomoProbeEntry::SOCKS5 : Vmess::CustomMihomoProbeEntry::HTTP;
		out.name = VmessUi::ToUtf8(name);
		CString h(pi.strProxyHost.szbuf);
		h.Trim();
		out.host = VmessUi::ToUtf8(h);
		out.port = static_cast<uint16_t>(pi.nProxyPort);
		out.username = VmessUi::ToUtf8(CString(pi.strProxyUser.szbuf));
		out.password = VmessUi::ToUtf8(CString(pi.strProxyPass.szbuf));
		return true;
	};

	std::vector<CustomProfileEntry> entries;
	GetCustomProfiles(entries);
	for (size_t i = 0; i < entries.size(); ++i)
	{
		CfgProxyItem item;
		item.strName = entries[i].name;
		if (!m_profileStore.Load(item))
			continue;

		if (item.bChain)
		{
			if (item.chainHops.size() < 2)
				continue;
			Vmess::CustomMihomoProbeEntry chainEntry;
			chainEntry.type = Vmess::CustomMihomoProbeEntry::CHAIN;
			chainEntry.name = VmessUi::ToUtf8(entries[i].name);
			bool allMihomo = true;
			for (size_t h = 0; h < item.chainHops.size(); ++h)
			{
				CfgProxyItem hopCfg;
				hopCfg.strName = item.chainHops[h];
				Vmess::CustomMihomoProbeEntry hopEntry;
				if (!m_profileStore.Load(hopCfg) || !tryConvertMihomoSingle(hopCfg, item.chainHops[h], hopEntry))
				{
					allMihomo = false;
					break;
				}
				chainEntry.chainHops.push_back(hopEntry);
			}
			if (allMihomo)
			{
				outMihomoEntries.push_back(chainEntry);
			}
			else
			{
				NativeProbeRoute route;
				route.profileName = entries[i].name;
				CString errKey, errName;
				if (m_profileStore.ResolveChain(item.chainHops, route.chain, errKey, errName) && route.chain.size() >= 2)
				{
					route.firstHop = route.chain[0];
					outNativeRoutes.push_back(route);
				}
			}
			continue;
		}

		Vmess::CustomMihomoProbeEntry singleEntry;
		if (tryConvertMihomoSingle(item, entries[i].name, singleEntry))
		{
			outMihomoEntries.push_back(singleEntry);
			continue;
		}

		NativeProbeRoute route;
		route.profileName = entries[i].name;
		route.firstHop = item.pi;
		route.firstHop.szItemName = entries[i].name;
		route.firstHop.reserved = (item.nTransportMode == PROXY_TRANSPORT_GONC_TLS_PSK)
			? PROXY_TRANSPORT_GONC_TLS_PSK : PROXY_TRANSPORT_PLAIN;
		SecureZeroMemory(route.firstHop.strTransportPsk.szbuf, sizeof(route.firstHop.strTransportPsk.szbuf));
		if (route.firstHop.GetProxyType() == PROXYTYPE_SSH)
		{
			if (!SshProfile::ValidFingerprint(item.strTransportPsk) ||
				!SshProfile::Encode(item.strTransportPsk, route.firstHop.strTransportPsk.szbuf))
			{
				continue;
			}
		}
		else if (route.firstHop.reserved == PROXY_TRANSPORT_GONC_TLS_PSK)
		{
			const int required = WideCharToMultiByte(CP_UTF8, 0, item.strTransportPsk,
				item.strTransportPsk.GetLength(), NULL, 0, NULL, NULL);
			if (required <= 0 || required >= static_cast<int>(sizeof(route.firstHop.strTransportPsk.szbuf)))
				continue;
			WideCharToMultiByte(CP_UTF8, 0, item.strTransportPsk, item.strTransportPsk.GetLength(),
				route.firstHop.strTransportPsk.szbuf, required, NULL, NULL);
			route.firstHop.strTransportPsk.szbuf[required] = '\0';
		}
		outNativeRoutes.push_back(route);
	}
}

void CPage1::GetCustomProfiles(std::vector<CustomProfileEntry>& outEntries) const
{
	outEntries.clear();
	std::vector<CString> names;
	m_profileStore.ListNames(names);
	for (const auto& name : names)
	{
		if (name.IsEmpty())
			continue;
		bool isDirect = false, isSub = false, isCustom = false;
		CString typeTag;
		if (ClassifyProfile(name, isDirect, isSub, isCustom, typeTag) && isCustom)
		{
			CustomProfileEntry entry;
			entry.name = name;
			entry.typeTag = typeTag;
			outEntries.push_back(entry);
		}
	}
}

void CPage1::GetChainGroups(std::vector<ChainProfileGroup>& groups) const
{
	m_profileStore.ListChainGroups(groups);
	for (auto& group : groups)
		if (group.name.IsEmpty())
			group.name = Localization::Get(L"profile.chain_default_group");
}

bool CPage1::GetProfileChainGroup(LPCTSTR profile, CString& group) const
{
	CfgProxyItem item{};
	item.strName = profile;
	if (item.strName.IsEmpty()) return false;
	const CString type = g_ini.GetString(ProfileIniSection::FromName(item.strName), L"Type");
	if ((type.CompareNoCase(L"CHAIN") && type.CompareNoCase(L"MIHOMO_CHAIN")) ||
		!m_profileStore.Load(item) || !item.bChain)
		return false;
	group = item.chainGroup;
	return true;
}

void CPage1::GetChainGroupMembers(const CString& group, std::vector<CString>& profiles) const
{
	profiles.clear();
	std::vector<CString> names;
	m_profileStore.ListNames(names);
	for (const auto& name : names)
	{
		CString id;
		if (GetProfileChainGroup(name, id) && id == group)
			profiles.push_back(name);
	}
}

CString CPage1::DescribeSavedChain(const CString& profile) const
{
	CfgProxyItem item{};
	item.strName = profile;
	if (!m_profileStore.Load(item) || !item.bChain) return {};
	CString text;
	for (size_t i = 0; i < item.chainHops.size(); ++i)
	{
		if (i) text += L"\r\n";
		text += Localization::Get(i == 0 ? L"chain.hop_entry" : i + 1 == item.chainHops.size() ? L"chain.hop_exit" : L"chain.hop_relay");
		text += L"  " + item.chainHops[i];
		if (i < item.chainNodes.size() && !item.chainNodes[i].IsEmpty()) text += L" · " + item.chainNodes[i];
	}
	return text;
}

BOOL CPage1::TryRememberedChain(const ChainProfileGroup& group)
{
	CfgProxyItem item{};
	item.strName = group.last;
	ResolvedProxyChain route;
	CString error, name;
	if (item.strName.IsEmpty() || !m_profileStore.Load(item) || !item.bChain || item.chainGroup != group.id ||
		!m_profileStore.ResolveProfileChain(item, route, error, name))
		return FALSE;
	return SwitchToSavedProfile(group.last, TRUE, FALSE);
}

namespace
{
class CRenameCustomGroupDialog : public CDialog
{
public:
	CRenameCustomGroupDialog(const CString& initialName, CWnd* parent,
		LPCTSTR title = L"profile.rename_custom_group_title",
		LPCTSTR prompt = L"profile.rename_custom_group_prompt")
		: m_name(initialName), m_title(title), m_label(prompt)
	{
		struct TemplateData
		{
			DLGTEMPLATE dlg;
			WORD menu;
			WORD wndClass;
			WORD title;
		};
		static TemplateData tmpl = {};
		tmpl.dlg.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
		tmpl.dlg.cx = 220;
		tmpl.dlg.cy = 84;
		InitModalIndirect(&tmpl.dlg, parent);
	}
	CString m_name;

protected:
	BOOL OnInitDialog() override
	{
		CDialog::OnInitDialog();
		SetWindowText(Localization::Get(m_title));
		UiTheme::CreateUiFont(m_font, m_hWnd, 9, FW_NORMAL);
		m_bgBrush.CreateSolidBrush(UiTheme::PageBackground());

		const int w = UiTheme::ScaleForWindow(m_hWnd, 380);
		const int h = UiTheme::ScaleForWindow(m_hWnd, 152);
		SetWindowPos(NULL, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
		CenterWindow(GetParent());

		CRect rc;
		GetClientRect(&rc);
		const int pad = UiTheme::ScaleForWindow(m_hWnd, 14);
		const int labelH = UiTheme::ScaleForWindow(m_hWnd, 20);
		const int editH = UiTheme::ScaleForWindow(m_hWnd, 26);
		const int btnW = UiTheme::ScaleForWindow(m_hWnd, 80);
		const int btnH = UiTheme::ScaleForWindow(m_hWnd, 28);

		m_prompt.Create(Localization::Get(m_label),
			WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
			CRect(pad, pad, rc.Width() - pad, pad + labelH), this, 0x2471);
		m_prompt.SetFont(&m_font);

		const int editTop = pad + labelH + UiTheme::ScaleForWindow(m_hWnd, 6);
		m_edit.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
			CRect(pad, editTop, rc.Width() - pad, editTop + editH), this, 0x2472);
		m_edit.SetFont(&m_font);
		m_edit.SetWindowText(m_name);
		m_edit.SetSel(0, -1);

		const int btnTop = rc.Height() - pad - btnH;
		m_btnCancel.Create(Localization::Get(L"common.cancel"),
			WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
			CRect(rc.Width() - pad - btnW, btnTop, rc.Width() - pad, btnTop + btnH), this, IDCANCEL);
		m_btnCancel.SetFont(&m_font);
		m_btnCancel.SetVisualStyle(CModernButton::STYLE_SECONDARY);
		m_btnCancel.SetBackdropColor(UiTheme::PageBackground());

		m_btnOk.Create(Localization::Get(L"common.ok"),
			WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
			CRect(rc.Width() - pad - btnW * 2 - UiTheme::ScaleForWindow(m_hWnd, 8), btnTop,
				rc.Width() - pad - btnW - UiTheme::ScaleForWindow(m_hWnd, 8), btnTop + btnH), this, IDOK);
		m_btnOk.SetFont(&m_font);
		m_btnOk.SetVisualStyle(CModernButton::STYLE_PRIMARY);
		m_btnOk.SetBackdropColor(UiTheme::PageBackground());

		m_edit.SetFocus();
		return FALSE;
	}
	void OnOK() override
	{
		m_edit.GetWindowText(m_name);
		m_name.Trim();
		CDialog::OnOK();
	}
	afx_msg HBRUSH OnCtlColor(CDC* pDC, CWnd* pWnd, UINT nCtlColor)
	{
		if (nCtlColor == CTLCOLOR_DLG || nCtlColor == CTLCOLOR_STATIC)
		{
			pDC->SetBkColor(UiTheme::PageBackground());
			pDC->SetTextColor(UiTheme::TextPrimary());
			return static_cast<HBRUSH>(m_bgBrush.GetSafeHandle());
		}
		return CDialog::OnCtlColor(pDC, pWnd, nCtlColor);
	}
	DECLARE_MESSAGE_MAP()

private:
	CString m_title, m_label;
	CFont m_font;
	CBrush m_bgBrush;
	CStatic m_prompt;
	CSoftEdit m_edit;
	CModernButton m_btnOk;
	CModernButton m_btnCancel;
};

BEGIN_MESSAGE_MAP(CRenameCustomGroupDialog, CDialog)
	ON_WM_CTLCOLOR()
END_MESSAGE_MAP()
}

void CPage1::OnRenameCustomGroup()
{
	CRenameCustomGroupDialog dlg(GetCustomGroupName(), this);
	if (dlg.DoModal() == IDOK)
		SetCustomGroupName(dlg.m_name);
}

void CPage1::RefreshChainGroupCombo()
{
	GetChainGroups(m_chainGroups);
	UpdateProfileTag();
}

void CPage1::OnScopeDropdown()
{
	std::vector<CString> names;
	if (!m_profileStore.ListNames(names)) return;
	GetChainGroups(m_chainGroups);
	m_syncingScope = true;
	m_configScope.ResetContent();
	m_configScope.ClearEntries();
	m_scopeProfiles.clear();
	m_scopeGroups.clear();
	for (const auto& name : names)
	{
		const CString kind = g_ini.GetString(ProfileIniSection::FromName(name), L"Type");
		if (kind.CompareNoCase(L"CHAIN") == 0 || kind.CompareNoCase(L"MIHOMO_CHAIN") == 0) continue;
		const int row = m_configScope.AddString(name);
		if (row < 0) continue;
		m_configScope.SetItemData(row, m_scopeProfiles.size());
		m_scopeProfiles.push_back(name);
		CfgProxyItem item{};
		item.strName = name;
		m_profileStore.Load(item);
		CProfileCombo::Entry entry;
		if (item.bSubscription)
		{
			entry.tag = Localization::Get(L"profile.tag_subscription");
			entry.detail = VmessUi::FromUtf8(item.subscription.selectedNode);
			entry.accent = TRUE;
		}
		else if (item.pi.GetProxyType() == PROXYTYPE_NOPROXY && !item.bVmess)
			entry.tag = Localization::Get(L"profile.tag_direct");
		else
		{
			entry.tag = item.bVmess ? CString(L"VMESS") : CString(item.pi.strProxyType);
			entry.detail.Format(L"%s:%d", (LPCTSTR)CString(item.pi.strProxyHost), item.pi.nProxyPort);
			entry.accent = item.bVmess;
		}
		m_configScope.SetEntry(name, entry);
	}
	for (const auto& group : m_chainGroups)
	{
		CString display = group.name;
		for (int n = 2; m_configScope.FindStringExact(-1, display) != CB_ERR; ++n)
			display.Format(L"%s (%d)", (LPCTSTR)group.name, n);
		const int row = m_configScope.AddString(display);
		if (row < 0) continue;
		m_configScope.SetItemData(row, m_scopeProfiles.size() + m_scopeGroups.size());
		m_scopeGroups.push_back(group.id);
		CProfileCombo::Entry entry;
		entry.tag = Localization::Get(L"experience.chain_group");
		entry.accent = TRUE;
		m_configScope.SetEntry(display, entry);
	}
	m_syncingScope = false;
	UpdateProfileTag();
}

void CPage1::OnScopeNameEdited()
{
	if (m_loadingProfile || m_syncingScope || m_chainMode || m_bIsTesting) return;
	CString name;
	m_configScope.GetWindowText(name);
	m_loadingProfile = TRUE;
	m_cfgls.SetCurSel(-1);
	m_cfgls.SetWindowText(name);
	m_loadingProfile = FALSE;
	OnCbnEditchangeComboCfgs();
}

void CPage1::OnScopeSelected()
{
	const int row = m_configScope.GetCurSel();
	if (m_loadingProfile || m_bIsTesting || row == CB_ERR) return;
	const DWORD_PTR index = m_configScope.GetItemData(row);
	if (index < m_scopeProfiles.size())
	{
		const CString profile = m_scopeProfiles[index];
		SelectProfileFromDisk(profile);
	}
	else if (index - m_scopeProfiles.size() < m_scopeGroups.size())
	{
		const CString group = m_scopeGroups[index - m_scopeProfiles.size()];
		if (!m_chainMode || m_chainGroup != group) SelectChainGroup(group);
	}
	UpdateProfileTag();
}

void CPage1::SelectChainGroup(const CString& id)
{
	const CString groupId = id;
	if (!ConfirmDiscardUnsavedChanges())
	{
		UpdateProfileTag();
		return;
	}
	GetChainGroups(m_chainGroups);
	const auto group = std::find_if(m_chainGroups.begin(), m_chainGroups.end(),
		[&](const ChainProfileGroup& item) { return item.id == groupId; });
	if (group == m_chainGroups.end()) return;
	std::vector<CString> profiles;
	GetChainGroupMembers(groupId, profiles);
	const auto remembered = std::find(profiles.begin(), profiles.end(), group->last);
	if (remembered != profiles.end()) LoadProfileByName(*remembered);
	else if (!profiles.empty()) LoadProfileByName(profiles.front());
	else
	{
		UILoadCfg(NULL);
		m_chainGroup = groupId;
		m_emptyChainGroup = true;
		m_loadingProfile = TRUE;
		m_cfgls.SetCurSel(-1);
		m_cfgls.SetWindowText(Localization::Get(L"profile.chain_empty_group"));
		m_loadingProfile = FALSE;
		m_draftProfileName.Empty();
		SetChainMode(TRUE);
		SetProfileDirty(FALSE);
		SetRuntimeDirty(FALSE);
	}
	RefreshChainGroupCombo();
}

void CPage1::OnChainGroupOperation(bool create, LPCTSTR groupId, CWnd* owner, CString* savedId)
{
	std::vector<ChainProfileGroup> groups;
	GetChainGroups(groups);
	ChainProfileGroup group;
	for (const auto& entry : groups)
		if (!create && entry.id == (groupId ? CString(groupId) : m_chainGroup)) group = entry;
	CRenameCustomGroupDialog dialog(group.name, owner ? owner : this,
		create ? L"profile.chain_new_group" : L"profile.chain_rename_group", L"profile.chain_group_prompt");
	if (dialog.DoModal() != IDOK || dialog.m_name.IsEmpty()) return;
	if (create)
	{
		std::string id;
		if (!Vmess::GenerateRandomHex(16, id)) return;
		group.id = VmessUi::FromUtf8(id);
	}
	group.name = dialog.m_name;
	for (const auto& entry : groups)
		if (entry.id != group.id && entry.name.CompareNoCase(group.name) == 0)
		{
			ShowProfileNotice(Localization::Get(L"profile.chain_group_save_failed"), nullptr, CStatusLabel::TONE_DANGER);
			return;
		}
	if (!m_profileStore.SaveChainGroup(group))
	{
		ShowProfileNotice(Localization::Get(L"profile.chain_group_save_failed"), nullptr, CStatusLabel::TONE_DANGER);
		return;
	}
	if (savedId) *savedId = group.id;
	RefreshChainGroupCombo();
	if (!create && m_lastRunningIsChain && IsProxyRunning() && m_runningChainProfile.chainGroup == group.id)
	{
		m_runningChainGroupName = group.name;
		if (CWnd* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
	}
	if (g_MainTab) g_MainTab->GetPage3()->RefreshQuickProfileCombo();
}

void CPage1::OnRenameProfile()
{
	const CString oldName = m_loadedProfileName;
	if (oldName.IsEmpty() || m_bIsTesting || m_subRefreshQuery.HasPendingResult()) return;
	CRenameCustomGroupDialog dialog(oldName, this, L"profile.rename", L"profile.rename_prompt");
	if (dialog.DoModal() != IDOK || dialog.m_name.IsEmpty() || dialog.m_name == oldName ||
		!ConfirmDiscardUnsavedChanges()) return;

	const CString& newName = dialog.m_name;
	if (!m_profileStore.Rename(oldName, newName))
	{
		const CString reason = ConfigStorage::ErrorText(GetLastError());
		ShowProfileNotice(Localization::Get(L"profile.rename_failed"), reason, CStatusLabel::TONE_DANGER);
		return;
	}
	const auto rename = [&](CString& name) {
		if (name.CompareNoCase(oldName) != 0) return false;
		name = newName;
		return true;
	};
	if (m_vmessCore)
	{
		const std::string active = m_vmessCore->GetSnapshot().activeProfileName;
		m_vmessCore->RenameProfile(VmessUi::FromUtf8(active).CompareNoCase(oldName) == 0 ?
			active : VmessUi::ToUtf8(oldName), VmessUi::ToUtf8(newName));
	}
	const bool runningRenamed = rename(m_lastRunningProfileName);
	rename(m_lastRunningSubName);
	rename(m_runningChainProfile.strName);
	for (size_t i = 0; i < m_runningChainProfile.chainHops.size(); ++i)
	{
		if (rename(m_runningChainProfile.chainHops[i]) && i < m_runningChainNodes.size())
		{
			auto& node = m_runningChainNodes[i];
			rename(node.source.IsEmpty() ? node.name : node.source);
		}
	}
	const BOOL runtimeWasDirty = m_runtimeDirty;
	m_loadedProfileName = newName;
	m_draftProfileName = newName;
	RefreshProfileNames();
	LoadProfileByName(newName);
	if (g_MainTab)
	{
		if (runningRenamed && IsProxyRunning())
		{
			SetRuntimeDirty(runtimeWasDirty);
			g_MainTab->SetRunningProfile(newName, TRUE);
			g_MainTab->GetPage3()->OnTimezoneRouteChanged();
		}
		auto* apps = g_MainTab->GetPage3();
		apps->RenameChainMeasurement(oldName, newName);
		apps->InvalidateLatencyCache();
		apps->RefreshQuickProfileCombo();
	}
	if (CWnd* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
}

void CPage1::OnCopyChain()
{
	const CString base = GetCurrentProfileName();
	if (base.IsEmpty() || !m_chainMode) return;
	std::vector<CString> names;
	if (!m_profileStore.ListNames(names)) return;
	const CString copyBase = base + Localization::Get(L"profile.chain_copy_suffix");
	CString name = copyBase;
	for (int i = 2; std::any_of(names.begin(), names.end(), [&](const CString& saved) {
		return saved.CompareNoCase(name) == 0;
	}); ++i)
		name.Format(L"%s %d", (LPCTSTR)copyBase, i);
	CfgProxyItem copy{};
	copy.strName = name;
	UIGetCfg(&copy);
	if (!m_profileStore.Save(copy, true))
	{
		const CString reason = ConfigStorage::ErrorText(GetLastError());
		ShowProfileNotice(Localization::Get(L"profile.save_failed_title"), reason, CStatusLabel::TONE_DANGER);
		return;
	}
	if (!RefreshProfileNames() || !LoadProfileByName(name)) return;
	if (g_MainTab) g_MainTab->GetPage3()->RefreshQuickProfileCombo();
}

void CPage1::OnMoveChain()
{
	OnManageChainGroups();
}

bool CPage1::MoveSavedChain(const CString& profile, const CString& groupId)
{
	if (!m_profileStore.MoveChainToGroup(profile, groupId))
	{
		MessageBox(Localization::Get(L"experience.move_failed"), Localization::Get(L"experience.manage"), MB_OK | MB_ICONWARNING);
		return false;
	}
	if (m_loadedProfileName.CompareNoCase(profile) == 0) m_chainGroup = groupId;
	if (m_lastRunningIsChain && m_lastRunningProfileName.CompareNoCase(profile) == 0 && IsProxyRunning())
	{
		m_runningChainProfile.chainGroup = groupId;
		std::vector<ChainProfileGroup> groups;
		GetChainGroups(groups);
		for (const auto& group : groups)
			if (group.id == groupId) m_runningChainGroupName = group.name;
		m_profileStore.RememberChain(profile);
		if (CWnd* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED);
	}
	RefreshChainGroupCombo();
	if (g_MainTab)
	{
		auto* apps = g_MainTab->GetPage3();
		apps->InvalidateLatencyCache();
		apps->RefreshQuickProfileCombo();
	}
	return true;
}

void CPage1::OnManageChainGroups()
{
	if (m_bIsTesting) return;
	std::vector<ChainProfileGroup> groups;
	std::vector<CString> profiles;
	CString selectedGroup = m_chainGroup;
	std::vector<CString> destinations;
	CExperienceDialog dialog(this, Localization::Get(L"experience.manage"), 525, 364);
	auto select = [&](UINT id) { return (int)dialog.SendDlgItemMessage(id, CB_GETCURSEL); };
	auto add = [&](UINT id, const CString& name) {
		dialog.SendDlgItemMessage(id, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)name));
	};
	auto buttons = [&] {
		dialog.Enable(0x3006, select(0x3004) >= 0 && select(0x3005) >= 0);
	};
	auto redraw = [&] {
		GetChainGroups(groups);
		dialog.SendDlgItemMessage(0x3001, CB_RESETCONTENT);
		dialog.SendDlgItemMessage(0x3004, CB_RESETCONTENT);
		dialog.SendDlgItemMessage(0x3005, CB_RESETCONTENT);
		destinations.clear();
		int current = 0;
		for (size_t i = 0; i < groups.size(); ++i)
		{
			add(0x3001, groups[i].name);
			if (groups[i].id == selectedGroup) current = (int)i;
			else { destinations.push_back(groups[i].id); add(0x3005, groups[i].name); }
		}
		dialog.SendDlgItemMessage(0x3001, CB_SETCURSEL, current);
		GetChainGroupMembers(selectedGroup, profiles);
		CString list;
		for (const auto& profile : profiles)
		{
			add(0x3004, profile);
			if (!list.IsEmpty()) list += L"\r\n";
			list += profile;
			if (IsProxyRunning() && m_lastRunningProfileName.CompareNoCase(profile) == 0)
				list += L"  ·  " + Localization::Get(L"experience.in_use");
		}
		dialog.SetDlgItemText(0x3007, list.IsEmpty() ? Localization::Get(L"profile.chain_empty_group") : list);
		if (!profiles.empty()) dialog.SendDlgItemMessage(0x3004, CB_SETCURSEL, 0);
		buttons();
	};
	dialog.initialize = [&] {
		const DWORD combo = WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST;
		dialog.Add(L"STATIC", Localization::Get(L"experience.group"), SS_NOPREFIX, 0, 14, 12, 245, 19);
		dialog.Add(L"COMBOBOX", L"", combo, 0x3001, 14, 35, 245, 215);
		dialog.Button(Localization::Get(L"experience.new_group"), 0x3002, 270, 34, 119);
		dialog.Button(Localization::Get(L"experience.rename"), 0x3003, 398, 34, 112);
		dialog.Add(L"EDIT", L"", WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY, 0x3007, 14, 76, 496, 152);
		dialog.Add(L"STATIC", Localization::Get(L"experience.chain"), SS_NOPREFIX, 0, 14, 241, 202, 19);
		dialog.Add(L"STATIC", Localization::Get(L"experience.target_group"), SS_NOPREFIX, 0, 224, 241, 183, 19);
		dialog.Add(L"COMBOBOX", L"", combo, 0x3004, 14, 262, 202, 160);
		dialog.Add(L"COMBOBOX", L"", combo, 0x3005, 224, 262, 183, 160);
		dialog.Button(Localization::Get(L"experience.move"), 0x3006, 416, 261, 94);
		dialog.Button(Localization::Get(L"experience.close"), IDCANCEL, 416, 321, 94);
		redraw();
	};
	dialog.command = [&](UINT id, UINT notification) {
		if (id == 0x3001 && notification == CBN_SELCHANGE)
		{
			const int current = select(id);
			if (current >= 0 && current < (int)groups.size()) { selectedGroup = groups[current].id; redraw(); }
		}
		else if ((id == 0x3004 || id == 0x3005) && notification == CBN_SELCHANGE) buttons();
		else if (id == 0x3002 || id == 0x3003)
		{
			OnChainGroupOperation(id == 0x3002, selectedGroup, &dialog, &selectedGroup);
			redraw();
		}
		else if (id == 0x3006)
		{
			const int chain = select(0x3004), target = select(0x3005);
			if (chain >= 0 && chain < (int)profiles.size() && target >= 0 && target < (int)destinations.size())
			{
				const CString profile = profiles[chain];
				const CString destination = destinations[target];
				if (MoveSavedChain(profile, destination)) selectedGroup = destination;
				redraw();
			}
		}
		else return false;
		return true;
	};
	dialog.DoModal();
}

void CPage1::SetProfileDirty(BOOL dirty)
{
	m_profileDirty = dirty;
	if (m_OK.GetSafeHwnd())
		UpdateProxyStateUi();
	else if (m_btnSaveProfile.GetSafeHwnd())
		m_btnSaveProfile.EnableWindow(dirty);

	if (!m_bIsTesting && m_staticTestProxy.GetSafeHwnd())
		UpdateProxyTestStatus();
}

void CPage1::SetRuntimeDirty(BOOL dirty)
{
	m_runtimeDirty = IsProxyRunning() ? dirty : FALSE;
	if (!m_bIsTesting && m_staticTestProxy.GetSafeHwnd())
		UpdateProxyTestStatus();
	if (m_OK.GetSafeHwnd())
		UpdateProxyStateUi();
}

void CPage1::OnProfileFieldChanged()
{
	// SetWindowText sends EN_CHANGE while UILoadCfg is still populating controls.
	// Normalize only the complete profile, never a mixture of old and new fields.
	if (m_loadingProfile) return;
	if (!m_bIsTesting) ClearChainProgress();
	UpdateTransportEnable();
	SetProfileDirty(TRUE);
	SetRuntimeDirty(TRUE);
}

void CPage1::OnProtocolChanged()
{
    // A TLS PSK and an SSH host-key pin have different meanings.
    const bool wasSsh = m_editTransportPsk.GetPasswordChar() == 0;
    const CString protocol = GetSelectedProtocolType();
    ProxyInfo selectedProxy;
    selectedProxy.strProxyType = protocol;
    // Apply the default on a protocol selection, not on every UI refresh,
    // so users can still explicitly choose to allow direct UDP traffic.
    if (!m_loadingProfile && m_cbProxyType.GetCurSel() != CB_ERR &&
        protocol != L"VMESS" && protocol != L"SUBSCRIPTION" &&
        !ProxyTransportPolicy::SupportsUdpProxy(selectedProxy.GetProxyType()))
        m_btnBlockUDP.SetCheck(BST_CHECKED);
    if (wasSsh || protocol == L"SSH") m_editTransportPsk.SetWindowText(L"");
    if (wasSsh != (protocol == L"SSH")) {
        if (m_sshAuth.IsKey()) m_edit_Pass.SetWindowText(L"");
        m_sshAuth.Load(NULL);
    }
    if (protocol == L"SSH") {
        m_advancedOpen = TRUE; UpdateAdvancedCaption();
        CString port; m_edit_Port.GetWindowText(port);
        if (port.IsEmpty() || port == L"7890" || port == L"1080" || port == L"8080") m_edit_Port.SetWindowText(L"22");
    } else if (protocol == L"VMESS") {
        CString port; m_edit_Port.GetWindowText(port);
        if (port.IsEmpty() || port == L"7890" || port == L"1080" || port == L"8080" || port == L"22")
            m_edit_Port.SetWindowText(L"443");
    }
    OnProfileFieldChanged(); LayoutSettingsPage();
}

void CPage1::OnSshAuthChanged()
{
    if (m_loadingProfile) return;
    m_edit_Pass.SetWindowText(L""); // Password and private-key passphrase are separate credentials.
    UpdateTransportEnable(); LayoutSettingsPage(); OnProfileFieldChanged();
}

void CPage1::OnImportSshKey()
{
    if (m_sshAuth.Import()) OnProfileFieldChanged();
}

void CPage1::UpdateTransportEnable()
{
	if (!m_editTransportPsk.GetSafeHwnd() || !m_cbTransport.GetSafeHwnd())
		return;
	CString proxyType = GetSelectedProtocolType();
	const int typeIndex = m_cbProxyType.GetCurSel();
	ProxyInfo selectedProxy;
	selectedProxy.strProxyType = proxyType;
	const int selectedProxyType = selectedProxy.GetProxyType();
    const BOOL ssh = selectedProxyType == PROXYTYPE_SSH;
	const BOOL vmess = !m_chainMode && proxyType.CompareNoCase(_T("VMESS")) == 0;
	const BOOL sub = !m_chainMode && proxyType.CompareNoCase(_T("SUBSCRIPTION")) == 0;
	// A chain's own (hidden) server fields do not describe the route.
	const BOOL direct = !m_chainMode && proxyType.CompareNoCase(_T("NOPROXY")) == 0;
	const bool server = typeIndex != CB_ERR && (ssh || selectedProxyType == PROXYTYPE_SOCKS5 ||
		selectedProxyType == PROXYTYPE_HTTP10 || selectedProxyType == PROXYTYPE_HTTP11);
	const CString group = m_chainMode ? Localization::Get(L"page1.chain_group") :
		direct ? Localization::Get(L"page1.direct_group") :
		sub ? Localization::Get(L"page1.subscription_group") :
		vmess ? Localization::Get(L"page1.vmess_group") :
		server ? Localization::Format(L"page1.protocol_group", (LPCTSTR)proxyType) :
		Localization::Get(L"page1.proxy_group");
	const CString hint = m_chainMode ? Localization::Get(L"page1.chain_hint") :
		typeIndex == CB_ERR ? Localization::Get(L"profile.unsupported_type") :
		direct ? Localization::Get(L"page1.direct_hint") :
        vmess ? Localization::Get(L"vmess.hint") :
        sub ? Localization::Get(L"sub.hint") :
        ssh ? Localization::Get(L"page1.ssh_hint") :
		m_firstRunGuide ? Localization::Get(L"page1.first_run_hint") : CString();
	CString previousHint, previousGroup;
	GetDlgItemText(IDC_STATIC_UPSTREAM_HINT, previousHint);
	GetDlgItemText(IDC_STATIC_PROXY_GROUP, previousGroup);
	if (previousGroup != group) SetDlgItemText(IDC_STATIC_PROXY_GROUP, group);
	if (previousHint != hint) SetDlgItemText(IDC_STATIC_UPSTREAM_HINT, hint);
	m_edit_HostName.EnableWindow(!direct);
	m_edit_Port.EnableWindow(!direct);
	m_edit_User.EnableWindow(!direct);
	m_edit_Pass.EnableWindow(!direct);
	m_btnHookTCP.SetWindowText(Localization::Get(direct
		? _T("page1.direct_tcp") : _T("page1.proxy_tcp")));
	m_btnHookUDP.SetWindowText(Localization::Get(direct
		? _T("page1.direct_udp") : _T("page1.proxy_udp")));
	m_btnBlockUDP.SetWindowText(Localization::Get(direct
		? _T("page1.direct_block_udp") : _T("page1.block_udp")));
	m_btnBlockUDP.EnableWindow(!m_chainMode);
	if (m_chainMode)
	{
		m_btnHookUDP.SetCheck(BST_UNCHECKED);
		m_btnBlockUDP.SetCheck(BST_CHECKED);
	}
	const BOOL supportsSecureTransport =
		ProxyTransportPolicy::SupportsGoncTlsPsk(selectedProxyType);
	// Preserve an encrypted profile on unsupported hosts; never silently downgrade it.
	const BOOL supportsModules = ProxySupportsOptionalModules();
	if (direct || ssh || (typeIndex != CB_ERR && supportsModules && !supportsSecureTransport))
		m_cbTransport.SetCurSel(PROXY_TRANSPORT_PLAIN);
	m_cbTransport.EnableWindow(supportsModules && supportsSecureTransport);
	m_editTransportPsk.EnableWindow(ssh || (supportsModules && supportsSecureTransport &&
        m_cbTransport.GetCurSel() == PROXY_TRANSPORT_GONC_TLS_PSK));
    SetDlgItemText(IDC_STATIC_PSK_LABEL, Localization::Get(ssh ? L"ssh.host_key" : L"common.psk"));
    SetDlgItemText(IDC_STATIC_PASSWORD_LABEL, Localization::Get(ssh && m_sshAuth.IsKey() ? L"ssh.passphrase" : L"common.password"));
    const TCHAR passwordChar = ssh ? 0 : L'\x25cf';
    if (m_editTransportPsk.GetPasswordChar() != passwordChar) {
        m_editTransportPsk.SetPasswordChar(passwordChar); m_editTransportPsk.Invalidate();
    }
	if (m_btnHookUDP.GetSafeHwnd())
	{
		// UDP never goes through a chain.
		const BOOL supportsUdp = !m_chainMode &&
			typeIndex != CB_ERR && (vmess || sub || ProxyTransportPolicy::SupportsUdpProxy(selectedProxyType));
		if ((typeIndex != CB_ERR || m_chainMode) && !supportsUdp)
			m_btnHookUDP.SetCheck(BST_UNCHECKED);
		m_btnHookUDP.EnableWindow(supportsUdp);
	}
	UpdateProfileTag();
	if (previousHint != hint) LayoutSettingsPage();
}

void CPage1::OnDohPreset()
{
    // Presets only fill the existing fields; saving and applying remain explicit.
    static const struct { LPCWSTR labelKey; LPCWSTR url; LPCWSTR ips; } presets[] = {
        { L"page1.doh_preset_google", L"https://dns.google/dns-query", L"8.8.8.8, 8.8.4.4" },
        { L"page1.doh_preset_cloudflare", L"https://cloudflare-dns.com/dns-query", L"1.1.1.1, 1.0.0.1" },
        { L"page1.doh_preset_quad9", L"https://dns.quad9.net/dns-query", L"9.9.9.9, 149.112.112.112" },
        { L"page1.doh_preset_ali", L"https://dns.alidns.com/dns-query", L"223.5.5.5, 223.6.6.6" }
    };
    CModernPopupMenu menu;
    if (!menu.CreatePopupMenu()) return;
    for (UINT i = 0; i < _countof(presets); ++i)
        menu.AppendMenu(MF_STRING, i + 1, Localization::Get(presets[i].labelKey));
    CRect anchor;
    m_btnDohPreset.GetWindowRect(&anchor);
    const UINT selected = menu.TrackPopupMenu(TPM_RETURNCMD | TPM_LEFTALIGN | TPM_RIGHTBUTTON,
        anchor.left, anchor.bottom, this);
    if (!selected || selected > _countof(presets)) return;

    // Avoid handling a partial URL/IP pair through the EN_CHANGE callbacks.
    const BOOL wasLoading = m_loadingProfile;
    m_loadingProfile = TRUE;
    m_editDohUrl.SetWindowText(presets[selected - 1].url);
    m_editDohBootstrap.SetWindowText(presets[selected - 1].ips);
    m_loadingProfile = wasLoading;
    OnProfileFieldChanged();
}

void CPage1::OnDnsSettingsChanged()
{
	UpdateDnsRedirectEnable();
    OnProfileFieldChanged();
    LayoutSettingsPage();
    if (m_activeTab == 0 && m_btnDNSDoh.GetCheck() == BST_CHECKED) {
        // Reveal the expanded DNS settings using the page's existing scroll
        // position. Leave focus on the selected radio for keyboard navigation.
        CRect settings, bootstrap, client;
        m_btnDNSDoh.GetWindowRect(&settings);
        m_editDohBootstrap.GetWindowRect(&bootstrap);
        settings.UnionRect(settings, bootstrap);
        ScreenToClient(&settings);
        GetClientRect(&client);
        const int margin = UiTheme::ScaleForWindow(m_hWnd, 8);
        settings.InflateRect(0, margin);
        int next = m_scrollY;
        if (settings.bottom > client.bottom)
            next += settings.bottom - client.bottom;
        else if (settings.top < client.top)
            next += settings.top - client.top;
        SCROLLINFO info = { sizeof(info), SIF_ALL };
        GetScrollInfo(SB_VERT, &info);
        next = max(0, min(next, info.nMax - static_cast<int>(info.nPage) + 1));
        if (next != m_scrollY) {
            m_scrollY = next;
            LayoutSettingsPage();
        }
    }
}

void CPage1::UpdateDnsRedirectEnable()
{
    m_btnDNSDoh.EnableWindow(ProxySupportsOptionalModules());
	const BOOL remote = m_btnDNSRemote.GetCheck() == BST_CHECKED;
	m_btnRedirectPrivateDNS.EnableWindow(remote);
	m_editRedirectDNS.EnableWindow(remote &&
		m_btnRedirectPrivateDNS.GetCheck() == BST_CHECKED);
}

BOOL CPage1::ValidateDnsRedirectSettings(BOOL showError)
{
    if (m_btnDNSDoh.GetCheck() == BST_CHECKED) {
        ProxyInfo proxy; ProxyChain chain;
        if (GetRoute(&proxy, &chain)) return TRUE;
        if (showError) MessageBox(SettingsValidationMessage(), Localization::Get(L"status.invalid_config"), MB_ICONERROR);
        return FALSE;
    }
	if (m_btnDNSRemote.GetCheck() != BST_CHECKED ||
		m_btnRedirectPrivateDNS.GetCheck() != BST_CHECKED)
		return TRUE;

	CString resolver;
	m_editRedirectDNS.GetWindowText(resolver);
	resolver.Trim();
	CStringA resolverA(resolver);
	_SockAddr address;
	address.Clear();
	if (address.SetIP(resolverA) &&
		DnsRedirectPolicy::IsValidPublicResolver(address))
		return TRUE;

	if (showError)
	{
		MessageBox(Localization::Get(_T("profile.invalid_redirect_dns")),
			Localization::Get(_T("status.invalid_config")), MB_ICONERROR);
	}
	return FALSE;
}

void CPage1::OnCbnEditchangeComboCfgs()
{
	if (m_loadingProfile)
		return;
	m_cfgls.GetWindowText(m_draftProfileName);
	m_draftProfileName.Trim();
	SetProfileDirty(TRUE);
}

BOOL CPage1::SaveCurrentProfile(LPCTSTR profileName, bool refreshSubscription)
{
	CfgProxyItem item;
	if (profileName && profileName[0])
		item.strName = profileName;
	else
		m_cfgls.GetWindowText(item.strName);
	item.strName.Trim();

	if (item.strName.IsEmpty())
	{
		MessageBox(Localization::Get(_T("profile.name_required")),
			Localization::Get(_T("profile.save_failed_title")), MB_ICONINFORMATION);
		return FALSE;
	}
	if (!ProfileIniSection::IsValidName(item.strName))
	{
		MessageBox(Localization::Get(L"profile.invalid_name"),
			Localization::Get(L"profile.save_failed_title"), MB_ICONINFORMATION);
		return FALSE;
	}
	// A profile keeps the type it was created with: never let a draft of the
	// other type overwrite it.
	{
		std::vector<CString> names;
		m_profileStore.ListNames(names);
		for (const CString& name : names)
		{
			if (name.CompareNoCase(item.strName) != 0)
				continue;
			CfgProxyItem existing;
			existing.strName = name;
			m_profileStore.Load(existing); // sets the type even for an invalid server profile
			if (!existing.bChain != !m_chainMode)
			{
				MessageBox(Localization::Format(_T("profile.type_conflict"), (LPCTSTR)item.strName),
					Localization::Get(_T("profile.save_failed_title")), MB_ICONINFORMATION);
				return FALSE;
			}
		}
	}
	if (m_chainMode && m_chainHops.size() < 2)
	{
		MessageBox(Localization::Get(L"profile.chain_too_short"),
			Localization::Get(L"profile.save_failed_title"), MB_ICONINFORMATION);
		return FALSE;
	}
	if (!m_chainMode && !GetSettings(&item.pi))
	{
		MessageBox(SettingsValidationMessage(),
			Localization::Get(_T("profile.save_failed_title")), MB_ICONERROR);
		return FALSE;
	}
	if (!ValidateDnsRedirectSettings(TRUE))
		return FALSE;

	const std::string prevSubUrl = m_currentSubscription.url;
	UIGetCfg(&item);
	if (item.bSubscription && item.subscription.url != prevSubUrl && !refreshSubscription)
		item.subscription.refreshPending = true;
	if (!m_profileStore.Save(item))
	{
		const CString reason = ConfigStorage::ErrorText(GetLastError());
		MessageBox(Localization::Format(L"storage.save_failed", (LPCTSTR)reason, (LPCTSTR)Localization::SettingsPath()),
			Localization::Get(L"profile.save_failed_title"), MB_ICONERROR);
		return FALSE;
	}
	if (item.bSubscription)
		m_currentSubscription = item.subscription;

	int index = m_cfgls.FindStringExact(-1, item.strName);
	if (index == CB_ERR)
		index = m_cfgls.AddString(item.strName);
	RefreshProfileEntries();
	m_loadingProfile = TRUE;
	m_cfgls.SetCurSel(index);
	m_cfgls.SetWindowText(item.strName);
	m_loadingProfile = FALSE;
	m_loadedProfileName = item.strName;
	m_draftProfileName = item.strName;
	SetProfileDirty(FALSE);
	EndFirstRunGuide();
	if (g_MainTab)
		g_MainTab->GetPage3()->InvalidateLatencyCache();

	if (refreshSubscription && item.bSubscription && !item.subscription.url.empty())
	{
		const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
		const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
			std::wstring(static_cast<LPCWSTR>(cfgDir)), item.subscription.id);
		const bool cacheMissing = cachePath.empty() ||
			GetFileAttributesW(cachePath.c_str()) == INVALID_FILE_ATTRIBUTES;
		if (cacheMissing || item.subscription.refreshPending || item.subscription.url != prevSubUrl)
			StartSubscriptionRefresh(item.strName, item.subscription, false);
	}
	return TRUE;
}

void CPage1::EndFirstRunGuide()
{
	if (!m_firstRunGuide)
		return;
	m_firstRunGuide = FALSE;
	UpdateTransportEnable();
	LayoutSettingsPage();
}

void CPage1::RestoreProfileSelection()
{
	m_loadingProfile = TRUE;
	int index = m_loadedProfileName.IsEmpty()
		? CB_ERR : m_cfgls.FindStringExact(-1, m_loadedProfileName);
	m_cfgls.SetCurSel(index);
	m_cfgls.SetWindowText(m_draftProfileName);
	m_loadingProfile = FALSE;
}

BOOL CPage1::ConfirmDiscardUnsavedChanges()
{
	if (!m_profileDirty)
		return TRUE;

	const int answer = MessageBox(
		Localization::Get(_T("profile.unsaved_prompt")),
		Localization::Get(_T("profile.unsaved_title")),
		MB_YESNOCANCEL | MB_ICONWARNING);
	if (answer == IDCANCEL)
		return FALSE;
	if (answer == IDYES)
		return SaveCurrentProfile(m_draftProfileName);
	return TRUE;
}

BOOL CPage1::StartProxy(BOOL showErrors)
{
	if (m_tunDecision) return FALSE;
	if (IsProxyRunning())
		return TRUE;
	if (!CanApplyChainToHookedApps(showErrors))
		return FALSE;

	// A newly created draft needs a saved identity before it can run.
	if (m_cfgls.FindStringExact(-1, GetCurrentProfileName()) == CB_ERR)
	{
		if (!showErrors)
			return FALSE;
		if (MessageBox(Localization::Get(_T("profile.save_before_start")),
			Localization::Get(_T("profile.save_before_start_title")), MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
			return FALSE;
		CString name;
		m_cfgls.GetWindowText(name);
		name.Trim();
		if (name.IsEmpty())
			name = _T("proxy");
		if (!SaveCurrentProfile(name))
			return FALSE;
	}

	ProxyInfo proxyInfo;
	ProxyChain chain;
	ResolvedProxyChain chainDetails;
	ProxySettingsInfo runtimeSettings;
	if (!GetRoute(&proxyInfo, &chain, &chainDetails))
	{
		if (showErrors)
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("proxy.start_failed_title")), MB_ICONERROR);
		return FALSE;
	}
	if (!ValidateDnsRedirectSettings(showErrors))
		return FALSE;

	const BOOL isVmess = IsVmessSelected();
	const BOOL isSub = IsSubscriptionSelected();
	const bool monitorTun = m_chainMode || isVmess || isSub || proxyInfo.GetProxyType() != PROXYTYPE_NOPROXY;
	TunConflict::ActiveAdapter tunAdapter;
	if (!ConfirmTunStart(monitorTun, tunAdapter)) return FALSE;
	Vmess::VmessNode vmessNode;
	Vmess::SubscriptionNode subNodeInfo;
	if (!PrepareChainCore(GetCurrentProfileName(), chainDetails, &proxyInfo, showErrors, FALSE))
		return FALSE;
	if (isVmess)
	{
		if (!ReadAndValidateVmessFromUi(vmessNode))
		{
			if (showErrors)
				MessageBox(SettingsValidationMessage(),
					Localization::Get(_T("proxy.start_failed_title")), MB_ICONERROR);
			return FALSE;
		}
		if (!EnsureCoreAndResolveProxy(GetCurrentProfileName(), Vmess::CoreTarget::FromVmess(vmessNode), &proxyInfo, showErrors, FALSE))
			return FALSE;
		if (!ApplyDohSettings(proxyInfo))
		{
			if (showErrors)
				MessageBox(SettingsValidationMessage(),
					Localization::Get(_T("proxy.start_failed_title")), MB_ICONERROR);
			return FALSE;
		}
	}
	else if (isSub)
	{
		Vmess::CoreTarget subTarget;
		if (!ResolveSubscriptionTargetFromUi(subTarget, subNodeInfo))
		{
			if (showErrors)
				MessageBox(SettingsValidationMessage(),
					Localization::Get(_T("proxy.start_failed_title")), MB_ICONERROR);
			return FALSE;
		}
		if (!EnsureCoreAndResolveProxy(GetCurrentProfileName(), subTarget, &proxyInfo, showErrors, FALSE))
			return FALSE;
		if (!ApplyDohSettings(proxyInfo))
		{
			if (showErrors)
				MessageBox(SettingsValidationMessage(),
					Localization::Get(_T("proxy.start_failed_title")), MB_ICONERROR);
			return FALSE;
		}
	}

	CMainTab *pParent = g_MainTab;
	CPage2 *pPage2 = pParent->GetPage2();
	CPage3 *pPage3 = pParent->GetPage3();
	CPage4 *pPage4 = pParent->GetPage4();

	if (!GetProxySettingsFromUi(&runtimeSettings))
		return FALSE;
	if (!ProxyTransportPolicy::SupportsUdpProxy(proxyInfo.GetProxyType()) || m_chainMode)
		runtimeSettings.bHookUDP = FALSE;
	if (m_chainMode) runtimeSettings.bBlockUDP = TRUE;
	ProxyTimezonePayload timezonePayload;
	if (!BuildTimezonePayload(timezonePayload))
	{
		if (showErrors)
			MessageBox(Localization::Get(L"page1.timezone_invalid"),
				Localization::Get(L"proxy.start_failed_title"), MB_ICONERROR);
		return FALSE;
	}

	PublishProfileSnapshots();
	{
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		ResetAutoLanguageRouteLocked();
		m_ProxyInfo = proxyInfo;
		m_runtimeChain = chain;
		m_runtimeIsChain = m_chainMode != FALSE;
		m_runtimeChainUnavailable = false;
		m_runtimeSettings = runtimeSettings;
		m_runtimeTimezone = timezonePayload;
		m_runtimeTimezoneMode = m_timezoneMode;
		m_runtimeTimezoneKey = m_manualTimezoneKey;
		m_runtimeLanguage = ManualProxyLanguage(m_languageOverrideMode, m_manualLanguageTag);
		m_runtimeLanguageMode = m_languageOverrideMode;
		m_runtimeLanguageTag = m_manualLanguageTag;
		m_runtimeLanguageRefreshRequested = false;
		m_runtimeSettingsValid = TRUE;
	}

	if (m_proxyController.Start(this, pPage2, pPage3))
	{
		m_runningVmess = isVmess;
		m_runningSubscription = isSub;
		CString runningProfileName = GetCurrentProfileName();
		m_lastRunningProfileName = runningProfileName;
		SnapshotRunningConnectionDetails(
			isVmess != FALSE, isVmess ? &vmessNode : NULL,
			isSub != FALSE, runningProfileName, isSub ? &subNodeInfo : NULL,
			proxyInfo, chain, runtimeSettings, m_chainMode ? &chainDetails : nullptr);
		if (m_chainMode) m_profileStore.RememberChain(runningProfileName);
		ClearProxyRuntimeFailure();
		pParent->SetRunningProfile(runningProfileName, TRUE);
		RememberUnifiedProxy();
		UpdateTunWatch(monitorTun, tunAdapter);
		pPage3->OnTimezoneRouteChanged();
		pPage4->UpdateMonitorStatus();
		m_runtimeDirty = FALSE;
		UpdateProxyStateUi();
		UpdateProxyTestStatus();
		return TRUE;
	}

	if ((isVmess || isSub) && m_vmessCore)
		m_vmessCore->Stop();

	{
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		m_runtimeSettingsValid = FALSE;
	}
	if (showErrors)
	{
		CString detail = m_proxyController.GetLastErrorText();
		CString message = detail.IsEmpty()
			? Localization::Get(_T("proxy.start_failed"))
			: Localization::Format(_T("proxy.start_failed_detail"),
				(LPCTSTR)detail);
		MessageBox(message, Localization::Get(_T("proxy.start_failed_title")),
			MB_ICONERROR);
	}

	return FALSE;
}

CString CPage1::GetCurrentProfileName()
{
	if (m_emptyChainGroup) return CString();
	CString profileName;
	const int selectedProfile = m_cfgls.GetCurSel();
	if (selectedProfile != CB_ERR)
		m_cfgls.GetLBText(selectedProfile, profileName);
	else
		m_cfgls.GetWindowText(profileName);
	profileName.Trim();
	return profileName;
}

BOOL CPage1::GetTimezoneForProfile(LPCTSTR profileName, int& mode, CString& manualKey) const
{
	mode = TIMEZONE_MODE_OFF;
	manualKey.Empty();
	if (!profileName || !profileName[0])
		return FALSE;
	if (IsProxyRunning() && g_MainTab &&
		g_MainTab->GetRunningProfileName().CompareNoCase(profileName) == 0)
	{
		CSingleLock lock(const_cast<CCriticalSection*>(&m_runtimeLock), TRUE);
		if (m_runtimeSettingsValid)
		{
			mode = m_runtimeTimezoneMode;
			manualKey = m_runtimeTimezoneKey;
			return TRUE;
		}
	}
	CfgProxyItem item;
	item.strName = profileName;
	if (!m_profileStore.Load(item))
		return FALSE;
	mode = item.timezoneMode;
	manualKey = item.manualTimezoneKey;
	return TRUE;
}

BOOL CPage1::SetTimezoneForProfile(LPCTSTR profileName, int mode, LPCTSTR manualKey)
{
	if (!profileName || !profileName[0] ||
		mode < TIMEZONE_MODE_OFF || mode > TIMEZONE_MODE_MANUAL)
		return FALSE;
	if (!m_profileStore.SaveTimezoneSettings(profileName, mode, manualKey))
		return FALSE;
	const BOOL runningTarget = IsProxyRunning() && g_MainTab &&
		g_MainTab->GetRunningProfileName().CompareNoCase(profileName) == 0;
	if (runningTarget)
	{
		ProxyTimezonePayload payload = {};
		payload.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
		payload.size = sizeof(payload);
		if (mode == TIMEZONE_MODE_MANUAL && manualKey && manualKey[0] &&
			!TimezoneCatalog::Load(manualKey, payload))
		{
			ZeroMemory(&payload, sizeof(payload));
			payload.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
			payload.size = sizeof(payload);
		}
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		if (m_runtimeSettingsValid)
		{
			m_runtimeTimezone = payload;
			m_runtimeTimezoneMode = mode;
			m_runtimeTimezoneKey = manualKey ? manualKey : _T("");
		}
	}
	if (GetCurrentProfileName().CompareNoCase(profileName) == 0)
	{
		m_timezoneMode = mode;
		m_manualTimezoneKey = manualKey ? manualKey : _T("");
		RefreshTimezoneCheckbox();
	}
	return TRUE;
}

BOOL CPage1::GetLanguageForProfile(const CString& profile, int& mode, CString& tag)
{
	mode = 0;
	tag.Empty();
	if (profile.IsEmpty()) return FALSE;
	if (IsProxyRunning() && g_MainTab &&
		g_MainTab->GetRunningProfileName().CompareNoCase(profile) == 0)
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		if (m_runtimeSettingsValid)
		{
			mode = m_runtimeLanguageMode;
			tag = m_runtimeLanguageTag;
			return TRUE;
		}
	}
	CfgProxyItem item;
	item.strName = profile;
	if (!m_profileStore.Load(item)) return FALSE;
	mode = item.languageOverrideMode;
	tag = item.manualLanguageTag;
	return TRUE;
}

BOOL CPage1::SetLanguageForProfile(const CString& profile, int mode, const CString& tag)
{
	if (!m_profileStore.SaveLanguageSettings(profile, mode, tag)) return FALSE;
	if (IsProxyRunning() && g_MainTab &&
		g_MainTab->GetRunningProfileName().CompareNoCase(profile) == 0)
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		m_runtimeLanguageMode = mode;
		m_runtimeLanguageTag = tag;
		m_runtimeLanguage = ManualProxyLanguage(mode, tag);
		m_runtimeLanguageRefreshRequested = false;
	}
	if (GetCurrentProfileName().CompareNoCase(profile) == 0)
	{
		m_languageOverrideMode = mode;
		m_manualLanguageTag = tag;
		RefreshTimezoneCheckbox();
	}
	return TRUE;
}

void CPage1::ResetAutoLanguageRouteLocked(bool changing)
{
	++m_runtimeRouteRevision;
	m_runtimeRouteChanging = changing;
	if (m_runtimeLanguageMode == 1)
	{
		m_runtimeLanguage = PROXY_LANGUAGE_SYSTEM;
		m_runtimeLanguageExpires = 0;
		m_runtimeLanguageRefreshRequested = false;
	}
}

BOOL CPage1::IsRuntimeLanguageRouteCurrent(ULONGLONG routeRevision)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	return m_runtimeSettingsValid && !m_runtimeRouteChanging && routeRevision == m_runtimeRouteRevision;
}

BOOL CPage1::SetRuntimeLanguage(DWORD language, DWORD expires, ULONGLONG routeRevision)
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid || m_runtimeLanguageMode != 1 ||
		m_runtimeRouteChanging || routeRevision != m_runtimeRouteRevision) return FALSE;
	m_runtimeLanguage = language;
	m_runtimeLanguageExpires = expires;
	m_runtimeLanguageRefreshRequested = false;
	return TRUE;
}

BOOL CPage1::GetRuntimeTimezoneRoute(ProxyInfo& proxy, ProxyChain& chain, ULONGLONG& revision) const
{
	CSingleLock runtimeLock(const_cast<CCriticalSection*>(&m_runtimeLock), TRUE);
	if (!m_runtimeSettingsValid || !IsProxyRunning() || m_runtimeRouteChanging || m_runtimeChainUnavailable)
		return FALSE;
	proxy = m_ProxyInfo;
	chain = m_runtimeChain;
	revision = m_runtimeRouteRevision;
	return TRUE;
}

BOOL CPage1::GetRunningChainExit(CString& chainName, CString& exitNode) const
{
	if (!m_lastRunningIsChain || !IsProxyRunning()) return FALSE;
	chainName = m_runningChainGroupName + L" / " + m_lastRunningProfileName;
	if (!m_runningChainNodes.empty())
		exitNode = m_runningChainNodes.back().name + L" · " + m_runningChainNodes.back().protocol;
	return TRUE;
}

BOOL CPage1::SetRuntimeTimezonePayload(const ProxyTimezonePayload& payload)
{
	if (!IsValidTimezonePayload(payload))
		return FALSE;
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid || !IsProxyRunning() || m_runtimeTimezoneMode != TIMEZONE_MODE_AUTO)
		return FALSE;
	m_runtimeTimezone = payload;
	return TRUE;
}

void CPage1::ResetRuntimeTimezoneForRouteChange()
{
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	if (!m_runtimeSettingsValid || !IsProxyRunning())
		return;
	ZeroMemory(&m_runtimeTimezone, sizeof(m_runtimeTimezone));
	m_runtimeTimezone.version = PROXY_TIMEZONE_PAYLOAD_VERSION;
	m_runtimeTimezone.size = sizeof(m_runtimeTimezone);
}

CString CPage1::GetSelectedProfileSummary()
{
	// Read the same draft that StartProxy uses, without validating or saving it.
	const CString name = GetCurrentProfileName();
	if (name.IsEmpty()) return CString();
	if (m_chainMode)
	{
		CString route;
		for (const CString& hop : m_chainHops)
			route += (route.IsEmpty() ? L"" : L" \x2192 ") + hop;
		return name + L" \x00b7 " + Localization::Format(L"launch.profile_chain",
			route.IsEmpty() ? L"\x2014" : (LPCTSTR)route);
	}
	CString type = GetSelectedProtocolType(), host, port;
	if (type.CompareNoCase(L"SUBSCRIPTION") == 0)
	{
		const CString node = m_subscriptionControls.GetSelectedNodeName();
		const CString tag = Localization::Get(L"profile.tag_subscription");
		return node.IsEmpty() ? (name + L" \x00b7 " + tag) : (name + L" \x00b7 " + tag + L" " + node);
	}
	if (type.CompareNoCase(L"NOPROXY") == 0)
		return name + L" \x00b7 " + Localization::Get(L"launch.profile_direct");
	m_edit_HostName.GetWindowText(host);
	m_edit_Port.GetWindowText(port);
	host.Trim(); port.Trim();
	if (host.Find(L':') >= 0 && host.Left(1) != L"[") host = L"[" + host + L"]";
	if (host.IsEmpty()) host = L"\x2014";
	if (port.IsEmpty()) port = L"\x2014";
	return name + L" \x00b7 " + type + L" " + host + L":" + port;
}

CString CPage1::GetSelectedRecentProfileId()
{
	const CString name = GetCurrentProfileName();
	// Preview existing history without creating an identity for an unsaved draft.
	return name.IsEmpty() ? CString() : g_ini.GetString(ProfileIniSection::FromName(name), L"RecentAppsId");
}

namespace
{
class ChainSwitchGuard
{
public:
	ChainSwitchGuard(CCriticalSection& lock, bool& switching, bool enabled)
		: m_lock(lock), m_switching(switching), m_enabled(enabled)
	{
		if (m_enabled)
		{
			CSingleLock guard(&m_lock, TRUE);
			m_switching = true;
		}
	}
	~ChainSwitchGuard() { Complete(); }
	void Complete()
	{
		if (!m_enabled) return;
		CSingleLock guard(&m_lock, TRUE);
		m_switching = false;
		m_enabled = false;
	}
private:
	CCriticalSection& m_lock;
	bool& m_switching;
	bool m_enabled;
};
}

bool CPage1::CanApplyChainToHookedApps(BOOL showErrors)
{
	if (!m_chainMode || m_lastRunningIsChain) return true;
	std::vector<_myPROCESSINFO> hooked;
	const bool safe = g_MainTab->GetPage3()->GetRunningHookedProcesses(hooked) &&
		std::none_of(hooked.begin(), hooked.end(), [this](const _myPROCESSINFO& process) {
			return MatchesRuntimeRoute(process.pid, process.startTimeValue, nullptr);
		});
	if (!safe && showErrors)
		MessageBox(Localization::Get(L"profile.chain_restart_apps"),
			Localization::Get(L"apply.failed_title"), MB_ICONWARNING);
	return safe;
}

BOOL CPage1::ApplyRuntimeSettings()
{
	if (m_tunDecision || !IsProxyRunning())
		return FALSE;

	ProxyInfo proxyInfo;
	ProxyChain chain;
	ResolvedProxyChain chainDetails;
	ProxySettingsInfo runtimeSettings;
	if (!CanApplyChainToHookedApps(TRUE)) return FALSE;
	if (!GetRoute(&proxyInfo, &chain, &chainDetails))
	{
		MessageBox(SettingsValidationMessage(),
			Localization::Get(_T("apply.failed_title")), MB_ICONERROR);
		return FALSE;
	}
	if (!ValidateDnsRedirectSettings(TRUE))
		return FALSE;

	const BOOL isVmess = IsVmessSelected();
	const BOOL isSub = IsSubscriptionSelected();
	const bool monitorTun = m_chainMode || isVmess || isSub || proxyInfo.GetProxyType() != PROXYTYPE_NOPROXY;
	TunConflict::ActiveAdapter tunAdapter = m_tunAcknowledged;
	if (!m_tunWatching && !ConfirmTunStart(monitorTun, tunAdapter)) return FALSE;
	Vmess::VmessNode vmessNode;
	Vmess::SubscriptionNode subNodeInfo;
	if (!GetProxySettingsFromUi(&runtimeSettings))
		return FALSE;
	ProxyTimezonePayload timezonePayload;
	if (!BuildTimezonePayload(timezonePayload))
	{
		MessageBox(Localization::Get(L"page1.timezone_invalid"),
			Localization::Get(L"apply.failed_title"), MB_ICONERROR);
		return FALSE;
	}
	ChainSwitchGuard switchGuard(m_runtimeLock, m_switchingChainTransport, m_chainMode || m_lastRunningIsChain);
	if (!PrepareChainCore(GetCurrentProfileName(), chainDetails, &proxyInfo, TRUE, TRUE))
		return FALSE;
	if (isVmess)
	{
		if (!ReadAndValidateVmessFromUi(vmessNode))
		{
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("apply.failed_title")), MB_ICONERROR);
			return FALSE;
		}
		if (!EnsureCoreAndResolveProxy(GetCurrentProfileName(), Vmess::CoreTarget::FromVmess(vmessNode), &proxyInfo, TRUE, TRUE))
			return FALSE;
		if (!ApplyDohSettings(proxyInfo))
		{
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("apply.failed_title")), MB_ICONERROR);
			return FALSE;
		}
	}
	else if (isSub)
	{
		Vmess::CoreTarget subTarget;
		if (!ResolveSubscriptionTargetFromUi(subTarget, subNodeInfo))
		{
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("apply.failed_title")), MB_ICONERROR);
			return FALSE;
		}
		if (!EnsureCoreAndResolveProxy(GetCurrentProfileName(), subTarget, &proxyInfo, TRUE, TRUE))
			return FALSE;
		if (!ApplyDohSettings(proxyInfo))
		{
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("apply.failed_title")), MB_ICONERROR);
			return FALSE;
		}
	}

	if (!ProxyTransportPolicy::SupportsUdpProxy(proxyInfo.GetProxyType()) || m_chainMode)
		runtimeSettings.bHookUDP = FALSE;
	if (m_chainMode) runtimeSettings.bBlockUDP = TRUE;

	PublishProfileSnapshots();
	{
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		ResetAutoLanguageRouteLocked();
		m_ProxyInfo = proxyInfo;
		m_runtimeChain = chain;
		m_runtimeIsChain = m_chainMode != FALSE;
		m_runtimeChainUnavailable = false;
		m_runtimeSettings = runtimeSettings;
		m_runtimeTimezone = timezonePayload;
		m_runtimeTimezoneMode = m_timezoneMode;
		m_runtimeTimezoneKey = m_manualTimezoneKey;
		m_runtimeLanguage = ManualProxyLanguage(m_languageOverrideMode, m_manualLanguageTag);
		m_runtimeLanguageMode = m_languageOverrideMode;
		m_runtimeLanguageTag = m_manualLanguageTag;
		m_runtimeLanguageRefreshRequested = false;
		m_runtimeSettingsValid = TRUE;
	}
	// Switching to another proxy type does NOT stop the running mihomo core (design 4.2 R24).
	switchGuard.Complete();
	m_runningVmess = isVmess;
	m_runningSubscription = isSub;
	const CString runningName = GetCurrentProfileName();
	m_lastRunningProfileName = runningName;
	SnapshotRunningConnectionDetails(
		isVmess != FALSE, isVmess ? &vmessNode : NULL,
		isSub != FALSE, runningName, isSub ? &subNodeInfo : NULL,
		proxyInfo, chain, runtimeSettings, m_chainMode ? &chainDetails : nullptr);
	if (m_chainMode) m_profileStore.RememberChain(runningName);
	ClearProxyRuntimeFailure();

	if (g_MainTab)
		g_MainTab->SetRunningProfile(GetCurrentProfileName(), TRUE);
	RememberUnifiedProxy();
	++m_tunRecoveryGeneration;
	UpdateTunWatch(monitorTun, tunAdapter);
	if (g_MainTab && g_MainTab->GetPage3())
		g_MainTab->GetPage3()->OnTimezoneRouteChanged();
	m_runtimeDirty = FALSE;
	UpdateProxyStateUi();
	UpdateProxyTestStatus();

	return TRUE;
}

BOOL CPage1::SwitchToSavedProfile(LPCTSTR profileName, BOOL hotSwitchIfRunning, BOOL startIfStopped)
{
	if (!profileName || !profileName[0] || m_bIsTesting)
		return FALSE;

	const BOOL running = IsProxyRunning();
	if (running && hotSwitchIfRunning &&
		g_MainTab && g_MainTab->GetRunningProfileName().CompareNoCase(profileName) == 0 &&
		!m_runtimeDirty && !m_profileDirty && GetRunningChainHealth() == ChainHealth::Ready)
	{
		return TRUE;
	}

	if (HasUnsavedProfileChanges() && !ConfirmDiscardUnsavedChanges())
		return FALSE;

	const CString previousProfile = GetCurrentProfileName();
	if (!LoadProfileByName(profileName))
		return FALSE;

	if (running)
	{
		if (!hotSwitchIfRunning)
			return TRUE;
		if (ApplyRuntimeSettings())
		{
			if (g_MainTab)
				g_MainTab->ShowTransientStatus(
					Localization::Format(_T("proxy.switched_profile"), profileName),
					CStatusLabel::TONE_SUCCESS);
			return TRUE;
		}
		if (!previousProfile.IsEmpty() && previousProfile.CompareNoCase(profileName) != 0)
			LoadProfileByName(previousProfile);
		return FALSE;
	}

	if (startIfStopped)
		return StartProxyFromUi();

	if (m_chainMode) m_profileStore.RememberChain(profileName);
	if (g_MainTab)
		g_MainTab->RefreshSidebarStatus();
	if (CWnd* mainWnd = AfxGetMainWnd())
		mainWnd->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
	return TRUE;
}

CPage1::ChainHealth CPage1::GetRunningChainHealth(CString* reason) const
{
	if (reason) reason->Empty();
	if (!m_lastRunningIsChain || !IsProxyRunning()) return ChainHealth::Ready;
	{
		CSingleLock lock(const_cast<CCriticalSection*>(&m_runtimeLock), TRUE);
		if (m_runtimeChainUnavailable)
		{
			if (reason) *reason = m_runtimeChainFailure;
			return ChainHealth::Unavailable;
		}
	}
	if (!m_runningManagedChain) return ChainHealth::Ready;
	const auto state = m_vmessCore ? m_vmessCore->GetSnapshot().state : Vmess::CoreState::Failed;
	if (state == Vmess::CoreState::Ready) return ChainHealth::Ready;
	if (state == Vmess::CoreState::Starting || state == Vmess::CoreState::Restarting)
		return ChainHealth::Recovering;
	if (reason) *reason = Localization::Get(L"profile.chain_core_unavailable");
	return ChainHealth::Unavailable;
}

void CPage1::RetryRunningChain()
{
	if (GetRunningChainHealth() != ChainHealth::Unavailable) return;
	const CString active = m_lastRunningProfileName;
	SwitchToSavedProfile(active, TRUE);
}

void CPage1::ReplaceUnavailableChainHop()
{
	if (!g_MainTab || m_bIsTesting || GetRunningChainHealth() != ChainHealth::Unavailable) return;
	const CString active = m_lastRunningProfileName;
	if ((!m_chainMode || m_loadedProfileName.CompareNoCase(active) != 0) &&
		!SwitchToSavedProfile(active, FALSE))
		return;
	g_MainTab->SelectPage(CMainTab::PAGE_PROXY);
	if (m_chainHops.empty()) return;
	int hop = static_cast<int>(m_chainHops.size()) - 1;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		if (m_runtimeChainUnavailable)
			for (size_t i = 0; i < m_chainHops.size(); ++i)
				if (m_chainHops[i].CompareNoCase(m_failedChainSource) == 0 &&
					(m_failedChainNode.IsEmpty() || m_chainNodes[i] == m_failedChainNode))
				{
					hop = static_cast<int>(i);
					break;
				}
	}
	RefreshChainView(hop);
	PickChainHop(hop);
}

void CPage1::OnBnClickedCancel()
{
	StopProxy();
}

void CPage1::DisconnectUnifiedProcesses()
{
	auto* reception = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : nullptr;
	std::vector<_myPROCESSINFO> processes;
	if (!reception || !g_MainTab->GetPage3()->GetRunningHookedProcesses(processes)) return;
	for (const auto& process : processes)
	{
		if (!MatchesRuntimeRoute(process.pid, process.startTimeValue, nullptr)) continue;
		for (int type = 0; type < 2; ++type)
			if (auto* manager = reception->GetPTMInstance(type))
				manager->DisconnectProcess(process.pid, process.startTimeValue);
	}
}

BOOL CPage1::StopProxy(bool shutdown)
{
	if (!m_proxyController.IsRunning())
	{
		++m_tunRecoveryGeneration;
		UpdateTunWatch(false);
		if (g_MainTab)
			g_MainTab->SetRunningProfile(NULL, FALSE);
		return TRUE;
	}

	CMainTab *pParent = g_MainTab;
	CPage4 *pPage4 = pParent->GetPage4();

	bool keepFixed = false;
	if (!shutdown)
	{
		PruneFixedRuntimeRoutes();
		CSingleLock lock(&m_runtimeLock, TRUE);
		keepFixed = !m_fixedRoutes.empty();
	}
	if (keepFixed || m_proxyController.Stop())
	{
		++m_tunRecoveryGeneration;
		UpdateTunWatch(false);
		ClearProxyRuntimeFailure();
		if ((m_runningVmess || m_runningSubscription || m_runningManagedChain) && m_vmessCore)
			m_vmessCore->Stop();
		m_runningVmess = FALSE;
		m_runningSubscription = FALSE;
		m_runningManagedChain = false;
		m_tunCoreTargetValid = false;
		m_tunCoreTarget = {};
		{
			CSingleLock runtimeLock(&m_runtimeLock, TRUE);
			m_runtimeSettingsValid = FALSE;
			m_runtimeChainUnavailable = false;
			ZeroMemory(&m_runtimeTimezone, sizeof(m_runtimeTimezone));
		}
		if (keepFixed) DisconnectUnifiedProcesses();
		else
		{
			decltype(m_fixedRoutes) removed;
			CSingleLock lock(&m_runtimeLock, TRUE);
			removed.swap(m_fixedRoutes);
		}
		m_runtimeDirty = FALSE;
		pParent->SetRunningProfile(NULL, FALSE);
		pParent->GetPage3()->OnTimezoneRouteChanged();
		pPage4->UpdateMonitorStatus();
		UpdateProxyStateUi();
		return TRUE;
	}
	return FALSE;
}

BOOL CPage1::IsProxyRunning() const
{
	CSingleLock lock(&m_runtimeLock, TRUE);
	return m_runtimeSettingsValid && m_proxyController.IsRunning();
}

CString CPage1::QuicUdpWarning()
{
	if (!m_btnHookUDP.GetSafeHwnd()) return CString();
	BOOL blocked, hooked;
	int type;
	if (IsProxyRunning()) {
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		if (!m_runtimeSettingsValid) return CString();
		blocked = m_runtimeSettings.bBlockUDP;
		hooked = m_runtimeSettings.bHookUDP;
		type = m_ProxyInfo.GetProxyType();
	} else {
		blocked = m_btnBlockUDP.GetCheck() == BST_CHECKED;
		hooked = m_btnHookUDP.GetCheck() == BST_CHECKED;
		const int selected = m_cbProxyType.GetCurSel();
		if (selected == CB_ERR) return CString();
		CString name; m_cbProxyType.GetLBText(selected, name);
		ProxyInfo info; info.strProxyType = name; type = info.GetProxyType();
	}
	if (blocked) return Localization::Get(L"mitm.quic_udp_blocked");
	if (!ProxyTransportPolicy::SupportsUdpProxy(type)) return Localization::Get(L"mitm.quic_udp_unsupported");
	if (!hooked) return Localization::Get(L"mitm.quic_udp_not_captured");
	return CString();
}

void CPage1::OnDestroy()
{
	if (g_MainTab && !theApp.HasPendingConfigImport())
	{
		g_ini.SetInt(L"options", L"LastProxyRunning", IsProxyRunning() ? 1 : 0);
		CfgProxyItem selected;
		selected.strName = GetSelectedProfileName();
		if (!selected.strName.IsEmpty() && m_profileStore.Load(selected))
		{
			m_profileStore.SetLastSelected(selected.strName);
			const CString node = m_subscriptionControls.GetSelectedNodeName();
			if (selected.bSubscription && IsSubscriptionSelected() && !node.IsEmpty() &&
				selected.subscription.id == m_currentSubscription.id &&
				selected.subscription.selectedNode != VmessUi::ToUtf8(node))
			{
				selected.subscription.selectedNode = VmessUi::ToUtf8(node);
				m_profileStore.SaveSubscriptionData(selected.strName, selected.subscription);
			}
		}
	}
	++m_tunRecoveryGeneration;
	m_tunWatching = false;
	KillTimer(TunConflict::DebounceTimer);
	m_tunWatcher.Stop();
	++m_testGeneration;
	m_testCompletionPending = false;
	if (m_pProxyTester) { m_pProxyTester->Release(); m_pProxyTester = NULL; }
	// On host exit, shut down the sidecar while preserving wasCoreRunning for next-launch recovery.
	if (m_vmessCore)
	{
		m_vmessCore->SetStateCallback(nullptr);
		m_vmessCore->ShutdownForHostExit();
		m_runningVmess = FALSE;
		m_runningSubscription = FALSE;
	}
	CModernDialog::OnDestroy();

	StopProxy(true);
}


CString CPage1::GetProxyTestStatus(CStatusLabel::Tone& tone) const
{
	CString text;
	tone = CStatusLabel::TONE_NEUTRAL;
	if (m_staticTestProxy.GetSafeHwnd())
	{
		m_staticTestProxy.GetWindowText(text);
		tone = m_staticTestProxy.GetTone();
	}
	return text;
}

void CPage1::OnBnClickedTestproxy()
{
	++m_testGeneration; // Cancel/retry invalidates completion messages already queued.
	m_testCompletionPending = false;
	m_testCompletionDetail.Empty();
	if (m_managedChainTesting)
	{
		m_chainConnectionTest.CancelAndJoin();
		m_managedChainTesting = false;
		m_bIsTesting = FALSE;
		m_btnTest.SetWindowText(Localization::Get(L"action.test_current"));
		UpdateChainButtons();
		UpdateProxyTestStatus();
		return;
	}
	// TODO: 在此添加控件通知处理程序代码
	if (m_pTestProxy == NULL)
	{
		m_pTestProxy = GetGlobalProxyInstance();
		if(m_pTestProxy == NULL)
		{
			ATLTRACE("OnBnClickedTestproxy -> GetGlobalProxyInstance,  failed.\r\n");
			return;
		}
	}

	if(m_bIsTesting && m_pProxyTester)
	{
		m_pProxyTester->Release();
		m_pProxyTester = NULL;
		m_bIsTesting = FALSE;
		UpdateChainButtons();
		m_proxyTestPhase = PROXY_TEST_NONE;
		m_testIpv6Result = IPV6_TEST_NOT_RUN;
		m_btnTest.SetWindowText(Localization::Get(_T("action.test_current")));
		UpdateProxyTestStatus();
		if (!m_chainProgress.empty())
		{
			m_chainElapsed = GetTickCount() - m_chainStarted;
			m_chainProgressRunning = false; KillTimer(0x312);
			m_chainConclusion = Localization::Get(L"chain.test.cancelled");
			UpdateChainProgress();
		}
		return;
	}

	if (m_pProxyTester)
		m_pProxyTester->Release();
	m_pProxyTester = NULL;
	m_bIsTesting = FALSE;
	UpdateChainButtons();
	m_proxyTestPhase = PROXY_TEST_NONE;
	m_testIpv6Result = IPV6_TEST_NOT_RUN;
	m_testUdpRequested = FALSE;
	m_testTcpPassed = FALSE;
    m_testDohQuerying = false;
	m_testUdpPassed = FALSE;
	m_testUdpError = 0;

	ClearChainProgress();
	ProxyInfo testProxyInfo;
	ResolvedProxyChain chainDetails;
	if (!GetRoute(&testProxyInfo, &m_testChain, &chainDetails))
	{
		MessageBox(SettingsValidationMessage(),
			Localization::Get(_T("test.invalid_title")), MB_ICONERROR);
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.invalid_config")), CStatusLabel::TONE_DANGER);
		m_proxyTestPhase = PROXY_TEST_NONE;
		return;
	}
	if (m_runningManagedChain && !m_chainMode && (IsVmessSelected() || IsSubscriptionSelected()))
	{
		// A single-node test must also leave the managed chain's SOCKS endpoint alone.
		Vmess::MihomoChainHop hop;
		if (IsVmessSelected())
		{
			hop.proxy.type = Vmess::CustomMihomoProbeEntry::VMESS;
			if (!ReadAndValidateVmessFromUi(hop.proxy.vmess)) return;
		}
		else
		{
			Vmess::CoreTarget target;
			Vmess::SubscriptionNode selected;
			if (!ResolveSubscriptionTargetFromUi(target, selected))
			{
				MessageBox(SettingsValidationMessage(), Localization::Get(L"test.invalid_title"), MB_ICONERROR);
				return;
			}
			std::vector<Vmess::SubscriptionNode> nodes;
			const CString dir = ConfigStorage::Directory(ConfigStorage::Path()) + L"\\core-runtime";
			hop.subscription = Vmess::SnapshotChainSubscription(
				(LPCTSTR)VmessUi::FromUtf8(target.subscriptionCachePathUtf8), (LPCTSTR)dir, nodes);
			hop.node = target.subscriptionNodeName;
			if (!hop.subscription || std::count_if(nodes.begin(), nodes.end(),
				[&](const Vmess::SubscriptionNode& node) { return node.name == hop.node; }) != 1)
			{
				m_staticTestProxy.SetStatus(Localization::Get(L"status.test_failed"), CStatusLabel::TONE_DANGER);
				return;
			}
		}
		chainDetails.managed.push_back(std::move(hop));
	}
	if (!chainDetails.managed.empty())
	{
		const CString dir = ConfigStorage::Directory(ConfigStorage::Path());
		const HWND owner = m_hWnd;
		const auto generation = m_testGeneration;
		m_managedChainTesting = true;
		m_bIsTesting = TRUE;
		UpdateChainButtons();
		m_btnTest.SetWindowText(Localization::Get(L"common.cancel"));
		m_staticTestProxy.SetStatus(Localization::Get(m_chainMode ? L"profile.chain_testing" : L"status.testing"),
			CStatusLabel::TONE_INFO);
		m_chainConnectionTest.StartChainProbe(Vmess::ResolveDefaultCorePath(), (LPCTSTR)(dir + L"\\core-runtime"),
			{MakeChainProbe(GetCurrentProfileName(), std::move(chainDetails), false)},
			[owner, generation](const std::string&, Vmess::ChainProbeMeasurement result) {
				::PostMessage(owner, WM_APP + 325, generation, result.elapsed);
			});
		return;
	}
	if (IsVmessSelected())
	{
		Vmess::VmessNode vmessNode;
		if (!ReadAndValidateVmessFromUi(vmessNode) ||
			!EnsureCoreAndResolveProxy(GetCurrentProfileName(), Vmess::CoreTarget::FromVmess(vmessNode), &testProxyInfo, TRUE, FALSE) ||
			!ApplyDohSettings(testProxyInfo))
		{
			m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_failed")), CStatusLabel::TONE_DANGER);
			m_proxyTestPhase = PROXY_TEST_NONE;
			return;
		}
	}
	else if (IsSubscriptionSelected())
	{
		Vmess::CoreTarget subTarget;
		Vmess::SubscriptionNode subNodeInfo;
		if (!ResolveSubscriptionTargetFromUi(subTarget, subNodeInfo))
		{
			MessageBox(SettingsValidationMessage(),
				Localization::Get(_T("test.invalid_title")), MB_ICONERROR);
			m_staticTestProxy.SetStatus(Localization::Get(_T("status.invalid_config")), CStatusLabel::TONE_DANGER);
			m_proxyTestPhase = PROXY_TEST_NONE;
			return;
		}
		if (!EnsureCoreAndResolveProxy(GetCurrentProfileName(), subTarget, &testProxyInfo, TRUE, FALSE) ||
			!ApplyDohSettings(testProxyInfo))
		{
			m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_failed")), CStatusLabel::TONE_DANGER);
			m_proxyTestPhase = PROXY_TEST_NONE;
			return;
		}
	}
	m_testProxyInfo = testProxyInfo;
	m_testChainNames = !m_testChain.empty() ? m_chainHops : std::vector<CString>();
	if (m_testChain.size() > 1)
	{
		m_chainProgress.assign(m_testChain.size(), ProxyTestHopProgress());
		m_chainErrors.resize(m_testChain.size());
		m_chainStarted = GetTickCount(); m_chainElapsed = 0;
		m_chainProgressRunning = true; m_chainView.followProgress = true;
		SetTimer(0x312, 100, NULL);
		UpdateChainProgress();
	}
	// This explicit UDP capability probe is independent of business DNS mode.
	m_testUdpRequested = testProxyInfo.GetProxyType() == PROXYTYPE_SOCKS5 && m_testChain.empty();

	PRCClient client;

	client.zero();
	client.sType = SOCK_STREAM;

	CString strTestHost = g_ini.GetString(_T("options"), _T("testhost"), _T("www.baidu.com"));
	int nTestPort = 80;
	int nposPort = strTestHost.Find(':');

	if (nposPort > 0)
	{
		nTestPort = _ttoi(strTestHost.Mid(nposPort+1));
		strTestHost = strTestHost.Left(nposPort);
	}

#ifdef _UNICODE
	WideCharToMultiByte(0, 0, strTestHost, -1, client.szDomainName, sizeof(client.szDomainName), 0, 0);
#else
	strncpy(client.szDomainName, strTestHost, 255);
#endif
	client.dstAddr.SetPort(nTestPort);
	m_testTcpTarget = Localization::Format(_T("test.result.tcp_target"), (LPCTSTR)strTestHost, nTestPort);
    if (m_testProxyInfo.dohEnabled)
        m_testTcpTarget = Localization::Get(L"test.result.doh_passed") + L"\r\n" + Localization::Format(L"test.result.doh_target", (LPCTSTR)strTestHost,
            (LPCTSTR)CString(m_testProxyInfo.dohUrl));

	if (!StartProxyTestPhase(client, PROXY_TEST_TCP, _T("status.testing")))
	{
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_failed")), CStatusLabel::TONE_DANGER);
		ShowProxyTestResult(Localization::Get(_T("test.start_failed")));
		ATLTRACE("OnBnClickedTestproxy -> Start failed.\r\n");
		m_proxyTestPhase = PROXY_TEST_NONE;
		return;
	}
	m_btnTest.SetWindowText(Localization::Get(_T("action.cancel_test")));
	m_bIsTesting = TRUE;
	UpdateChainButtons();

}

LRESULT CPage1::OnManagedChainTestResult(WPARAM generation, LPARAM elapsed)
{
	if (!m_managedChainTesting || generation != m_testGeneration) return 0;
	m_managedChainTesting = false;
	m_bIsTesting = FALSE;
	m_btnTest.SetWindowText(Localization::Get(L"action.test_current"));
	UpdateChainButtons();
	const CString status = elapsed > 0 ? (m_chainMode ? Localization::Format(L"profile.chain_test_passed", (unsigned long)elapsed) :
		Localization::Get(L"profile.isolated_test_passed")) :
		Localization::Get(L"status.test_failed");
	m_staticTestProxy.SetStatus(status, elapsed > 0 ? CStatusLabel::TONE_SUCCESS : CStatusLabel::TONE_DANGER);
	if (g_MainTab) g_MainTab->GetPage3()->RefreshQuickProfileCombo();
	return 0;
}

BOOL CPage1::StartProxyTestPhase(const PRCClient& client, int phase,
	LPCTSTR statusKey)
{
	++m_testGeneration;
	m_testCompletionPending = false;
	m_testCompletionDetail.Empty();
    m_singleTestStage = PTS_WAITING;
	if (!m_pTestProxy || m_pProxyTester)
	{
		WSASetLastError(WSAEINVAL);
		return FALSE;
	}

	m_pProxyTester = m_pTestProxy->CreateTester();
	if (!m_pProxyTester)
	{
		WSASetLastError(WSAENOBUFS);
		return FALSE;
	}
	WSASetLastError(0);

	m_proxyTestPhase = phase;
	// Start may synchronously report a more specific DoH/transport stage.
	// Set the initial caption first so that it cannot overwrite that event.
	if (statusKey && statusKey[0])
		m_staticTestProxy.SetStatus(Localization::Get(statusKey), CStatusLabel::TONE_INFO);
	PRCClient mutableClient = client;
	const BOOL started = m_testChain.size() > 1
		? m_pProxyTester->StartChain(this, &mutableClient, &m_testChain[0], (INT)m_testChain.size())
		: m_pProxyTester->Start(this, &mutableClient, &m_testProxyInfo);
	if (!started)
	{
		const int error = WSAGetLastError();
		m_pProxyTester->Release();
		m_pProxyTester = NULL;
		m_proxyTestPhase = PROXY_TEST_NONE;
		WSASetLastError(error);
		return FALSE;
	}

	return TRUE;
}

BOOL CPage1::SupportsIpv6ProxyTest()
{
	const int proxyType = m_testProxyInfo.GetProxyType();
	return proxyType == PROXYTYPE_NOPROXY || proxyType == PROXYTYPE_SOCKS5 ||
		proxyType == PROXYTYPE_HTTP11 || proxyType == PROXYTYPE_SSH;
}

BOOL CPage1::StartIpv6ProxyTest()
{
	m_testIpv6Error = 0;
	m_testIpv6Address.Empty();
	if (!SupportsIpv6ProxyTest())
	{
		m_testIpv6Result = IPV6_TEST_UNSUPPORTED;
		return FALSE;
	}

	PRCClient ipv6Client;
	ipv6Client.zero();
	ipv6Client.sType = SOCK_STREAM;
	// The default is a published Google Public DNS IPv6 resolver. Keep the
	// address configurable so deployments can replace the third-party probe
	// without rebuilding ProxyLane. A literal IPv6 address is required: using a
	// hostname could let the proxy select IPv4 and produce a false positive.
	CString ipv6TestAddress = g_ini.GetString(_T("options"),
		_T("IPv6TestAddress"), _T("2001:4860:4860::8888"));
	ipv6TestAddress.Trim();
	if (ipv6TestAddress.GetLength() > 2 && ipv6TestAddress[0] == _T('[') &&
		ipv6TestAddress[ipv6TestAddress.GetLength() - 1] == _T(']'))
	{
		ipv6TestAddress = ipv6TestAddress.Mid(1,
			ipv6TestAddress.GetLength() - 2);
	}
	CStringA ipv6TestAddressA(ipv6TestAddress);
	if (!ipv6Client.dstAddr.SetIP(ipv6TestAddressA) ||
		!ipv6Client.dstAddr.IsIPv6())
	{
		m_testIpv6Result = IPV6_TEST_INVALID_CONFIG;
		return FALSE;
	}
	ipv6Client.dstAddr.SetPort(53);
	m_testIpv6Address = ipv6TestAddress;
	if (StartProxyTestPhase(ipv6Client, PROXY_TEST_IPV6,
		_T("status.testing_ipv6")))
		return TRUE;
	// A direct connect may fail immediately (for example, no IPv6 route).
	m_testIpv6Error = WSAGetLastError();
	if (!m_testIpv6Error) m_testIpv6Error = WSAEFAULT;
	m_testIpv6Result = ClassifyIpv6TestResult(m_testIpv6Error);
	return FALSE;
}

int CPage1::ClassifyIpv6TestResult(int errorCode) const
{
	if (errorCode == 0)
		return IPV6_TEST_AVAILABLE;

	// Failure of one target is not proof that IPv6 is unsupported.
	if (errorCode == PROXYERROR_REQUESTFAILED ||
		errorCode == WSAEAFNOSUPPORT || errorCode == WSAENETUNREACH ||
		errorCode == WSAEHOSTUNREACH || errorCode == WSAECONNREFUSED ||
		errorCode == WSAEADDRNOTAVAIL || errorCode == WSAENETDOWN)
		return IPV6_TEST_TARGET_FAILED;

	// Timeouts and unrelated setup/transport errors remain inconclusive.
	return IPV6_TEST_UNKNOWN;
}

INT_PTR CPage1::ShowProxyTestResult(const CString& error, LPCTSTR actionKey)
{
	typedef CProxyTestResultRow Result;
	typedef CProxyTestResultDialog::Row Row;
	const auto text = [](LPCTSTR key) { return Localization::Get(key); };
	std::vector<Row> rows;
	rows.push_back({ m_testTcpPassed ? Result::Passed : Result::Failed, text(m_testProxyInfo.dohEnabled ? L"test.result.doh" : L"test.result.tcp"),
		text(m_testTcpPassed ? L"test.result.passed" : L"test.result.failed"),
		m_testTcpPassed ? m_testTcpTarget : actionKey ? text(_T("test.ssh_unknown_key")) : error });
	const BOOL direct = m_testProxyInfo.GetProxyType() == PROXYTYPE_NOPROXY && m_testChain.empty();
	const BOOL udpSupported = ProxyTransportPolicy::SupportsUdpProxy(m_testProxyInfo.GetProxyType()) && m_testChain.empty();
	const BOOL udpUnsupported = !udpSupported || m_testUdpError == PROXYERROR_UDP_UNSUPPORTED;
	const BOOL udpFailed = m_testUdpRequested && m_testTcpPassed && !m_testUdpPassed && !udpUnsupported;
	LPCTSTR udpStatus = direct ? _T("test.result.skipped") : m_testUdpPassed ? _T("test.result.passed") : udpUnsupported ? _T("test.result.unsupported") :
		udpFailed ? _T("test.result.failed") : !m_testUdpRequested ? _T("test.result.disabled") : _T("test.result.skipped");
	CString udpNote = text(direct ? _T("test.result.udp_direct") : m_testUdpPassed ? _T("test.result.udp_ok") :
		!m_testChain.empty() ? _T("test.result.udp_chain") : !udpSupported ? _T("test.result.udp_protocol") :
		udpUnsupported ? _T("test.result.udp_server") : !m_testUdpRequested ? _T("test.result.udp_disabled") : _T("test.result.prerequisite"));
	if (udpFailed) udpNote = ProxyTestErrorDescription(m_testUdpError, FALSE);
	const bool suggestBlockUdp = !direct && udpUnsupported && m_btnBlockUDP.GetCheck() != BST_CHECKED;
	if (suggestBlockUdp)
		udpNote = text(L"test.result.udp_suggest_block");
	rows.push_back({ m_testUdpPassed ? Result::Passed : udpFailed ? Result::Failed : Result::Skipped,
		text(_T("test.result.udp")), text(udpStatus), udpNote, suggestBlockUdp });
	Result::State ipv6State = Result::Skipped;
	LPCTSTR ipv6Status = _T("test.result.skipped"), ipv6Note = _T("test.result.prerequisite");
	switch (m_testIpv6Result)
	{
	case IPV6_TEST_AVAILABLE:
		ipv6State = Result::Passed; ipv6Status = _T("test.result.passed"); break;
	case IPV6_TEST_TARGET_FAILED:
		ipv6State = Result::Failed; ipv6Status = _T("test.result.failed"); break;
	case IPV6_TEST_UNSUPPORTED:
		ipv6Status = _T("test.result.unsupported"); ipv6Note = _T("test.result.ipv6_unsupported"); break;
	case IPV6_TEST_INVALID_CONFIG:
		ipv6State = Result::Warning; ipv6Status = _T("test.result.invalid"); ipv6Note = _T("test.result.ipv6_invalid"); break;
	case IPV6_TEST_UNKNOWN:
		ipv6State = Result::Warning;
		ipv6Status = m_testIpv6Error == WSAETIMEDOUT ? _T("test.result.timeout") : _T("test.result.unknown"); break;
	}
	CString ipv6Target = text(ipv6Note);
	if (!m_testIpv6Address.IsEmpty() && m_testIpv6Result != IPV6_TEST_NOT_RUN)
		ipv6Target = Localization::Format(_T("test.result.ipv6_target"), (LPCTSTR)m_testIpv6Address);
	rows.push_back({ ipv6State, text(_T("test.result.ipv6")), text(ipv6Status), ipv6Target });
	if (!m_chainProgress.empty())
	{
		m_chainElapsed = GetTickCount() - m_chainStarted;
		m_chainProgressRunning = false; KillTimer(0x312);
		m_chainConclusion = Localization::Format(m_testProxyInfo.dohEnabled ? L"chain.test.doh_results" : L"chain.test.results",
			(LPCTSTR)rows[0].status, (LPCTSTR)rows[1].status, (LPCTSTR)rows[2].status);
		for (int i = 0; i < (int)m_chainProgress.size(); ++i)
			if (ChainLinkFailed(i)) { m_chainConclusion = L"\u00d7 " + ChainLinkText(i); break; }
		UpdateChainProgress();
	}
	CProxyTestResultDialog dialog(rows, actionKey ? error : CString(), this);
	return dialog.DoModal();
}

void CPage1::OnProxyTesterCallback(IProxyTester *pTester, int nErrorCode, WPARAM wParam, LPARAM lParam)
{
	if (pTester != m_pProxyTester || m_testCompletionPending || !GetSafeHwnd()) return;
	if (HIWORD(nErrorCode) != LAYERCALLBACK_LAYERSPECIFIC)
	{
		HandleProxyTesterCallback(pTester, nErrorCode, wParam, lParam);
		return;
	}
	m_testCompletionCode = nErrorCode;
	m_testCompletionParam = wParam;
	m_testCompletionDetail.Empty();
	const int code = LOWORD(nErrorCode);
	// These callback strings belong to the transport; retain them before returning.
	if (lParam && ((m_proxyTestPhase == PROXY_TEST_TCP && m_testProxyInfo.dohEnabled && code) ||
		code == PROXYERROR_SSH_HOSTKEY_UNKNOWN || code == PROXYERROR_SSH_HOSTKEY_CHANGED))
		m_testCompletionDetail = reinterpret_cast<LPCSTR>(lParam);
	m_testCompletionPending = true;
	pTester->Stop();
	if (!PostMessage(ProxyTestCompletedMessage, m_testGeneration))
	{
		// Fail closed without a modal loop or timer polling if posting fails.
		m_testCompletionPending = false;
		m_pProxyTester = NULL;
		pTester->Release();
		m_bIsTesting = FALSE;
		m_proxyTestPhase = PROXY_TEST_NONE;
		m_chainProgressRunning = false; KillTimer(0x312);
		m_chainConclusion = Localization::Get(L"test.start_failed");
		UpdateChainProgress();
		m_staticTestProxy.SetStatus(m_chainConclusion, CStatusLabel::TONE_DANGER);
		m_btnTest.SetWindowText(Localization::Get(L"action.test_current"));
		UpdateChainButtons();
	}
}

LRESULT CPage1::OnProxyTestCompleted(WPARAM generation, LPARAM)
{
	if (generation != m_testGeneration || !m_testCompletionPending || !m_pProxyTester) return 0;
	m_testCompletionPending = false;
	const CStringA detail = m_testCompletionDetail;
	HandleProxyTesterCallback(m_pProxyTester, m_testCompletionCode, m_testCompletionParam,
		detail.IsEmpty() ? 0 : reinterpret_cast<LPARAM>((LPCSTR)detail));
	return 0;
}

void CPage1::HandleProxyTesterCallback(IProxyTester *pTester, int nErrorCode, WPARAM wParam, LPARAM lParam)
{
	ATLASSERT(pTester == m_pProxyTester);

	int nType = HIWORD(nErrorCode);
	int nCode = LOWORD(nErrorCode);

	CString szText;
    if (nType == LAYERCALLBACK_DOHTEST && m_proxyTestPhase == PROXY_TEST_TCP) {
        m_testDohQuerying = nCode == DTS_QUERYING;
        if (nCode == DTS_CONNECTING) {
            m_singleTestStage = PTS_WAITING;
            m_chainProgress.assign(m_chainProgress.size(), ProxyTestHopProgress());
            for (auto& error : m_chainErrors) error.Empty();
            m_chainFollowed = -1;
        }
        if (m_chainProgressRunning) UpdateChainProgress();
        else m_staticTestProxy.SetStatus(Localization::Get(m_testDohQuerying ? L"test.doh_querying" : L"test.doh_connecting"), CStatusLabel::TONE_INFO);
        return;
    }
	if (nType == LAYERCALLBACK_TESTPROGRESS)
	{
		const int hop = (int)wParam;
        if (m_testChain.empty() && nCode > PTS_WAITING && nCode < PTS_PASSED) m_singleTestStage = nCode;
		if (m_proxyTestPhase == PROXY_TEST_TCP && hop >= 0 && hop < (int)m_chainProgress.size())
		{
			m_chainProgress[hop].Apply(nCode, (DWORD)lParam);
			UpdateChainProgress(true);
			m_chainView.Invalidate(FALSE);
		}
		return;
	}

	if (nType == LAYERCALLBACK_STATECHANGE)
	{
		if (m_chainProgressRunning) { UpdateChainProgress(); return; }
		if (m_proxyTestPhase == PROXY_TEST_IPV6)
		{
			szText = Localization::Get(_T("status.testing_ipv6"));
		}
		else if (m_proxyTestPhase == PROXY_TEST_UDP)
		{
			szText = Localization::Get(_T("status.testing_udp"));
		}
		else if(nCode == connecting)
		{
			szText = Localization::Get(_T("status.connecting"));
		}else if (nCode == connected)
		{
			szText = Localization::Get(_T("status.negotiating"));
		}else
		{
			return;
		}
		m_staticTestProxy.SetStatus(szText, CStatusLabel::TONE_INFO);

		return;
	}else if (nType == LAYERCALLBACK_LAYERSPECIFIC)
	{
		const int completedPhase = m_proxyTestPhase;
        const int reportedHop = pTester->GetFailedHop();
        const bool chainHop = reportedHop >= 0 && reportedHop < (int)m_testChain.size() && reportedHop < (int)m_chainProgress.size();
        const int failedStage = chainHop ? m_chainProgress[reportedHop].lastActiveStage : m_singleTestStage;
        const CString sshDetail = m_testDohQuerying ? CString() : ProxyTestSshErrorDescription(nCode,
            chainHop ? m_testChain[reportedHop] : m_testProxyInfo, failedStage, (int)wParam);
        CString dohDetail;
        if (completedPhase == PROXY_TEST_TCP && m_testProxyInfo.dohEnabled && nCode && lParam &&
            nCode != PROXYERROR_SSH_HOSTKEY_UNKNOWN && nCode != PROXYERROR_SSH_HOSTKEY_CHANGED) {
            dohDetail = CString(CStringA(reinterpret_cast<LPCSTR>(lParam)).Left(2048));
            dohDetail.Replace(L'\r', L' '); dohDetail.Replace(L'\n', L' ');
        }
		if (completedPhase == PROXY_TEST_TCP && nCode == 0) m_testTcpPassed = TRUE;
		if (completedPhase == PROXY_TEST_UDP)
		{
			m_testUdpPassed = nCode == 0;
			m_testUdpError = nCode;
		}
		// Stop callbacks before entering the result dialog's modal message loop.
		pTester->Stop();

		if (completedPhase == PROXY_TEST_TCP && nCode && !m_chainProgress.empty())
		{
			m_chainFailureCode = nCode;
			const int hop = pTester->GetFailedHop();
			if (hop >= 0 && hop < (int)m_chainErrors.size())
				// The legacy generic error names the final test target even when
				// the failed request was actually directed at the next proxy.
				m_chainErrors[hop] = ChainLinkFailed(hop) &&
					(nCode == PROXYERROR_REQUESTFAILED || nCode == PROXYERROR_NOCONN)
					? CString() : !sshDetail.IsEmpty() ? sshDetail : ProxyTestErrorDescription(nCode, FALSE);
            if (hop >= 0 && hop < (int)m_chainErrors.size() && !dohDetail.IsEmpty())
                m_chainErrors[hop] += L"\r\n" + dohDetail;
		}
		if (completedPhase == PROXY_TEST_IPV6)
		{
			m_testIpv6Error = nCode;
			m_testIpv6Result = ClassifyIpv6TestResult(nCode);
			// IPv6 capability is supplementary information. The ordinary proxy
			// test remains successful even when IPv6 is unavailable or unknown.
			nCode = 0;
		}
		else if (nCode == 0 && completedPhase == PROXY_TEST_TCP &&
			m_testUdpRequested)
		{
			pTester->Release();
			m_pProxyTester = NULL;

			PRCClient udpClient;
			udpClient.zero();
			udpClient.sType = SOCK_DGRAM;
			udpClient.dstAddr.SetIP("8.8.8.8");
			udpClient.dstAddr.SetPort(53);
			if (StartProxyTestPhase(udpClient, PROXY_TEST_UDP,
				_T("status.testing_udp")))
				return;
			m_testUdpError = PROXYERROR_UDP_RELAY_FAILED;
			if (StartIpv6ProxyTest()) return;
			nCode = 0;
		}
		else if ((nCode == 0 && completedPhase == PROXY_TEST_TCP) || completedPhase == PROXY_TEST_UDP)
		{
			pTester->Release();
			m_pProxyTester = NULL;
			if (StartIpv6ProxyTest())
				return;
			// Unsupported protocols and a locally failed probe setup are both
			// reported with the otherwise successful base test below.
			nCode = 0;
		}

		if(nCode == 0)
		{
			const BOOL ipv6NeedsAttention =
				m_testIpv6Result == IPV6_TEST_TARGET_FAILED ||
				m_testIpv6Result == IPV6_TEST_UNSUPPORTED;
			const BOOL ipv6AlreadyBlocked =
				m_btnBlockIPv6.GetCheck() == BST_CHECKED;
			if (m_testUdpError && m_testUdpError != PROXYERROR_UDP_UNSUPPORTED)
			{
				m_staticTestProxy.SetStatus(Localization::Get(L"status.test_failed"), CStatusLabel::TONE_DANGER);
			}
			else if (m_profileDirty && m_runtimeDirty)
			{
				m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_passed_unsaved_unapplied")), CStatusLabel::TONE_WARNING);
			}
			else if (m_runtimeDirty)
			{
				m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_passed_unapplied")), CStatusLabel::TONE_WARNING);
			}
			else if (m_profileDirty)
			{
				m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_passed_unsaved")), CStatusLabel::TONE_WARNING);
			}
			else if (m_testIpv6Result == IPV6_TEST_AVAILABLE)
				m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_passed_saved")), CStatusLabel::TONE_SUCCESS);
			else if (ipv6NeedsAttention && ipv6AlreadyBlocked)
				m_staticTestProxy.SetStatus(Localization::Get(
					_T("status.test_passed_ipv6_blocked")),
					CStatusLabel::TONE_INFO);
			else
				m_staticTestProxy.SetStatus(Localization::Get(
					m_testIpv6Result == IPV6_TEST_UNSUPPORTED
						? _T("status.test_passed_ipv6_unsupported")
						: m_testIpv6Result == IPV6_TEST_TARGET_FAILED
							? _T("status.test_passed_ipv6_target_failed")
							: _T("status.test_passed_ipv6_unknown")),
					CStatusLabel::TONE_WARNING);

			ShowProxyTestResult(CString());
		}else
		{
			switch (nCode)
			{
			case PROXYERROR_SSH_UNAVAILABLE:
                szText = Localization::Get(L"test.ssh_unavailable"); break;
            case PROXYERROR_SSH_HOSTKEY_UNKNOWN:
                szText = Localization::Get(L"test.ssh_unknown_key"); break;
            case PROXYERROR_SSH_HOSTKEY_CHANGED:
                szText = Localization::Get(L"test.ssh_changed_key"); break;
            case PROXYERROR_NOCONN:
				szText = Localization::Get(m_testProxyInfo.GetProxyType() == PROXYTYPE_NOPROXY ?
					L"test.direct_connection_failed" : L"test.no_connection");
				break;
				/* fall through */
			case PROXYERROR_REQUESTFAILED:
				szText = Localization::Get(m_testProxyInfo.GetProxyType() == PROXYTYPE_NOPROXY ?
					L"test.direct_connection_failed" : L"test.target_failed");
				break;
			case PROXYERROR_AUTHREQUIRED:
				szText = Localization::Get(_T("test.auth_required"));
				break;
			case PROXYERROR_AUTHTYPEUNKNOWN:
				szText = Localization::Get(_T("test.auth_unknown"));
				break;
			case PROXYERROR_AUTHFAILED:
				szText = Localization::Get(_T("test.auth_failed"));
				break;
			case PROXYERROR_SECURE_UNAVAILABLE:
				szText = Localization::Get(_T("test.secure_unavailable"));
				break;
			case PROXYERROR_SECURE_HANDSHAKE:
				szText = Localization::Get(_T("test.secure_handshake_failed"));
				break;
			case PROXYERROR_UDP_UNSUPPORTED:
				szText = Localization::Get(_T("test.udp_unsupported"));
				break;
			case PROXYERROR_UDP_RELAY_FAILED:
				szText = Localization::Get(_T("test.udp_relay_failed"));
				break;

			default:
				szText = ProxyTestErrorDescription(nCode, m_testProxyInfo.GetProxyType() == PROXYTYPE_NOPROXY);
				break;
			}
            if (!sshDetail.IsEmpty()) szText = sshDetail;
			// In a chain, say which hop the failure belongs to.
			const int failedHop = m_testChain.size() > 1 && m_pProxyTester ? m_pProxyTester->GetFailedHop() : -1;
			if (ChainLinkFailed(failedHop))
				szText = ChainLinkText(failedHop);
			else if (failedHop >= 0 && failedHop < (int)m_testChainNames.size())
				szText = Localization::Format(_T("test.chain_hop"), failedHop + 1,
					(LPCTSTR)m_testChainNames[failedHop], (LPCTSTR)szText);
			LPCTSTR statusKey = _T("status.test_failed");
            if (!dohDetail.IsEmpty()) szText += L"\r\n\r\n" + dohDetail;
			if (m_profileDirty && m_runtimeDirty)
				statusKey = _T("status.test_failed_unsaved_unapplied");
			else if (m_runtimeDirty)
				statusKey = _T("status.test_failed_unapplied");
			else if (m_profileDirty)
				statusKey = _T("status.test_failed_unsaved");
			m_staticTestProxy.SetStatus(Localization::Get(statusKey), CStatusLabel::TONE_DANGER);
            if ((nCode == PROXYERROR_SSH_HOSTKEY_UNKNOWN || nCode == PROXYERROR_SSH_HOSTKEY_CHANGED) && lParam) {
                const CString fingerprint = SshProfile::Decode(reinterpret_cast<LPCSTR>(lParam));
                szText += L"\r\n\r\n" + fingerprint;
                if (nCode == PROXYERROR_SSH_HOSTKEY_UNKNOWN && SshProfile::ValidFingerprint(fingerprint)) {
                    ProxyInfo endpoint = failedHop >= 0 && failedHop < (int)m_testChain.size() ? m_testChain[failedHop] : m_testProxyInfo;
                    CString address; address.Format(L"\r\n%s:%d", (LPCTSTR)(CString)endpoint.strProxyHost, endpoint.nProxyPort);
                    szText += address + L"\r\n\r\n" + Localization::Get(L"test.ssh_trust_key");
                    if (ShowProxyTestResult(szText, _T("test.result.trust_key")) == IDYES) {
                        if (failedHop < 0) {
                            m_editTransportPsk.SetWindowText(fingerprint); OnProfileFieldChanged();
                        } else {
                            CfgProxyItem item; item.strName = m_testChainNames[failedHop];
                            if (m_profileStore.Load(item)) {
                                item.strTransportPsk = fingerprint;
                                if (!m_profileStore.Save(item)) MessageBox(Localization::Get(L"profile.save_failed_title"));
                                SetRuntimeDirty(TRUE);
                            }
                        }
                    }
                } else ShowProxyTestResult(szText);
            } else ShowProxyTestResult(szText);
		}

		if (m_pProxyTester)
		{
			m_pProxyTester->Release();
			m_pProxyTester = NULL;
		}
		m_btnTest.SetWindowText(Localization::Get(_T("action.test_current")));
		m_bIsTesting = FALSE;
		UpdateChainButtons();
		m_proxyTestPhase = PROXY_TEST_NONE;

	}

}
void CPage1::OnEnChangeEditAddr()
{
	// Loading a full profile already supplies a separate port. Do not interpret
	// an IPv6 address as the interactive host:port shorthand while filling it.
	if (m_loadingProfile)
		return;
	CString strHost;
	m_edit_HostName.GetWindowText(strHost);

	int iPos = strHost.Find(':');
	if (iPos > 0)
	{
		CString strPort;

		strPort = strHost.Right(strHost.GetLength()-iPos-1);
		strHost = strHost.Left(iPos);

		m_edit_HostName.SetWindowText(strHost);
		m_edit_Port.SetWindowText(strPort);
	}
	OnProfileFieldChanged();
}

void CPage1::OnCfgoptLoad()
{
	CString name;
	m_cfgls.GetWindowText(name);
	SelectProfileFromDisk(name);
}

void CPage1::OnCfgoptSave()
{
	SaveEditedProfile(true);
}

void CPage1::OnCfgoptSaveOnly()
{
	if (m_profileDirty)
		SaveEditedProfile(false);
}

void CPage1::SaveEditedProfile(bool apply)
{
	m_cfgls.GetWindowText(m_draftProfileName);
	m_draftProfileName.Trim();
	if (!SaveCurrentProfile(m_draftProfileName, apply))
		return;

	if (g_MainTab)
		g_MainTab->GetPage3()->RefreshQuickProfileCombo();

	if (!apply)
	{
		ShowProfileNotice(Localization::Get(L"profile.saved_only"), NULL, CStatusLabel::TONE_SUCCESS);
		return;
	}

	if (IsProxyRunning())
	{
		if (ApplyRuntimeSettings())
			MessageBox(Localization::Get(_T("apply.saved_success")),
				Localization::Get(_T("apply.saved_success_title")), MB_ICONINFORMATION);
		else
			ShowProfileNotice(Localization::Get(L"profile.saved_apply_failed"), nullptr, CStatusLabel::TONE_DANGER);
	}
}

void CPage1::OnCfgoptDelete()
{
	CString strName;
	int idx = m_cfgls.GetCurSel();
	if (idx >= 0)
	{
		m_cfgls.GetLBText(idx, strName);
		if (strName.GetLength() > 0)
		{
			const bool deletingChain = m_chainMode;
			const CString group = m_chainGroup;
			if (deletingChain && IsProxyRunning() && m_lastRunningProfileName.CompareNoCase(strName) == 0)
			{
				MessageBox(Localization::Get(L"experience.delete_in_use"), Localization::Get(L"profile.delete_title"), MB_OK | MB_ICONWARNING);
				return;
			}
			CString prompt = Localization::Format(_T("profile.delete_confirm"), (LPCTSTR)strName);
			// A hop of other chains: say which ones stop working.
			std::vector<CString> users;
			if (m_profileStore.ListChainUsers(strName, users) && !users.empty())
			{
				CString list;
				for (const CString& user : users)
					list += (list.IsEmpty() ? L"" : L", ") + user;
				prompt = Localization::Format(_T("profile.chain_used_by"), (LPCTSTR)strName, (LPCTSTR)list);
			}
			if (MessageBox(prompt, Localization::Get(_T("profile.delete_title")),
				MB_OKCANCEL | MB_ICONWARNING) != IDOK)
			{
				return;
			}

			if (!m_profileStore.Delete(strName))
			{
				MessageBox(Localization::Get(L"recent.write_failed"), Localization::Get(L"profile.delete_title"), MB_OK | MB_ICONWARNING);
				return;
			}
			m_cfgls.DeleteString(idx);
			RefreshRunningChain(strName);
			m_loadingProfile = TRUE;
			m_cfgls.SetCurSel(-1);
			m_cfgls.SetWindowText(strName);
			m_loadingProfile = FALSE;
			m_loadedProfileName.Empty();
			m_draftProfileName = strName;
			SetProfileDirty(!deletingChain);
			if (deletingChain) SelectChainGroup(group);
			if (g_MainTab)
			{
				if (CPage3* page3 = g_MainTab->GetPage3())
				{
					page3->DeleteChainMeasurement(strName);
					page3->InvalidateLatencyCache();
					page3->RefreshQuickProfileCombo();
				}
			}
		}
	}
}

void CPage1::UILoadCfg( CfgProxyItem *item )
{
	m_loadingProfile = TRUE;
	m_emptyChainGroup = false;
	m_chainMode = item ? item->bChain : FALSE;
    m_sshAuth.Load(item ? &item->pi : NULL);
	m_vmessControls.Load((item && item->bVmess) ? &item->vmess : NULL);
	m_currentSubscription = (item && item->bSubscription) ? item->subscription : Vmess::SubscriptionConfig();
	m_currentSubNodes.clear();
	if (item && item->bSubscription && !item->subscription.id.empty())
	{
		const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
		const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
			std::wstring(static_cast<LPCWSTR>(cfgDir)), item->subscription.id);
		std::string parseErr;
		if (!cachePath.empty())
			Vmess::LoadCachedSubscriptionNodes(cachePath, m_currentSubNodes, parseErr);
	}
	m_subscriptionControls.Load(
		(item && item->bSubscription) ? &m_currentSubscription : NULL,
		m_currentSubNodes);
	if (item == NULL)
	{
		m_timezoneMode = TIMEZONE_MODE_OFF;
		m_manualTimezoneKey.Empty();
		m_languageOverrideMode = 0;
		m_manualLanguageTag.Empty();
		m_cbProxyType.SelectString(0, _T("SOCKS5"));
		m_edit_HostName.SetWindowText(_T(""));
		m_edit_Port.SetWindowText(_T("7890"));
		m_edit_User.SetWindowText(_T(""));
		m_edit_Pass.SetWindowText(_T(""));
		m_cbTransport.SetCurSel(PROXY_TRANSPORT_PLAIN);
		m_editTransportPsk.SetWindowText(_T(""));
		m_btnHookTCP.SetCheck(BST_CHECKED);
		m_btnHookUDP.SetCheck(BST_CHECKED);
		m_btnBlockUDP.SetCheck(BST_UNCHECKED);
		m_btnBlockIPv6.SetCheck(BST_UNCHECKED);
		m_btnBlockPing.SetCheck(BST_UNCHECKED);
		RefreshTimezoneCheckbox();
		m_btnDNSLocal.SetCheck(BST_UNCHECKED);
		m_btnDNSRemote.SetCheck(BST_CHECKED);
        m_btnDNSDoh.SetCheck(BST_UNCHECKED);
        m_editDohUrl.SetWindowText(L"https://dns.google/dns-query");
        m_editDohBootstrap.SetWindowText(L"8.8.8.8, 8.8.4.4");
		m_btnRedirectPrivateDNS.SetCheck(BST_CHECKED);
		m_editRedirectDNS.SetWindowText(_T("8.8.8.8"));
		m_btnHookChildProcess.SetCheck(BST_CHECKED);
		m_editChildFilter.SetWindowText(_T(""));
		m_radioChildFilterInclude.SetCheck(BST_CHECKED);
		m_radioChildFilterExclude.SetCheck(BST_UNCHECKED);
		m_editTargetFilter.SetWindowText(_T(""));
		m_radioTargetFilterBypass.SetCheck(BST_CHECKED);
		m_radioTargetFilterProxy.SetCheck(BST_UNCHECKED);
		UpdateChildFilterEnable();
	}
	else
	{
		m_timezoneMode = item->timezoneMode;
		m_manualTimezoneKey = item->manualTimezoneKey;
		m_languageOverrideMode = item->languageOverrideMode;
		m_manualLanguageTag = item->manualLanguageTag;

		CString szType, szHost, szPort, szUser, szPass;

		szType = item->pi.strProxyType;
		szHost = item->pi.strProxyHost;
		szPort.Format(_T("%d"), item->pi.nProxyPort);
		if (szType.CompareNoCase(_T("NOPROXY")) == 0 && !item->pi.nProxyPort)
			szPort.Empty();
		szUser = item->pi.GetProxyType() == PROXYTYPE_SSH ? SshProfile::Decode(item->pi.strProxyUser.szbuf) : (CString)item->pi.strProxyUser;
		szPass = item->pi.GetProxyType() == PROXYTYPE_SSH ? SshProfile::Decode(item->pi.strProxyPass.szbuf) : (CString)item->pi.strProxyPass;

		// Retain unsupported legacy profiles for editing, but do not leave the
		// previous selection active (which would silently change their protocol).
		if (szType.CompareNoCase(L"HTTP10") == 0 || szType.CompareNoCase(L"HTTP11") == 0) szType = L"HTTP";
		SelectProtocolType(szType);
		m_edit_HostName.SetWindowText(szHost);
		m_edit_Port.SetWindowText(szPort);
		m_edit_User.SetWindowText(szUser);
		m_edit_Pass.SetWindowText(szPass);
		m_cbTransport.SetCurSel(item->nTransportMode ==
			PROXY_TRANSPORT_GONC_TLS_PSK ? PROXY_TRANSPORT_GONC_TLS_PSK :
			PROXY_TRANSPORT_PLAIN);
		m_editTransportPsk.SetWindowText(item->strTransportPsk);

		m_btnHookTCP.SetCheck(item->bHookTCP ? BST_CHECKED : BST_UNCHECKED);
		m_btnHookUDP.SetCheck(item->bHookUDP ? BST_CHECKED : BST_UNCHECKED);
		m_btnBlockUDP.SetCheck(item->bBlockUDP ? BST_CHECKED : BST_UNCHECKED);
		m_btnBlockIPv6.SetCheck(item->bBlockIPv6 ? BST_CHECKED : BST_UNCHECKED);
		m_btnBlockPing.SetCheck(item->bBlockPing ? BST_CHECKED : BST_UNCHECKED);
		RefreshTimezoneCheckbox();
		m_btnHookChildProcess.SetCheck(item->bHookChildProcess ? BST_CHECKED : BST_UNCHECKED);
		m_btnDNSLocal.SetCheck(item->dnsOpt==PSI_DNSOPT_LOCAL ? BST_CHECKED : BST_UNCHECKED);
		m_btnDNSRemote.SetCheck(item->dnsOpt == PSI_DNSOPT_REMOTE);
        m_btnDNSDoh.SetCheck(item->dnsOpt == PSI_DNSOPT_DOH);
        m_editDohUrl.SetWindowText(item->strDohUrl);
        m_editDohBootstrap.SetWindowText(item->strDohBootstrap);
		m_btnRedirectPrivateDNS.SetCheck(item->bRedirectPrivateDNS ? BST_CHECKED : BST_UNCHECKED);
		m_editRedirectDNS.SetWindowText(item->strRedirectDNS);

		m_editChildFilter.SetWindowText(item->strChildFilter);
		BOOL bInclude = (item->nChildFilterMode == CHILDFILTER_MODE_INCLUDE);
		m_radioChildFilterInclude.SetCheck(bInclude ? BST_CHECKED : BST_UNCHECKED);
		m_radioChildFilterExclude.SetCheck(bInclude ? BST_UNCHECKED : BST_CHECKED);
		m_editTargetFilter.SetWindowText(item->strTargetFilter);
		BOOL bTgtProxy = (item->nTargetFilterMode == TARGETFILTER_MODE_PROXY);
		m_radioTargetFilterProxy.SetCheck(bTgtProxy ? BST_CHECKED : BST_UNCHECKED);
		m_radioTargetFilterBypass.SetCheck(bTgtProxy ? BST_UNCHECKED : BST_CHECKED);
		UpdateChildFilterEnable();
	}
	m_chainHops = item ? item->chainHops : std::vector<CString>();
	m_chainNodes = item ? item->chainNodes : std::vector<CString>();
	m_chainNodes.resize(m_chainHops.size());
	m_chainGroup = item ? item->chainGroup : CString();
	RefreshChainGroupCombo();
	RefreshChainView();
	ExpandConfiguredOptions();
	UpdateDnsRedirectEnable();
	UpdateTransportEnable();
	SetTimer(0x311, 300, NULL); // Debounce profile selection; no Shell work on the UI thread.
	m_loadedProfileName = item ? item->strName : _T("");
	m_draftProfileName = m_loadedProfileName;
	m_loadingProfile = FALSE;
	SetProfileDirty(FALSE);
	if (IsProxyRunning())
		SetRuntimeDirty(TRUE);
	LayoutSettingsPage();
}

void CPage1::UIGetCfg( CfgProxyItem *item )
{

	if (m_chainMode || !GetSettings(&item->pi))
	{
		// A chain has no server of its own (the store writes it as Type=CHAIN);
		// keep a direct placeholder rather than half-entered values.
		ZeroMemory(&item->pi, sizeof(item->pi));
		item->pi.szItemName = _T("myproxy");
		item->pi.strProxyType = _T("NOPROXY");
	}
	item->bChain = m_chainMode;
	item->chainHops = m_chainHops;
	item->chainNodes = m_chainNodes;
	item->chainGroup = m_chainGroup;
	item->bVmess = IsVmessSelected();
	item->vmess = Vmess::VmessNode();
	if (item->bVmess)
	{
		CString hostText, portText;
		m_edit_HostName.GetWindowText(hostText);
		m_edit_Port.GetWindowText(portText);
		m_vmessControls.Read(hostText, portText, item->vmess);
	}
	item->bSubscription = IsSubscriptionSelected();
	item->subscription = Vmess::SubscriptionConfig();
	if (item->bSubscription)
	{
		item->subscription = m_currentSubscription;
		item->subscription.url = VmessUi::ToUtf8(m_subscriptionControls.ReadUrl());
		item->subscription.selectedNode = VmessUi::ToUtf8(m_subscriptionControls.GetSelectedNodeName());
	}
	item->nTransportMode = m_cbTransport.GetCurSel() ==
		PROXY_TRANSPORT_GONC_TLS_PSK ? PROXY_TRANSPORT_GONC_TLS_PSK :
		PROXY_TRANSPORT_PLAIN;
	m_editTransportPsk.GetWindowText(item->strTransportPsk);
    if (item->pi.GetProxyType() == PROXYTYPE_SSH) item->strTransportPsk.Trim();
	if (item->pi.GetProxyType() == PROXYTYPE_NOPROXY)
	{
		item->nTransportMode = PROXY_TRANSPORT_PLAIN;
		item->strTransportPsk.Empty();
	}

	item->bHookTCP = m_btnHookTCP.GetCheck() == BST_CHECKED;
	item->bHookUDP = m_btnHookUDP.GetCheck() == BST_CHECKED;
	item->bBlockUDP = m_btnBlockUDP.GetCheck() == BST_CHECKED;
	item->bBlockIPv6 = m_btnBlockIPv6.GetCheck() == BST_CHECKED;
	item->bBlockPing = m_btnBlockPing.GetCheck() == BST_CHECKED;
	item->timezoneMode = m_timezoneMode;
	item->manualTimezoneKey = m_manualTimezoneKey;
	item->languageOverrideMode = m_languageOverrideMode;
	item->manualLanguageTag = m_manualLanguageTag;
	item->bHookChildProcess = m_btnHookChildProcess.GetCheck() == BST_CHECKED;
	item->dnsOpt = m_btnDNSDoh.GetCheck() ? PSI_DNSOPT_DOH : m_btnDNSLocal.GetCheck() ? PSI_DNSOPT_LOCAL : PSI_DNSOPT_REMOTE;
    m_editDohUrl.GetWindowText(item->strDohUrl); item->strDohUrl.Trim();
    m_editDohBootstrap.GetWindowText(item->strDohBootstrap); item->strDohBootstrap.Trim();
	item->bRedirectPrivateDNS =
		m_btnRedirectPrivateDNS.GetCheck() == BST_CHECKED;
	m_editRedirectDNS.GetWindowText(item->strRedirectDNS);
	item->strRedirectDNS.Trim();

	CString strFilter;
	m_editChildFilter.GetWindowText(strFilter);
	item->strChildFilter = strFilter;
	item->nChildFilterMode = (m_radioChildFilterInclude.GetCheck() == BST_CHECKED)
		? CHILDFILTER_MODE_INCLUDE : CHILDFILTER_MODE_EXCLUDE;

	CString strTgt;
	m_editTargetFilter.GetWindowText(strTgt);
	item->strTargetFilter = strTgt;
	item->nTargetFilterMode = (m_radioTargetFilterProxy.GetCheck() == BST_CHECKED)
		? TARGETFILTER_MODE_PROXY : TARGETFILTER_MODE_BYPASS;
}

void CPage1::OnBnClickedHookChildProcess()
{
	UpdateChildFilterEnable();
	OnProfileFieldChanged();
}

void CPage1::RefreshTimezoneCheckbox()
{
	if (m_btnLanguage.GetSafeHwnd())
		m_btnLanguage.SetCheck(m_languageOverrideMode != 0 ? BST_CHECKED : BST_UNCHECKED);
	if (!m_btnTimezone.GetSafeHwnd()) return;
	m_btnTimezone.SetCheck(m_timezoneMode == TIMEZONE_MODE_OFF ? BST_UNCHECKED : BST_CHECKED);
	if (m_blockPingTip.GetSafeHwnd())
	{
		m_timezoneHint = Localization::Get(m_timezoneMode == TIMEZONE_MODE_MANUAL
			? L"timezone.manual_hint" : L"timezone.new_process_hint");
		m_blockPingTip.UpdateTipText(m_timezoneHint, &m_btnTimezone);
	}
}

void CPage1::OnLanguageClicked()
{
	if (m_loadingProfile) return;
	if (m_btnLanguage.GetCheck() != BST_CHECKED)
		m_languageOverrideMode = 0;
	else if (m_languageOverrideMode == 0)
		m_languageOverrideMode = 1;
	OnProfileFieldChanged();
}

void CPage1::OnTimezoneClicked()
{
	if (m_loadingProfile)
		return;
	if (m_btnTimezone.GetCheck() == BST_CHECKED)
	{
		if (m_timezoneMode == TIMEZONE_MODE_OFF)
			m_timezoneMode = TIMEZONE_MODE_AUTO;
	}
	else
	{
		m_timezoneMode = TIMEZONE_MODE_OFF;
	}
	RefreshTimezoneCheckbox();
	OnProfileFieldChanged();
}

void CPage1::UpdateChildFilterEnable()
{
	BOOL bOn = (m_btnHookChildProcess.GetCheck() == BST_CHECKED);
	m_editChildFilter.EnableWindow(bOn);
	m_radioChildFilterExclude.EnableWindow(bOn);
	m_radioChildFilterInclude.EnableWindow(bOn);
	if (CWnd* pHint = GetDlgItem(IDC_STATIC_CHILDFILTER_HINT))
		pHint->EnableWindow(bOn);
	if (CWnd* pGrp = GetDlgItem(IDC_STATIC_CHILDFILTER_GROUP))
		pGrp->EnableWindow(bOn);
}

// 把 UI 上当前的子进程过滤规则发布到运行时快照（界面所见即生效）
void CPage1::PublishChildFilterSnapshot()
{
	CfgProxyItem cur;
	UIGetCfg(&cur);
	CSingleLock filterLock(&g_childFilterLock, TRUE);
	g_ChildInjectFilter.bEnabled = cur.bHookChildProcess;
	g_ChildInjectFilter.nMode = cur.nChildFilterMode;
	SplitFilterPatterns(cur.strChildFilter, g_ChildInjectFilter.patterns);
}

// 把 UI 上当前的目标地址过滤规则发布到运行时快照（界面所见即生效）
void CPage1::PublishTargetFilterSnapshot()
{
	CfgProxyItem cur;
	UIGetCfg(&cur);
	CSingleLock runtimeLock(&m_runtimeLock, TRUE);
	g_TargetInjectFilter.nMode = cur.nTargetFilterMode;
	SplitFilterPatterns(cur.strTargetFilter, g_TargetInjectFilter.patterns);
}

// 一并发布所有 profile 相关的运行时快照
void CPage1::PublishProfileSnapshots()
{
	PublishChildFilterSnapshot();
	PublishTargetFilterSnapshot();
}

// 切换 tab：只显示当前 tab 对应的控件组
void CPage1::ShowTab(int nTab)
{
	static const int idsBasic[] = {
		IDC_CHECK_HOOKTCP, IDC_CHECK_HOOK_UDP, IDC_CHECK_HOOKCHILDPROCESS, IDC_CHECK_BLOCKUDP,
		IDC_CHECK_BLOCK_IPV6, IDC_CHECK_BLOCK_PING, 0x2472, 0x2478,
		IDC_RADIO_DNSLOCAL, IDC_RADIO_DNSREMOTE, IDC_RADIO_DNSDOH, IDC_STATIC_GROUP_OTHER, IDC_STATIC_DNS_LABEL,
        IDC_STATIC_DOH_URL, IDC_EDIT_DOH_URL, IDC_EDIT_DOH_BOOTSTRAP,
		IDC_CHECK_REDIRECT_PRIVATE_DNS, IDC_EDIT_REDIRECT_DNS,
		0x2470, 0x2471 };
	static const int idsChild[] = {
		IDC_EDIT_CHILDFILTER, IDC_RADIO_CHILDFILTER_EXCLUDE, IDC_RADIO_CHILDFILTER_INCLUDE,
		IDC_STATIC_CHILDFILTER_HINT, IDC_STATIC_CHILDFILTER_GROUP };
	static const int idsTarget[] = {
		IDC_EDIT_TARGETFILTER, IDC_RADIO_TARGETFILTER_BYPASS, IDC_RADIO_TARGETFILTER_PROXY,
		IDC_STATIC_TARGETFILTER_HINT, IDC_STATIC_TARGETFILTER_GROUP };

	for (int i = 0; i < _countof(idsBasic);  i++) if (CWnd* w = GetDlgItem(idsBasic[i]))  w->ShowWindow(nTab == 0 ? SW_SHOW : SW_HIDE);
	for (int i = 0; i < _countof(idsChild);  i++) if (CWnd* w = GetDlgItem(idsChild[i]))  w->ShowWindow(nTab == 1 ? SW_SHOW : SW_HIDE);
	for (int i = 0; i < _countof(idsTarget); i++) if (CWnd* w = GetDlgItem(idsTarget[i])) w->ShowWindow(nTab == 2 ? SW_SHOW : SW_HIDE);

	m_radioTabBasic.SetCheck (nTab == 0 ? BST_CHECKED : BST_UNCHECKED);
	m_radioTabChild.SetCheck (nTab == 1 ? BST_CHECKED : BST_UNCHECKED);
	m_radioTabTarget.SetCheck(nTab == 2 ? BST_CHECKED : BST_UNCHECKED);
	m_activeTab = nTab;
	LayoutSettingsPage();
}

void CPage1::OnBnClickedTabBasic()  { ShowTab(0); }
void CPage1::OnBnClickedTabChild()  { ShowTab(1); UpdateChildFilterEnable(); }
void CPage1::OnBnClickedTabTarget() { ShowTab(2); }

void CPage1::OnApplyRecommendedOptions()
{
	const CString protocolText = GetSelectedProtocolType();
	ProxyInfo selectedProxy;
	selectedProxy.strProxyType = protocolText;
	const ProxyOptionPreset::ProtocolKind kind = ProxyOptionPreset::ClassifyProtocol(
		m_chainMode != FALSE,
		!m_chainMode && IsVmessSelected() != FALSE,
		!m_chainMode && IsSubscriptionSelected() != FALSE,
		selectedProxy.GetProxyType());

	const int currentDns = (m_btnDNSDoh.GetCheck() == BST_CHECKED && ProxySupportsOptionalModules())
		? PSI_DNSOPT_DOH
		: (m_btnDNSLocal.GetCheck() == BST_CHECKED ? PSI_DNSOPT_LOCAL : PSI_DNSOPT_REMOTE);
	const ProxyOptionPreset::RecommendedOptions preset =
		ProxyOptionPreset::ComputeRecommended(kind, currentDns);

	m_btnHookTCP.SetCheck(preset.hookTcp ? BST_CHECKED : BST_UNCHECKED);
	m_btnHookUDP.SetCheck(preset.hookUdp ? BST_CHECKED : BST_UNCHECKED);
	m_btnBlockUDP.SetCheck(preset.blockUdp ? BST_CHECKED : BST_UNCHECKED);
	m_btnBlockIPv6.SetCheck(preset.blockIpv6 ? BST_CHECKED : BST_UNCHECKED);
	m_btnBlockPing.SetCheck(preset.blockPing ? BST_CHECKED : BST_UNCHECKED);
	m_btnHookChildProcess.SetCheck(preset.hookChildProcess ? BST_CHECKED : BST_UNCHECKED);

	m_btnDNSLocal.SetCheck(preset.dnsOpt == PSI_DNSOPT_LOCAL ? BST_CHECKED : BST_UNCHECKED);
	m_btnDNSRemote.SetCheck(preset.dnsOpt == PSI_DNSOPT_REMOTE ? BST_CHECKED : BST_UNCHECKED);
	m_btnDNSDoh.SetCheck(preset.dnsOpt == PSI_DNSOPT_DOH ? BST_CHECKED : BST_UNCHECKED);
	m_btnRedirectPrivateDNS.SetCheck(preset.redirectPrivateDns ? BST_CHECKED : BST_UNCHECKED);
	if (preset.redirectPrivateDns)
	{
		CString resolver;
		m_editRedirectDNS.GetWindowText(resolver);
		resolver.Trim();
		if (resolver.IsEmpty())
			m_editRedirectDNS.SetWindowText(_T("8.8.8.8"));
	}

	UpdateDnsRedirectEnable();
	UpdateChildFilterEnable();
	OnProfileFieldChanged();
	LayoutSettingsPage();

	if (g_MainTab)
	{
		CString label;
		if (kind == ProxyOptionPreset::ProtocolKind::Chain)
			label = Localization::Get(L"profile.tag_chain");
		else if (kind == ProxyOptionPreset::ProtocolKind::Subscription)
			label = Localization::Get(L"profile.tag_subscription");
		else if (kind == ProxyOptionPreset::ProtocolKind::Direct)
			label = Localization::Get(L"profile.tag_direct");
		else
			label = protocolText;

		g_MainTab->ShowTransientStatus(
			kind == ProxyOptionPreset::ProtocolKind::Direct
				? Localization::Get(L"page1.recommended_applied_direct")
				: Localization::Format(L"page1.recommended_applied", static_cast<LPCTSTR>(label)),
			CStatusLabel::TONE_SUCCESS);
	}
}

void CPage1::OnCbnSelchangeComboCfgs()
{
	if (m_loadingProfile || m_cfgls.GetCurSel() == CB_ERR)
		return;
	CString name;
	m_cfgls.GetLBText(m_cfgls.GetCurSel(), name);
	SelectProfileFromDisk(name);
}

BOOL CPage1::RefreshProfileNames(bool chainGroupOnly)
{
	std::vector<CString> names;
	if (!m_profileStore.ListNames(names))
	{
		ShowProfileNotice(Localization::Get(_T("profile.refresh_failed")), NULL, CStatusLabel::TONE_WARNING);
		return FALSE;
	}
	CString draft;
	m_cfgls.GetWindowText(draft);
	const BOOL selected = m_cfgls.GetCurSel() != CB_ERR;
	m_loadingProfile = TRUE;
	m_cfgls.ResetContent();
	for (const CString& name : names)
	{
		CString group;
		if (!chainGroupOnly || (GetProfileChainGroup(name, group) && group == m_chainGroup))
			m_cfgls.AddString(name);
	}
	RefreshProfileEntries();
	const BOOL removed = !m_loadedProfileName.IsEmpty() &&
		std::none_of(names.begin(), names.end(), [&](const CString& name) {
			return name.CompareNoCase(m_loadedProfileName) == 0;
		});
	m_cfgls.SetCurSel(selected ? m_cfgls.FindStringExact(-1, draft) : -1);
	m_cfgls.SetWindowText(draft);
	m_loadingProfile = FALSE;
	if (removed)
	{
		m_loadedProfileName.Empty();
		m_draftProfileName = draft;
		SetProfileDirty(TRUE);
		ShowProfileNotice(Localization::Get(_T("profile.removed_elsewhere")),
			Localization::Get(_T("profile.draft_preserved")), CStatusLabel::TONE_WARNING);
	}
	else
		SetProfileDirty(m_profileDirty);
	return TRUE;
}

void CPage1::OnCbnDropdownComboCfgs()
{
	RefreshProfileNames(m_chainMode);
}

void CPage1::SelectProfileFromDisk(const CString& name)
{
	CfgProxyItem item;
	item.strName = name;
	CString previousDraftName = m_draftProfileName;
	if (!m_profileStore.Load(item))
	{
		RestoreProfileSelection();
		RefreshProfileNames();
		MessageBox(Localization::Get(_T("profile.load_failed")),
			Localization::Get(_T("status.invalid_config")), MB_ICONWARNING);
		return;
	}
	if (!ConfirmDiscardUnsavedChanges())
	{
		m_draftProfileName = previousDraftName;
		RestoreProfileSelection();
		return;
	}

	// The prompt may have saved a profile, or another instance may have changed it.
	if (m_profileStore.Load(item))
	{
		m_loadingProfile = TRUE;
		m_cfgls.SetCurSel(m_cfgls.FindStringExact(-1, item.strName));
		m_cfgls.SetWindowText(item.strName);
		m_loadingProfile = FALSE;
		UILoadCfg(&item);
	}
	else
	{
		RestoreProfileSelection();
		RefreshProfileNames();
		MessageBox(Localization::Get(_T("profile.load_failed")),
			Localization::Get(_T("status.invalid_config")), MB_ICONWARNING);
	}
}

void CPage1::UpdateProxyTestStatus()
{
	if (m_bIsTesting || !m_staticTestProxy.GetSafeHwnd())
		return;

	if (m_chainMode && !m_emptyChainGroup && m_chainHops.size() < 2)
		m_staticTestProxy.SetStatus(Localization::Get(L"profile.chain_too_short"), CStatusLabel::TONE_WARNING);
	else if (m_profileDirty && m_runtimeDirty)
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.changes_unsaved_unapplied")), CStatusLabel::TONE_WARNING);
	else if (m_runtimeDirty)
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.changes_unapplied")), CStatusLabel::TONE_WARNING);
	else if (m_profileDirty)
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.changes_unsaved")), CStatusLabel::TONE_WARNING);
	else
		m_staticTestProxy.SetStatus(Localization::Get(_T("status.test_not_run")), CStatusLabel::TONE_NEUTRAL);
}

void CPage1::UpdateProxyStateUi()
{
	if (g_MainTab) g_MainTab->RefreshSidebarStatus();
	BOOL running = IsProxyRunning();
	if (running)
		EndFirstRunGuide();
	m_OK.SetWindowText(Localization::Get(_T("action.start_proxy")));
	const bool validHops = !m_chainMode || m_chainHops.size() >= 2;
	m_OK.EnableWindow(!running && validHops);
	m_Cancel.EnableWindow(running);
	// One state button: Enable while inactive, Disable while active. Both stay
	// real controls (IDOK/IDCANCEL) so automation and handlers are unchanged.
	CWnd* focus = GetFocus();
	m_OK.ShowWindow(running ? SW_HIDE : SW_SHOW);
	m_Cancel.ShowWindow(running ? SW_SHOW : SW_HIDE);
	if (focus == &m_OK || focus == &m_Cancel)
		(running ? m_Cancel : m_OK).SetFocus();
	if (m_btnSaveProfile.GetSafeHwnd())
	{
		m_btnSaveProfile.SetWindowText(Localization::Get(running
			? _T("action.save_apply") : _T("common.save_profile")));
		m_btnSaveProfile.EnableWindow(validHops && (running
			? (m_profileDirty || m_runtimeDirty) : m_profileDirty));
	}
	if (m_btnSaveProfileOnly.GetSafeHwnd())
	{
		const bool shown = (m_btnSaveProfileOnly.GetStyle() & WS_VISIBLE) != 0;
		m_btnSaveProfileOnly.EnableWindow(validHops && running && m_profileDirty);
		if (shown != (running != FALSE))
		{
			m_btnSaveProfileOnly.ShowWindow(running ? SW_SHOWNA : SW_HIDE);
			LayoutSettingsPage();
		}
	}
	UpdateWorkflowCard();
	UpdateChainButtons();
}

BOOL CPage1::SavePendingProfile() { return !m_profileDirty || SaveCurrentProfile(m_draftProfileName); }
void CPage1::ExpandConfiguredOptions()
{
 CString user, pass; m_edit_User.GetWindowText(user); m_edit_Pass.GetWindowText(pass);
 CString protocol; m_cbProxyType.GetWindowText(protocol);
 m_advancedOpen = protocol == L"SSH" || !user.IsEmpty() || !pass.IsEmpty() || m_cbTransport.GetCurSel() == PROXY_TRANSPORT_GONC_TLS_PSK;
 UpdateAdvancedCaption();
}
void CPage1::OnToggleAdvanced()
{
 m_advancedOpen = !m_advancedOpen; UpdateAdvancedCaption(); LayoutSettingsPage();
}
void CPage1::OnNewProfile() { NewProfile(FALSE); }
void CPage1::OnNewChainProfile()
{
	if (m_bIsTesting) return;
	CRenameCustomGroupDialog dialog(CString(), this, L"experience.new_chain", L"experience.chain_name");
	if (dialog.DoModal() != IDOK) return;
	std::vector<CString> names;
	if (!m_profileStore.ListNames(names) || !ProfileIniSection::IsValidName(dialog.m_name) ||
		std::any_of(names.begin(), names.end(), [&](const CString& name) { return name.CompareNoCase(dialog.m_name) == 0; }))
	{
		MessageBox(Localization::Get(L"experience.chain_name_invalid"), Localization::Get(L"experience.new_chain"), MB_OK | MB_ICONWARNING);
		return;
	}
	NewProfile(TRUE, dialog.m_name);
}

void CPage1::NewProfile(BOOL chain, LPCTSTR explicitName)
{
 if (m_bIsTesting || !ConfirmDiscardUnsavedChanges() || !RefreshProfileNames()) return;
 const CString group = m_chainMode ? m_chainGroup : CString();
 CString base = Localization::Get(chain ? L"profile.new_chain_name" : L"profile.new_name"), name = base;
 for (int i = 2; m_cfgls.FindStringExact(-1, name) != CB_ERR; ++i) name.Format(L"%s %d", (LPCWSTR)base, i);
	if (explicitName) name = explicitName;
 UILoadCfg(NULL);
	if (chain)
	{
		// Chain defaults: proxy TCP and child processes, block UDP (it is never
		// chained), resolve DNS through the chain, redirect private DNS.
		m_btnHookTCP.SetCheck(BST_CHECKED);
		m_btnHookChildProcess.SetCheck(BST_CHECKED);
		m_btnBlockUDP.SetCheck(BST_CHECKED);
		m_btnDNSLocal.SetCheck(BST_UNCHECKED);
		m_btnDNSRemote.SetCheck(BST_CHECKED);
        m_btnDNSDoh.SetCheck(BST_UNCHECKED);
        m_editDohUrl.SetWindowText(L"https://dns.google/dns-query");
        m_editDohBootstrap.SetWindowText(L"8.8.8.8, 8.8.4.4");
		m_btnRedirectPrivateDNS.SetCheck(BST_CHECKED);
		m_editRedirectDNS.SetWindowText(_T("8.8.8.8"));
		UpdateChildFilterEnable();
		UpdateDnsRedirectEnable();
		SetChainMode(TRUE);
		m_chainGroup = group;
		RefreshChainGroupCombo();
	}
 m_loadingProfile = TRUE; m_cfgls.SetCurSel(-1); m_cfgls.SetWindowText(name); m_loadingProfile = FALSE;
 m_draftProfileName = name; SetProfileDirty(TRUE); SetRuntimeDirty(TRUE);
 m_scrollY = 0; LayoutSettingsPage(); UpdateProfileTag();
 auto& nameField = chain ? m_cfgls : m_configScope;
 nameField.SetFocus(); nameField.SetEditSel(0, -1);
 UpdateProxyTestStatus();
}

void CPage1::UpdateAdvancedCaption()
{
 if (m_btnAdvanced.GetSafeHwnd())
  m_btnAdvanced.SetWindowText(Localization::Get(m_advancedOpen ? L"profile.advanced_hide" : L"profile.advanced_show"));
}

namespace
{
	// "SOCKS5 host:port" for a saved profile, as the chain list and menu show it.
	CString DescribeServer(const CfgProxyItem& item)
	{
		ProxyInfo pi = item.pi;
		const int type = pi.GetProxyType();
		CString host = (CString)pi.strProxyHost;
		if (host.Find(L':') >= 0) host = L"[" + host + L"]";
		CString text;
		LPCTSTR label = item.bVmess ? L"VMESS" : type == PROXYTYPE_SSH ? L"SSH" : type == PROXYTYPE_SOCKS5 ? L"SOCKS5" : L"HTTP";
		text.Format(L"%s %s:%d", label, (LPCWSTR)host, pi.nProxyPort);
		return text;
	}
}

void CPage1::SetChainMode(BOOL chain)
{
	m_chainMode = chain;
	RefreshChainView();
	UpdateTransportEnable();
	LayoutSettingsPage();
}

void CPage1::RefreshProfileEntries()
{
	m_cfgls.ClearEntries();
	for (int i = 0; i < m_cfgls.GetCount(); ++i)
	{
		CfgProxyItem item;
		m_cfgls.GetLBText(i, item.strName);
		const BOOL valid = m_profileStore.Load(item);
		CProfileCombo::Entry entry;
		ProxyInfo pi = item.pi;
		if (item.bChain)
		{
			entry.tag = Localization::Get(L"profile.tag_chain");
			entry.accent = TRUE;
			for (const CString& hop : item.chainHops)
				entry.detail += (entry.detail.IsEmpty() ? L"" : L" \x2192 ") + hop;
		}
		else if (!valid)
			entry.tag = (CString)pi.strProxyType; // e.g. a retired SOCKS4 profile
		else if (item.bVmess)
		{
			const CString server = DescribeServer(item);
			const int space = server.Find(L' ');
			entry.tag = server.Left(space);
			entry.detail = server.Mid(space + 1);
			entry.accent = TRUE;
		}
		else if (item.bSubscription)
		{
			entry.tag = Localization::Get(L"profile.tag_subscription");
			entry.accent = TRUE;
			if (!item.subscription.selectedNode.empty())
				entry.detail = VmessUi::FromUtf8(item.subscription.selectedNode);
		}
		else if (pi.GetProxyType() == PROXYTYPE_NOPROXY)
			entry.tag = Localization::Get(L"profile.tag_direct");
		else
		{
			// "SOCKS5 host:port" -> tag "SOCKS5", detail "host:port".
			const CString server = DescribeServer(item);
			const int space = server.Find(L' ');
			entry.tag = server.Left(space);
			entry.detail = server.Mid(space + 1);
		}
		m_cfgls.SetEntry(item.strName, entry);
	}
	UpdateProfileTag();
}

void CPage1::UpdateProfileTag()
{
	if (!m_cfgls.GetSafeHwnd())
		return;
	CString tag;
	BOOL accent = m_chainMode;
	if (m_chainMode)
		tag = Localization::Get(L"profile.tag_chain");
	else if (m_cbProxyType.GetCurSel() != CB_ERR)
	{
		m_cbProxyType.GetLBText(m_cbProxyType.GetCurSel(), tag);
		if (tag.CompareNoCase(L"NOPROXY") == 0)
			tag = Localization::Get(L"profile.tag_direct");
		else if (tag.CompareNoCase(L"VMESS") == 0 ||
			tag.CompareNoCase(Localization::Get(L"profile.tag_subscription")) == 0)
			accent = TRUE;
	}
	m_cfgls.SetFieldTag(tag, accent);
	if (m_configScope.GetSafeHwnd())
	{
		CString title;
		if (m_chainMode)
		{
			for (const auto& group : m_chainGroups)
				if (group.id == m_chainGroup) { title = group.name; break; }
			if (title.IsEmpty()) title = Localization::Get(L"profile.chain_default_group");
			tag = Localization::Get(L"experience.chain_group");
		}
		else title = GetCurrentProfileName();
		m_syncingScope = true;
		COMBOBOXINFO info = {sizeof(info)};
		if (::GetComboBoxInfo(m_configScope, &info)) ::SendMessage(info.hwndItem, EM_SETREADONLY, m_chainMode, 0);
		CString old;
		m_configScope.GetWindowText(old);
		if (old != title) m_configScope.SetWindowText(title);
		m_configScope.SetFieldTag(tag, accent);
		m_syncingScope = false;
	}
}

namespace
{
    CString ChainDuration(DWORD milliseconds)
    {
        CString text;
        if (milliseconds < 1000) text.Format(L"%lu ms", milliseconds);
        else text.Format(L"%.2f s", milliseconds / 1000.0);
        return text;
    }
}

void CPage1::ClearChainProgress()
{
    if (GetSafeHwnd()) KillTimer(0x312);
    m_chainProgress.clear(); m_chainErrors.clear(); m_chainConclusion.Empty();
    m_chainProgressRunning = false; m_chainFollowed = -1;
    m_chainFailureCode = 0;
    if (m_staticTestProxy.GetSafeHwnd()) m_staticTestProxy.SetDetailText(CString());
    if (m_chainView.GetSafeHwnd()) m_chainView.ClearProgress();
}

bool CPage1::ChainNodeNegotiated(int index) const
{
    if (index < 0 || index >= (int)m_chainProgress.size() || index >= (int)m_testChain.size()) return false;
    const auto& progress = m_chainProgress[index];
    if (progress.stage == PTS_PASSED) return true;
    // SOCKS5 and SSH begin OPEN only after successful negotiation/authentication.
    // HTTP CONNECT combines authentication and tunnel establishment in one reply.
    ProxyInfo hop = m_testChain[index];
    const int type = hop.GetProxyType();
    return (type == PROXYTYPE_SOCKS5 || type == PROXYTYPE_SSH) &&
        (progress.stage == PTS_OPENING || progress.lastActiveStage == PTS_OPENING);
}

bool CPage1::ChainLinkFailed(int index) const
{
    if (index < 0 || index >= (int)m_chainProgress.size()) return false;
    const auto& progress = m_chainProgress[index];
    // An HTTP 407 is a node authentication failure, not a failed next-hop link.
    if (m_chainFailureCode == PROXYERROR_AUTHREQUIRED || m_chainFailureCode == PROXYERROR_AUTHFAILED ||
        m_chainFailureCode == PROXYERROR_AUTHTYPEUNKNOWN || m_chainFailureCode == PROXYERROR_AUTHNOLOGON) return false;
    return (progress.stage == PTS_FAILED || progress.stage == PTS_TIMED_OUT) &&
        progress.lastActiveStage == PTS_OPENING;
}

CString CPage1::ChainLinkText(int index) const
{
    const CString from = Localization::Format(L"chain.test.node", index + 1);
    const CString to = index + 1 < (int)m_chainProgress.size()
        ? Localization::Format(L"chain.test.node", index + 2) : Localization::Get(L"chain.test.target");
    const auto& progress = m_chainProgress[index];
    const CString result = Localization::Get(progress.stage == PTS_TIMED_OUT ? L"chain.test.link_timeout" :
        progress.Active() ? L"chain.test.link_connecting" : L"chain.test.link_failed");
    return Localization::Format(L"chain.test.link", (LPCTSTR)from, (LPCTSTR)to, (LPCTSTR)result);
}

CString CPage1::ChainStageText(int index, int stage) const
{
    if (stage == PTS_OPENING)
        return index + 1 < (int)m_chainProgress.size()
            ? Localization::Format(L"chain.test.open_next", index + 2)
            : Localization::Get(L"chain.test.open_target");
    static LPCTSTR keys[PTS_COUNT] = {
        L"chain.test.waiting", L"chain.test.connecting", L"chain.test.tls", L"chain.test.negotiating",
        L"chain.test.ssh", L"chain.test.hostkey", L"chain.test.auth", L"chain.test.open_target",
        L"chain.test.passed", L"chain.test.failed", L"chain.test.timeout", L"chain.test.cancelled", L"chain.test.skipped"
    };
    return Localization::Get(keys[stage >= 0 && stage < PTS_COUNT ? stage : PTS_WAITING]);
}

void CPage1::UpdateChainProgress(bool follow)
{
    if (!m_chainView.GetSafeHwnd() || m_chainProgress.empty() ||
        m_chainView.Count() != (int)m_chainProgress.size()) return;
    const DWORD now = GetTickCount();
    int passed = 0, current = -1;
    bool failed = false;
    std::vector<bool> negotiated(m_chainProgress.size()), linkFailed(m_chainProgress.size());
    for (int i = 0; i < (int)m_chainProgress.size(); ++i)
    {
        const auto& progress = m_chainProgress[i];
        // Terminal progress precedes the error callback. Wait for that callback
        // to distinguish HTTP authentication errors from next-hop failures.
        if (ChainProgressPresentation::Failed(progress.stage) && !m_chainFailureCode) return;
        negotiated[i] = ChainNodeNegotiated(i); linkFailed[i] = ChainLinkFailed(i);
        if (progress.Active() || progress.stage == PTS_FAILED || progress.stage == PTS_TIMED_OUT) current = i;
        if (progress.stage == PTS_FAILED || progress.stage == PTS_TIMED_OUT) failed = true;
    }
    const auto cards = ChainProgressPresentation::Project(m_chainProgress, negotiated, linkFailed, now);
    for (int i = 0; i < (int)cards.size(); ++i)
    {
        const auto& progress = cards[i];
        if (progress.stage == PTS_PASSED) ++passed;
        const bool active = progress.stage > PTS_WAITING && progress.stage < PTS_PASSED;
        CString status = ChainStageText(i, progress.stage);
        if (progress.connectedOnly) status = Localization::Get(L"chain.test.connected_unconfirmed");
        else if (progress.stage == PTS_FAILED || progress.stage == PTS_TIMED_OUT)
            status = L"\u00d7 " + Localization::Format(L"chain.test.stage_result",
                (LPCTSTR)status, (LPCTSTR)ChainStageText(i, progress.lastStage));
        else if (progress.stage == PTS_PASSED) status = L"\u2713 " + Localization::Get(L"chain.test.passed");
        else if (active) status = L"… " + status;
        const CString elapsed = progress.started ? ChainDuration(progress.elapsed) : CString(L"—");
        CString tip = m_chainView.At(i).name + L"\r\n" + m_chainView.At(i).host + L"\r\n" + status;
        if (progress.linkSource >= 0) tip += L"\r\n" + ChainLinkText(progress.linkSource);
        if (progress.errorSource >= 0 && !m_chainErrors[progress.errorSource].IsEmpty())
            tip += L"\r\n" + m_chainErrors[progress.errorSource];
        tip += L"\r\n" + Localization::Format(L"chain.test.node_elapsed", (LPCTSTR)elapsed);
        for (int stage = PTS_CONNECTING; stage < PTS_PASSED; ++stage)
        {
            const DWORD duration = progress.stages[stage];
            if (duration) tip += L"\r\n" + ChainStageText(i, stage) + L": " + ChainDuration(duration);
        }
        tip += L"\r\n" + Localization::Get(L"chain.test.timing_hint");
        const auto state = progress.stage == PTS_FAILED || progress.stage == PTS_TIMED_OUT ? CChainRouteView::Failed :
            active ? CChainRouteView::Running : progress.stage == PTS_PASSED ? CChainRouteView::Passed : CChainRouteView::Idle;
        m_chainView.SetProgress(i, state, state == CChainRouteView::Passed || state == CChainRouteView::Failed ? elapsed : CString(), tip);
    }
    const bool opening = current >= 0 && (m_chainProgress[current].stage == PTS_OPENING || linkFailed[current]);
    const int visibleCurrent = opening && current + 1 < (int)cards.size() ? current + 1 : current;
    if ((follow || failed) && visibleCurrent >= 0 && visibleCurrent != m_chainFollowed)
    { m_chainView.Follow(visibleCurrent); m_chainFollowed = visibleCurrent; }
    CString status;
    const CString total = ChainDuration(m_chainProgressRunning ? now - m_chainStarted : m_chainElapsed);
    if (m_chainProgressRunning)
    {
        CString activity = m_proxyTestPhase == PROXY_TEST_IPV6 ? Localization::Get(L"chain.test.ipv6_probe") :
            m_proxyTestPhase == PROXY_TEST_TCP && m_testDohQuerying ? Localization::Get(L"test.doh_querying") :
            current >= 0 && (m_chainProgress[current].stage == PTS_OPENING || ChainLinkFailed(current)) ? ChainLinkText(current) :
            current >= 0 ? Localization::Format(L"chain.test.current", current + 1,
                (LPCTSTR)ChainStageText(current, m_chainProgress[current].stage)) : Localization::Get(L"chain.test.finishing");
        status = Localization::Format(L"chain.test.progress", passed, (int)m_chainProgress.size(),
            (LPCTSTR)activity, (LPCTSTR)total);
    }
    else status = Localization::Format(L"chain.test.finished", (LPCTSTR)m_chainConclusion, (LPCTSTR)total);
    // Name both ends for a link failure. The source proxy must not look like
    // the failed destination just because it reports the CONNECT error.
    if (current >= 0) {
        CString activity = m_chainProgress[current].stage == PTS_OPENING || ChainLinkFailed(current) ?
            ChainLinkText(current) : ChainStageText(current, m_chainProgress[current].stage);
        if (failed && current < (int)m_chainErrors.size() && !m_chainErrors[current].IsEmpty())
            activity += L" · " + m_chainErrors[current];
        activity.Replace(L'\r', L' '); activity.Replace(L'\n', L' ');
        if (failed || (m_chainProgressRunning && m_proxyTestPhase == PROXY_TEST_TCP && !m_testDohQuerying))
            status = (opening ? CString() : m_chainView.At(current).name + L" · ") + activity + L" · " + total;
    }
    m_staticTestProxy.SetDetailText(status);
    CString previous; m_staticTestProxy.GetWindowText(previous);
    if (previous != status)
        m_staticTestProxy.SetStatus(status, m_chainProgressRunning ? CStatusLabel::TONE_INFO : failed ?
            CStatusLabel::TONE_DANGER : m_testIpv6Result == IPV6_TEST_AVAILABLE ? CStatusLabel::TONE_SUCCESS : CStatusLabel::TONE_WARNING);
}

CChainRouteView::Node CPage1::ChainNode(int index) const
{
    CChainRouteView::Node node;
    node.name = m_chainHops[index];
    CfgProxyItem item; item.strName = node.name;
    if (!m_profileStore.Load(item)) node.host = Localization::Get(L"page1.chain_hop_missing");
    else if (item.bSubscription)
    {
        const CString name = m_chainNodes[index];
        std::vector<Vmess::SubscriptionNode> nodes;
        CString selected;
        GetSubscriptionNodesForProfile(item.strName, nodes, selected);
        const auto match = std::find_if(nodes.begin(), nodes.end(), [&](const Vmess::SubscriptionNode& n) {
            return VmessUi::FromUtf8(n.name) == name;
        });
        node.name = name;
        node.host = item.strName;
        if (match != nodes.end())
        {
            node.protocol = VmessUi::FromUtf8(match->type);
            node.protocol.MakeUpper();
        }
        else node.host += L" · " + Localization::Get(L"page1.chain_hop_missing");
    }
    else if (!item.bVmess && !CProxyProfileStore::IsChainHop(item))
        node.host = Localization::Get(L"page1.chain_hop_invalid");
    else {
        node.protocol = (CString)item.pi.strProxyType;
        CString host = (CString)item.pi.strProxyHost;
        if (host.Find(L':') >= 0 && host.Left(1) != L"[") host = L"[" + host + L"]";
        node.host.Format(L"%s:%u", (LPCTSTR)host, (unsigned)item.pi.nProxyPort);
    }
    return node;
}

void CPage1::RefreshChainView(int select)
{
    ClearChainProgress();
    if (!m_chainView.GetSafeHwnd()) return;
    std::vector<CChainRouteView::Node> nodes;
    for (int i = 0; i < (int)m_chainHops.size(); ++i) nodes.push_back(ChainNode(i));
    m_chainView.SetNodes(nodes, select);
    UpdateChainButtons();
}

void CPage1::UpdateChainButtons()
{
    if (!m_chainView.GetSafeHwnd()) return;
    m_btnChainAdd.EnableWindow(!m_bIsTesting && !m_emptyChainGroup);
    m_chainView.SetEditable(!m_bIsTesting);
    m_cfgls.EnableWindow(!m_bIsTesting && !m_emptyChainGroup);
	m_configScope.EnableWindow(!m_bIsTesting);
	m_manageChainGroups.EnableWindow(!m_bIsTesting);
	m_newChain.EnableWindow(!m_bIsTesting);
	m_renameChain.EnableWindow(!m_bIsTesting && !m_loadedProfileName.IsEmpty());
	m_deleteChain.EnableWindow(!m_bIsTesting && !m_loadedProfileName.IsEmpty() &&
		(!IsProxyRunning() || m_lastRunningProfileName.CompareNoCase(m_loadedProfileName) != 0));
	m_replaceExit.EnableWindow(!m_bIsTesting && !m_chainHops.empty());
    if (GetDlgItem(IDC_BUTTON_PROFILE_MENU)) GetDlgItem(IDC_BUTTON_PROFILE_MENU)->EnableWindow(!m_bIsTesting);
}

void CPage1::OnChainEdit()
{
	const int selected = m_chainView.Selected();
	if (m_chainMode && selected >= 0) PickChainHop(selected);
}

void CPage1::OnChainAdd()
{
	PickChainHop(-1);
}

void CPage1::OnReplaceChainExit()
{
	if (!m_chainHops.empty()) PickChainHop(static_cast<int>(m_chainHops.size()) - 1);
}

void CPage1::PickChainHop(int replace)
{
	if (m_bIsTesting || m_emptyChainGroup || replace >= (int)m_chainHops.size()) return;
	struct Source { CString name; LPCTSTR emptyKey = nullptr; };
	struct Candidate { CString profile, node; size_t source; CString protocol, label; };
	std::vector<Candidate> offered;
	std::vector<Source> sources;
	std::vector<CString> names, protocols;
	m_profileStore.ListNames(names);
	const CString self = GetCurrentProfileName();
	const CString manualLabel = Localization::Get(L"experience.manual");
	size_t manualSource = static_cast<size_t>(-1);
	const auto used = [&](const CString& profile, const CString& node) {
		for (size_t i = 0; i < m_chainHops.size(); ++i)
			if (m_chainHops[i].CompareNoCase(profile) == 0 && m_chainNodes[i] == node)
				return true;
		return false;
	};
	const auto add = [&](const Candidate& item) {
		offered.push_back(item);
		if (std::find(protocols.begin(), protocols.end(), item.protocol) == protocols.end()) protocols.push_back(item.protocol);
	};
	for (const auto& name : names)
	{
		if (name.CompareNoCase(self) == 0) continue;
		CfgProxyItem item{};
		item.strName = name;
		const bool loaded = m_profileStore.Load(item) != FALSE;
		if (item.bSubscription || (!loaded && g_ini.GetString(ProfileIniSection::FromName(name), L"Type").CompareNoCase(L"SUBSCRIPTION") == 0))
		{
			const size_t source = sources.size();
			const CString displayName = name.CompareNoCase(manualLabel) == 0 ?
				name + L" · " + Localization::Get(L"profile.tag_subscription") : name;
			sources.push_back({displayName});
			std::vector<Vmess::SubscriptionNode> nodes;
			CString current;
			if (!loaded || !GetSubscriptionNodesForProfile(name, nodes, current))
			{
				sources[source].emptyKey = L"experience.subscription_unavailable";
				continue;
			}
			if (nodes.empty())
			{
				sources[source].emptyKey = L"experience.subscription_no_cache";
				continue;
			}
			const size_t before = offered.size();
			std::map<std::string, unsigned> occurrences;
			for (const auto& node : nodes) ++occurrences[node.name];
			for (const auto& entry : nodes)
			{
				if (occurrences[entry.name] != 1 || entry.type == "direct" || entry.type == "pass" ||
					entry.type == "compatible" || entry.type == "reject" || entry.type == "reject-drop") continue;
				const CString node = VmessUi::FromUtf8(entry.name);
				if (used(name, node)) continue;
				CString protocol = VmessUi::FromUtf8(entry.type);
				protocol.MakeUpper();
				add({name, node, source, protocol, node + L"  ·  " + name + L"  ·  " + protocol});
			}
			if (offered.size() == before) sources[source].emptyKey = L"experience.subscription_no_usable_nodes";
		}
		else if (loaded && (item.bVmess || CProxyProfileStore::IsChainHop(item)) && !used(name, CString()))
		{
			if (manualSource == static_cast<size_t>(-1))
			{
				manualSource = sources.size();
				sources.push_back({manualLabel});
			}
			const CString protocol = item.bVmess ? CString(L"VMESS") : CString(item.pi.strProxyType);
			add({name, CString(), manualSource, protocol, name + L"  ·  " + DescribeServer(item)});
		}
	}
	CExperienceDialog dialog(this, Localization::Get(replace < 0 ? L"experience.add_node" : L"experience.edit_node"), 625, 377);
	std::vector<size_t> shown;
	int selection = -1;
	auto refresh = [&] {
		CString term;
		dialog.GetDlgItemText(0x3001, term);
		term.Trim(); term.MakeLower();
		const int source = (int)dialog.SendDlgItemMessage(0x3002, CB_GETCURSEL);
		const int protocol = (int)dialog.SendDlgItemMessage(0x3003, CB_GETCURSEL);
		dialog.SendDlgItemMessage(0x3004, LB_RESETCONTENT);
		shown.clear();
		selection = -1;
		for (size_t i = 0; i < offered.size(); ++i)
		{
			const auto& item = offered[i];
			CString name = item.node.IsEmpty() ? item.profile : item.node;
			name.MakeLower();
			if ((!term.IsEmpty() && name.Find(term) < 0) ||
				(source > 0 && item.source != static_cast<size_t>(source - 1)) ||
				(protocol > 0 && item.protocol != protocols[protocol - 1])) continue;
			if (dialog.SendDlgItemMessage(0x3004, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)item.label)) >= 0)
				shown.push_back(i);
		}
		const LPCTSTR emptyKey = source > 0 && source <= static_cast<int>(sources.size()) ? sources[source - 1].emptyKey : nullptr;
		dialog.SetDlgItemText(0x3005, shown.empty() ? Localization::Get(emptyKey ? emptyKey : L"experience.no_nodes") : CString());
		dialog.Enable(IDOK, false);
	};
	dialog.initialize = [&] {
		const DWORD combo = WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST;
		dialog.Add(L"STATIC", Localization::Get(L"experience.node_search"), SS_NOPREFIX, 0, 14, 12, 265, 20);
		dialog.Add(L"STATIC", Localization::Get(L"experience.source"), SS_NOPREFIX, 0, 290, 12, 173, 20);
		dialog.Add(L"STATIC", Localization::Get(L"experience.protocol"), SS_NOPREFIX, 0, 474, 12, 137, 20);
		dialog.Add(L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 0x3001, 14, 35, 265, 27);
		dialog.Add(L"COMBOBOX", L"", combo, 0x3002, 290, 35, 173, 220);
		dialog.Add(L"COMBOBOX", L"", combo, 0x3003, 474, 35, 137, 220);
		dialog.Add(L"LISTBOX", L"", WS_TABSTOP | WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
			0x3004, 14, 73, 597, 221);
		dialog.Add(L"STATIC", L"", SS_NOPREFIX, 0x3005, 14, 301, 597, 24);
		dialog.Button(Localization::Get(L"experience.use_node"), IDOK, 410, 334, 100);
		dialog.Button(Localization::Get(L"common.cancel"), IDCANCEL, 519, 334, 92);
		auto fill = [&](UINT id, LPCTSTR all, const std::vector<CString>& values) {
			const CString first = Localization::Get(all);
			dialog.SendDlgItemMessage(id, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)first));
			for (const auto& value : values)
				dialog.SendDlgItemMessage(id, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>((LPCTSTR)value));
			dialog.SendDlgItemMessage(id, CB_SETCURSEL, 0);
		};
		std::vector<CString> sourceNames;
		for (const auto& source : sources) sourceNames.push_back(source.name);
		fill(0x3002, L"experience.all_sources", sourceNames);
		fill(0x3003, L"experience.all_protocols", protocols);
		refresh();
	};
	dialog.command = [&](UINT id, UINT code) {
		if ((id == 0x3001 && code == EN_CHANGE) || ((id == 0x3002 || id == 0x3003) && code == CBN_SELCHANGE))
			refresh();
		else if (id == 0x3004 && (code == LBN_SELCHANGE || code == LBN_DBLCLK))
		{
			selection = (int)dialog.SendDlgItemMessage(id, LB_GETCURSEL);
			dialog.Enable(IDOK, selection >= 0);
			if (selection >= 0 && code == LBN_DBLCLK) dialog.EndDialog(IDOK);
		}
		else return false;
		return true;
	};
	if (dialog.DoModal() != IDOK || selection < 0 || selection >= (int)shown.size()) return;
	const auto& item = offered[shown[selection]];
	const int index = replace >= 0 ? replace : static_cast<int>(m_chainHops.size());
	if (replace >= 0)
	{
		m_chainHops[index] = item.profile;
		m_chainNodes[index] = item.node;
	}
	else
	{
		m_chainHops.push_back(item.profile);
		m_chainNodes.push_back(item.node);
	}
	RefreshChainView(index);
	OnProfileFieldChanged();
}

void CPage1::OnChainMove(int from, int to)
{
    if (m_bIsTesting || from < 0 || to < 0 || from >= (int)m_chainHops.size() || to >= (int)m_chainHops.size() || from == to) return;
    const CString node = m_chainHops[from];
    const CString subscriptionNode = m_chainNodes[from];
    m_chainHops.erase(m_chainHops.begin() + from);
    m_chainHops.insert(m_chainHops.begin() + to, node);
    m_chainNodes.erase(m_chainNodes.begin() + from);
    m_chainNodes.insert(m_chainNodes.begin() + to, subscriptionNode);
    RefreshChainView(to);
    OnProfileFieldChanged();
}

void CPage1::OnChainRemove()
{
    if (m_bIsTesting) return;
	const int selected = m_chainView.Selected();
	if (selected < 0) return;
	m_chainHops.erase(m_chainHops.begin() + selected);
	m_chainNodes.erase(m_chainNodes.begin() + selected);
	RefreshChainView(min(selected, (int)m_chainHops.size() - 1));
	OnProfileFieldChanged();
}

CString CPage1::GetSelectedProtocolType() const
{
	if (m_chainMode || !m_cbProxyType.GetSafeHwnd())
		return CString();
	const int idx = m_cbProxyType.GetCurSel();
	if (idx == CB_ERR)
		return CString();
	CString text;
	m_cbProxyType.GetLBText(idx, text);
	if (text == Localization::Get(L"profile.tag_subscription"))
		return L"SUBSCRIPTION";
	return text;
}

void CPage1::SelectProtocolType(const CString& type)
{
	if (!m_cbProxyType.GetSafeHwnd())
		return;
	if (type.CompareNoCase(L"SUBSCRIPTION") == 0)
	{
		const int idx = m_cbProxyType.FindStringExact(-1, Localization::Get(L"profile.tag_subscription"));
		m_cbProxyType.SetCurSel(idx);
		return;
	}
	m_cbProxyType.SetCurSel(m_cbProxyType.FindStringExact(-1, type));
}

BOOL CPage1::IsVmessSelected() const
{
	return GetSelectedProtocolType().CompareNoCase(_T("VMESS")) == 0;
}

BOOL CPage1::IsSubscriptionSelected() const
{
	return GetSelectedProtocolType().CompareNoCase(_T("SUBSCRIPTION")) == 0;
}

BOOL CPage1::ReadAndValidateVmessFromUi(Vmess::VmessNode& outNode)
{
	m_vmessValidationMessage.Empty();
	CString hostText, portText;
	m_edit_HostName.GetWindowText(hostText);
	m_edit_Port.GetWindowText(portText);
	m_vmessControls.Read(hostText, portText, outNode);

	Vmess::ValidationError err;
	if (!Vmess::ValidateNode(outNode, err))
	{
		m_vmessValidationMessage = VmessUi::FormatValidationError(err);
		return FALSE;
	}
	return TRUE;
}

BOOL CPage1::ResolveSubscriptionTargetFromUi(Vmess::CoreTarget& outTarget, Vmess::SubscriptionNode& outNodeInfo)
{
	m_vmessValidationMessage.Empty();
	outNodeInfo = Vmess::SubscriptionNode();

	CString url = m_subscriptionControls.ReadUrl();
	CString lowerUrl = url;
	lowerUrl.MakeLower();
	if (url.IsEmpty() || (lowerUrl.Left(7) != L"http://" && lowerUrl.Left(8) != L"https://"))
	{
		m_settingsValidationKey = L"sub.err_url_invalid";
		return FALSE;
	}

	const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
	if (m_currentSubscription.refreshPending)
	{
		StartSubscriptionRefresh(GetCurrentProfileName(), m_currentSubscription, false);
		m_settingsValidationKey = L"sub.refreshing";
		return FALSE;
	}
	const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
		std::wstring(static_cast<LPCWSTR>(cfgDir)), m_currentSubscription.id);
	if (cachePath.empty() || GetFileAttributesW(cachePath.c_str()) == INVALID_FILE_ATTRIBUTES)
	{
		m_settingsValidationKey = L"sub.err_cache_missing";
		return FALSE;
	}

	const CString selectedNode = m_subscriptionControls.GetSelectedNodeName();
	if (selectedNode.IsEmpty())
	{
		m_settingsValidationKey = L"sub.err_no_node";
		return FALSE;
	}

	const std::string selectedUtf8 = VmessUi::ToUtf8(selectedNode);
	for (size_t i = 0; i < m_currentSubNodes.size(); ++i)
	{
		if (m_currentSubNodes[i].name == selectedUtf8)
		{
			outNodeInfo = m_currentSubNodes[i];
			break;
		}
	}
	if (outNodeInfo.name.empty())
		outNodeInfo.name = selectedUtf8;

	const int utf8Len = WideCharToMultiByte(CP_UTF8, 0, cachePath.c_str(), static_cast<int>(cachePath.size()), NULL, 0, NULL, NULL);
	if (utf8Len <= 0)
	{
		m_settingsValidationKey = L"sub.err_cache_missing";
		return FALSE;
	}
	std::string cacheUtf8(static_cast<size_t>(utf8Len), '\0');
	WideCharToMultiByte(CP_UTF8, 0, cachePath.c_str(), static_cast<int>(cachePath.size()), &cacheUtf8[0], utf8Len, NULL, NULL);

	outTarget = Vmess::CoreTarget::FromSubscription(cacheUtf8, selectedUtf8);
	return TRUE;
}

BOOL CPage1::EnsureCoreAndResolveProxy(
	const CString& profileName,
	const Vmess::CoreTarget& target,
	LPProxyInfo outProxy,
	BOOL showErrors,
	BOOL notifyHotSwitch)
{
	if (!m_vmessCore || !outProxy)
		return FALSE;

	if (notifyHotSwitch)
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		ResetAutoLanguageRouteLocked(true);
	}
	const Vmess::OperationResult res = m_vmessCore->StartOrSwitch(VmessUi::ToUtf8(profileName), target);
	m_vmessControls.SetCoreStatus(m_vmessCore->GetSnapshot());
	LayoutSettingsPage();

	if (!res.ok)
	{
		if (notifyHotSwitch)
		{
			{
				CSingleLock lock(&m_runtimeLock, TRUE);
				ResetAutoLanguageRouteLocked();
			}
			if (g_MainTab && g_MainTab->GetPage3())
				g_MainTab->GetPage3()->OnTimezoneRouteChanged();
		}
		if (showErrors)
		{
			CString msg;
			const CString detail = VmessUi::FromUtf8(res.errorDetail);
			if (res.errorCode == "vmess.err_config_test" ||
				res.errorCode == "vmess.err_core_timeout" ||
				res.errorCode == "sub.err_select_node")
			{
				msg = Localization::Format(VmessUi::FromUtf8(res.errorCode), static_cast<LPCTSTR>(detail));
			}
			else if (!res.errorCode.empty())
				msg = Localization::Get(VmessUi::FromUtf8(res.errorCode));
			else
				msg = Localization::Get(L"vmess.err_core_start");
			MessageBox(msg, Localization::Get(L"proxy.start_failed_title"), MB_ICONERROR);
		}
		return FALSE;
	}

	if (res.endpointChanged && !res.affectedProcesses.empty())
	{
		MessageBox(
			VmessUi::FormatAffectedProcessesMessage(res.affectedProcesses),
			Localization::Get(L"vmess.port_reallocated_title"),
			MB_OK | MB_ICONWARNING);
	}

	if (notifyHotSwitch)
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		ResetAutoLanguageRouteLocked();
	}
	// Translate managed core target into the local authenticated SOCKS5 endpoint for ProxyLane's forwarding layer.
	ZeroMemory(outProxy, sizeof(*outProxy));
	outProxy->szItemName = _T("myproxy");
	outProxy->strProxyType = _T("SOCKS5");
	outProxy->strProxyHost = _T("127.0.0.1");
	outProxy->nProxyPort = static_cast<INT>(res.endpoint.port);
	outProxy->strProxyUser = VmessUi::FromUtf8(res.endpoint.user);
	outProxy->strProxyPass = VmessUi::FromUtf8(res.endpoint.pass);
	outProxy->reserved = PROXY_TRANSPORT_PLAIN;
	return TRUE;
}

void CPage1::StartSubscriptionRefresh(const CString& profileName, const Vmess::SubscriptionConfig& sub, bool showErrorPopup)
{
	if (m_subRefreshQuery.HasPendingResult())
		return;

	Vmess::SubscriptionConfig copy = sub;
	if (!Vmess::IsValidSubscriptionId(copy.id))
		Vmess::GenerateRandomHex(16, copy.id);
	m_currentSubscription.id = copy.id;

	const CString cfgDirC = ConfigStorage::Directory(ConfigStorage::Path());
	const std::wstring configDir(static_cast<LPCWSTR>(cfgDirC));
	const std::wstring runtimeDir = configDir + L"\\core-runtime";
	const std::wstring exePath = Vmess::ResolveDefaultCorePath();
	const std::string profileUtf8 = VmessUi::ToUtf8(profileName);

	m_subRefreshShowPopup = showErrorPopup;
	m_subscriptionControls.UpdateStatusDisplay(m_currentSubscription, true);
	if (m_subRefreshQuery.Request([profileUtf8, copy, configDir, runtimeDir, exePath](Vmess::SubscriptionRefreshResult& out) {
			out = Vmess::RefreshSubscription(profileUtf8, copy.id, copy.url, configDir, runtimeDir, exePath);
			return true;
		}))
	{
		SetTimer(0x313, 100, NULL);
	}
	else
	{
		m_subscriptionControls.UpdateStatusDisplay(m_currentSubscription, false);
	}
}

void CPage1::HandleSubscriptionRefreshComplete(const Vmess::SubscriptionRefreshResult& res)
{
	const CString profileName = VmessUi::FromUtf8(res.profileNameUtf8);
	const bool viewingThisSub = IsSubscriptionSelected() &&
		(m_currentSubscription.id == res.subscriptionId ||
		 (!profileName.IsEmpty() && GetCurrentProfileName().CompareNoCase(profileName) == 0));
	CfgProxyItem diskItem;
	diskItem.strName = profileName;
	const bool hasDiskProfile = !profileName.IsEmpty() && m_profileStore.Load(diskItem) && diskItem.bSubscription;
	if (hasDiskProfile && diskItem.subscription.refreshPending && diskItem.subscription.url != res.urlUtf8)
	{
		if (viewingThisSub)
			m_subscriptionControls.UpdateStatusDisplay(m_currentSubscription, false);
		return;
	}

	if (res.ok)
	{
		Vmess::SubscriptionConfig updated = hasDiskProfile ? diskItem.subscription : m_currentSubscription;

		updated.id = res.subscriptionId;
		updated.url = res.urlUtf8;
		updated.refreshPending = false;
		updated.lastUpdate = res.timestamp;
		updated.lastResult = "OK (" + std::to_string(res.nodes.size()) + ")";

		const std::string prevNode = updated.selectedNode;
		bool prevExists = false;
		for (size_t i = 0; i < res.nodes.size(); ++i)
		{
			if (res.nodes[i].name == prevNode)
			{
				prevExists = true;
				break;
			}
		}
		bool nodeFallback = false;
		if (!prevExists && !res.nodes.empty())
		{
			updated.selectedNode = res.nodes[0].name;
			nodeFallback = !prevNode.empty();
		}

		if (hasDiskProfile)
			m_profileStore.SaveSubscriptionData(profileName, updated);

		if (viewingThisSub)
		{
			m_currentSubscription = updated;
			m_currentSubNodes = res.nodes;
			const BOOL wasLoading = m_loadingProfile;
			m_loadingProfile = TRUE;
			m_subscriptionControls.SetNodes(m_currentSubNodes, VmessUi::FromUtf8(updated.selectedNode));
			m_subscriptionControls.UpdateStatusDisplay(m_currentSubscription, false);
			m_loadingProfile = wasLoading;
			RefreshProfileEntries();
		}

		if (nodeFallback)
			ShowProfileNotice(Localization::Get(L"sub.node_fallback_notice"), NULL, CStatusLabel::TONE_INFO);
		else if (viewingThisSub)
		{
			CString msg = Localization::Format(L"sub.refresh_ok_detail", static_cast<int>(res.nodes.size()));
			ShowProfileNotice(msg, NULL, CStatusLabel::TONE_SUCCESS);
		}

		if (g_MainTab)
		{
			if (CPage3* page3 = g_MainTab->GetPage3())
			{
				page3->InvalidateLatencyCache();
				page3->RefreshQuickProfileCombo();
			}
		}

		RefreshRunningChain(profileName);
		if (m_chainMode && !m_bIsTesting) RefreshChainView(m_chainView.Selected());
		if (IsProxyRunning() && m_runningSubscription &&
			!profileName.IsEmpty() && m_lastRunningProfileName.CompareNoCase(profileName) == 0 &&
			!updated.selectedNode.empty())
		{
			const Vmess::SubscriptionNode* selectedInfo = NULL;
			for (size_t i = 0; i < res.nodes.size(); ++i)
			{
				if (res.nodes[i].name == updated.selectedNode)
				{
					selectedInfo = &res.nodes[i];
					break;
				}
			}
			ProxyInfo resolved;
			if (EnsureCoreAndResolveProxy(profileName,
					Vmess::CoreTarget::FromSubscription(res.cachePathUtf8, updated.selectedNode, true),
					&resolved, m_subRefreshShowPopup ? TRUE : FALSE, TRUE))
			{
				ProxySettingsInfo curSettings;
				{
					CSingleLock runtimeLock(&m_runtimeLock, TRUE);
					resolved.dohEnabled = m_ProxyInfo.dohEnabled;
					resolved.dohUrl = m_ProxyInfo.dohUrl;
					resolved.dohBootstrap = m_ProxyInfo.dohBootstrap;
					resolved.dohBlockIPv6 = m_ProxyInfo.dohBlockIPv6;
					ResetAutoLanguageRouteLocked();
					m_ProxyInfo = resolved;
					curSettings = m_runtimeSettings;
				}
				SnapshotRunningConnectionDetails(
					false, NULL, true, profileName, selectedInfo,
					resolved, ProxyChain(), curSettings);
				RememberUnifiedProxy();
				if (g_MainTab && g_MainTab->GetPage3())
					g_MainTab->GetPage3()->OnTimezoneRouteChanged();
				if (CWnd* mainWnd = AfxGetMainWnd())
					mainWnd->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
			}
		}
	}
	else
	{
		std::string errText = res.errorDetail;
		if (errText.empty() && !res.errorCode.empty())
			errText = VmessUi::ToUtf8(Localization::Get(VmessUi::FromUtf8(res.errorCode)));
		const std::string shortResult = "ERR: " + (errText.size() > 64 ? errText.substr(0, 64) + "..." : errText);

		if (viewingThisSub)
		{
			m_currentSubscription.lastUpdate = res.timestamp;
			m_currentSubscription.lastResult = shortResult;
			m_subscriptionControls.UpdateStatusDisplay(m_currentSubscription, false);
		}
		if (hasDiskProfile)
		{
			diskItem.subscription.lastUpdate = res.timestamp;
			diskItem.subscription.lastResult = shortResult;
			m_profileStore.SaveSubscriptionData(profileName, diskItem.subscription);
		}

		CString detail = VmessUi::FromUtf8(res.errorDetail);
		CString msg = !res.errorCode.empty()
			? (res.errorCode == "sub.err_fetch_failed" || res.errorCode == "sub.err_fetch_http" ||
			   res.errorCode == "sub.err_parse_failed" || res.errorCode == "sub.err_validate_failed" ||
			   res.errorCode == "sub.err_cache_write"
				? Localization::Format(VmessUi::FromUtf8(res.errorCode), static_cast<LPCTSTR>(detail))
				: Localization::Get(VmessUi::FromUtf8(res.errorCode)))
			: detail;
		if (m_subRefreshShowPopup)
			MessageBox(msg, Localization::Get(L"sub.refresh_failed_title"), MB_ICONERROR);
		else
			ShowProfileNotice(Localization::Get(L"sub.refresh_failed_title"), msg, CStatusLabel::TONE_DANGER);
	}
}

void CPage1::RefreshRunningChain(const CString& source)
{
	if (source.IsEmpty() || !IsProxyRunning() || !m_lastRunningIsChain ||
		std::none_of(m_runningChainProfile.chainHops.begin(), m_runningChainProfile.chainHops.end(),
			[&](const CString& hop) { return hop.CompareNoCase(source) == 0; }))
		return;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		if (m_runtimeChainUnavailable) return;
	}
	CString error, name;
	ResolvedProxyChain route;
	if (!m_profileStore.ResolveProfileChain(m_runningChainProfile, route, error, name))
	{
		const CString reason = name.IsEmpty() ? Localization::Get(error) : Localization::Format(error, (LPCTSTR)name);
		{
			CSingleLock lock(&m_runtimeLock, TRUE);
			m_runtimeChainUnavailable = true;
			m_runtimeChainFailure = reason;
			m_failedChainSource = source;
			m_failedChainNode = error == L"profile.chain_node_unavailable" ? name : CString();
			ResetAutoLanguageRouteLocked();
		}
		++m_tunRecoveryGeneration;
		m_tunCoreTargetValid = false;
		m_tunCoreTarget = {};
		if (m_runningManagedChain && m_vmessCore) m_vmessCore->Stop();
		ResetRuntimeTimezoneForRouteChange();
		if (g_MainTab)
		{
			g_MainTab->GetPage3()->OnTimezoneRouteChanged();
			g_MainTab->ShowTransientStatus(reason, CStatusLabel::TONE_DANGER);
		}
		if (CWnd* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
		return;
	}
	if (route.managed.empty()) return;
	ProxyInfo proxy;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		proxy = m_ProxyInfo;
	}
	ChainSwitchGuard switchGuard(m_runtimeLock, m_switchingChainTransport, true);
	if (!PrepareChainCore(m_lastRunningProfileName, route, &proxy, FALSE, TRUE))
	{
		if (g_MainTab) g_MainTab->ShowTransientStatus(Localization::Get(L"profile.chain_verify_failed"),
			CStatusLabel::TONE_DANGER);
		return;
	}
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		m_ProxyInfo = proxy;
		ResetAutoLanguageRouteLocked();
	}
	m_runningChainNodes = std::move(route.nodes);
	++m_tunRecoveryGeneration;
	m_tunCoreTargetValid = m_vmessCore->CopyActiveTarget(VmessUi::ToUtf8(m_lastRunningProfileName), m_tunCoreTarget);
	m_timezoneCoreRouteRevision = L"chain:" + VmessUi::FromUtf8(m_tunCoreTarget.chainIdentity);
	switchGuard.Complete();
	if (g_MainTab) g_MainTab->GetPage3()->OnTimezoneRouteChanged();
	if (CWnd* window = AfxGetMainWnd()) window->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
}

void CPage1::OnSubRefreshClicked()
{
	if (!IsSubscriptionSelected())
		return;
	CString url = m_subscriptionControls.ReadUrl();
	CString lowerUrl = url;
	lowerUrl.MakeLower();
	if (url.IsEmpty() || (lowerUrl.Left(7) != L"http://" && lowerUrl.Left(8) != L"https://"))
	{
		MessageBox(Localization::Get(L"sub.err_url_invalid"),
			Localization::Get(L"sub.refresh_failed_title"), MB_ICONERROR);
		return;
	}
	m_currentSubscription.url = VmessUi::ToUtf8(url);
	StartSubscriptionRefresh(GetCurrentProfileName(), m_currentSubscription, true);
}

void CPage1::OnSubNodeChanged()
{
	if (m_loadingProfile || !IsSubscriptionSelected())
		return;
	const CString selectedNode = m_subscriptionControls.GetSelectedNodeName();
	const std::string prevNode = m_currentSubscription.selectedNode;
	m_currentSubscription.selectedNode = VmessUi::ToUtf8(selectedNode);

	const CString currentName = GetCurrentProfileName();
	const bool isRunningThisSub =
		IsProxyRunning() &&
		m_runningSubscription &&
		!m_bIsTesting &&
		!m_profileDirty &&
		!m_runtimeDirty &&
		g_MainTab &&
		!currentName.IsEmpty() &&
		g_MainTab->GetRunningProfileName().CompareNoCase(currentName) == 0;

	if (isRunningThisSub && !selectedNode.IsEmpty())
	{
		if (SwitchSubscriptionNode(currentName, selectedNode, FALSE))
			return;
		const BOOL wasLoading = m_loadingProfile;
		m_loadingProfile = TRUE;
		m_currentSubscription.selectedNode = prevNode;
		m_subscriptionControls.SetNodes(m_currentSubNodes, VmessUi::FromUtf8(prevNode));
		m_loadingProfile = wasLoading;
		return;
	}

	OnProfileFieldChanged();
}

void CPage1::OnSubUrlChanged()
{
	if (m_loadingProfile || !IsSubscriptionSelected())
		return;
	OnProfileFieldChanged();
}

BOOL CPage1::GetSubscriptionNodesForProfile(
	LPCTSTR profileName,
	std::vector<Vmess::SubscriptionNode>& outNodes,
	CString& outSelectedNode) const
{
	outNodes.clear();
	outSelectedNode.Empty();
	if (!profileName || !profileName[0])
		return FALSE;

	CfgProxyItem item;
	item.strName = profileName;
	if (!m_profileStore.Load(item) || !item.bSubscription)
		return FALSE;

	const bool runningHere = m_runningSubscription && m_tunCoreTargetValid && IsProxyRunning() &&
		m_lastRunningProfileName.CompareNoCase(profileName) == 0;
	outSelectedNode = VmessUi::FromUtf8(runningHere ? m_tunCoreTarget.subscriptionNodeName : item.subscription.selectedNode);
	const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
	const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
		std::wstring(static_cast<LPCWSTR>(cfgDir)), item.subscription.id);
	std::string err;
	if (!cachePath.empty())
		Vmess::LoadCachedSubscriptionNodes(cachePath, outNodes, err);
	return TRUE;
}

BOOL CPage1::SwitchSubscriptionNode(LPCTSTR profileName, LPCTSTR nodeName, BOOL startIfStopped)
{
	if (m_tunDecision) return FALSE;
	if (!profileName || !profileName[0] || !nodeName || !nodeName[0] || m_bIsTesting)
		return FALSE;

	CfgProxyItem item;
	item.strName = profileName;
	if (!m_profileStore.Load(item) || !item.bSubscription)
		return FALSE;

	const std::string prevNodeUtf8 = item.subscription.selectedNode;
	const std::string nodeUtf8 = VmessUi::ToUtf8(CString(nodeName));
	item.subscription.selectedNode = nodeUtf8;
	if (!m_profileStore.SaveSubscriptionData(profileName, item.subscription))
		return FALSE;

	auto revertSelection = [&]() {
		item.subscription.selectedNode = prevNodeUtf8;
		m_profileStore.SaveSubscriptionData(profileName, item.subscription);
		if (GetCurrentProfileName().CompareNoCase(profileName) == 0 && IsSubscriptionSelected())
		{
			const BOOL wasLoading = m_loadingProfile;
			m_loadingProfile = TRUE;
			m_currentSubscription.selectedNode = prevNodeUtf8;
			m_subscriptionControls.SetNodes(m_currentSubNodes, VmessUi::FromUtf8(prevNodeUtf8));
			m_loadingProfile = wasLoading;
		}
		RefreshProfileEntries();
		if (g_MainTab)
		{
			if (CPage3* page3 = g_MainTab->GetPage3())
				page3->RefreshQuickProfileCombo();
		}
	};

	if (GetCurrentProfileName().CompareNoCase(profileName) == 0 && IsSubscriptionSelected())
	{
		const BOOL wasLoading = m_loadingProfile;
		m_loadingProfile = TRUE;
		m_currentSubscription.selectedNode = nodeUtf8;
		m_subscriptionControls.SetNodes(m_currentSubNodes, CString(nodeName));
		m_loadingProfile = wasLoading;
	}
	RefreshProfileEntries();

	const BOOL running = IsProxyRunning();
	if (running && g_MainTab && g_MainTab->GetRunningProfileName().CompareNoCase(profileName) == 0)
	{
		const CString cfgDir = ConfigStorage::Directory(ConfigStorage::Path());
		const std::wstring cachePath = Vmess::GetSubscriptionCachePath(
			std::wstring(static_cast<LPCWSTR>(cfgDir)), item.subscription.id);
		std::vector<Vmess::SubscriptionNode> nodes;
		std::string err;
		if (cachePath.empty() || !Vmess::LoadCachedSubscriptionNodes(cachePath, nodes, err))
		{
			revertSelection();
			MessageBox(Localization::Get(L"sub.err_cache_missing"),
				Localization::Get(L"proxy.start_failed_title"), MB_ICONERROR);
			return FALSE;
		}
		Vmess::SubscriptionNode selectedInfo;
		for (size_t i = 0; i < nodes.size(); ++i)
		{
			if (nodes[i].name == nodeUtf8)
			{
				selectedInfo = nodes[i];
				break;
			}
		}
		if (selectedInfo.name.empty())
			selectedInfo.name = nodeUtf8;

		const int utf8Len = WideCharToMultiByte(CP_UTF8, 0, cachePath.c_str(), static_cast<int>(cachePath.size()), NULL, 0, NULL, NULL);
		if (utf8Len <= 0)
		{
			revertSelection();
			return FALSE;
		}
		std::string cacheUtf8(static_cast<size_t>(utf8Len), '\0');
		WideCharToMultiByte(CP_UTF8, 0, cachePath.c_str(), static_cast<int>(cachePath.size()), &cacheUtf8[0], utf8Len, NULL, NULL);

		ProxyInfo resolved;
		if (!EnsureCoreAndResolveProxy(profileName,
				Vmess::CoreTarget::FromSubscription(cacheUtf8, nodeUtf8),
				&resolved, TRUE, TRUE))
		{
			revertSelection();
			return FALSE;
		}

		ProxySettingsInfo curSettings;
		{
			CSingleLock runtimeLock(&m_runtimeLock, TRUE);
			resolved.dohEnabled = m_ProxyInfo.dohEnabled;
			resolved.dohUrl = m_ProxyInfo.dohUrl;
			resolved.dohBootstrap = m_ProxyInfo.dohBootstrap;
			resolved.dohBlockIPv6 = m_ProxyInfo.dohBlockIPv6;
			ResetAutoLanguageRouteLocked();
			m_ProxyInfo = resolved;
			curSettings = m_runtimeSettings;
		}
		m_runningVmess = FALSE;
		m_runningSubscription = TRUE;
		m_lastRunningProfileName = profileName;
		SnapshotRunningConnectionDetails(
			false, NULL, true, CString(profileName), &selectedInfo,
			resolved, ProxyChain(), curSettings);
		RememberUnifiedProxy();
		ClearProxyRuntimeFailure();
		if (g_MainTab)
		{
			g_MainTab->ShowTransientStatus(
				Localization::Format(_T("proxy.switched_profile"), nodeName),
				CStatusLabel::TONE_SUCCESS);
			if (CPage3* page3 = g_MainTab->GetPage3())
			{
				page3->OnTimezoneRouteChanged();
				page3->RefreshQuickProfileCombo();
			}
		}
		if (CWnd* mainWnd = AfxGetMainWnd())
			mainWnd->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
		return TRUE;
	}

	if (running)
		return SwitchToSavedProfile(profileName, TRUE, FALSE);

	if (startIfStopped)
		return SwitchToSavedProfile(profileName, TRUE, TRUE);

	if (GetCurrentProfileName().CompareNoCase(profileName) != 0)
		return SwitchToSavedProfile(profileName, FALSE, FALSE);

	if (g_MainTab)
		g_MainTab->RefreshSidebarStatus();
	if (CWnd* mainWnd = AfxGetMainWnd())
		mainWnd->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
	return TRUE;
}

void CPage1::OnVmessImportUri()
{
	CString clip;
	if (!VmessUi::ReadClipboardUnicodeText(m_hWnd, clip))
	{
		MessageBox(Localization::Get(L"vmess.import_clipboard_empty"),
			Localization::Get(L"vmess.import_title"), MB_OK | MB_ICONINFORMATION);
		return;
	}

	Vmess::VmessNode parsed;
	Vmess::ValidationError err;
	if (!Vmess::ParseVmessUri(VmessUi::ToUtf8(clip), parsed, err))
	{
		MessageBox(VmessUi::FormatValidationError(err),
			Localization::Get(L"vmess.import_title"), MB_OK | MB_ICONERROR);
		return;
	}

	const BOOL wasLoading = m_loadingProfile;
	m_loadingProfile = TRUE;
	SelectProtocolType(_T("VMESS"));
	m_edit_HostName.SetWindowText(VmessUi::FromUtf8(parsed.address));
	CString portStr;
	portStr.Format(_T("%u"), static_cast<unsigned>(parsed.port));
	m_edit_Port.SetWindowText(portStr);
	m_vmessControls.Load(&parsed);
	if (!parsed.remark.empty())
	{
		CString curName = GetCurrentProfileName();
		if (curName.IsEmpty() || curName == _T("proxy") ||
			curName.Find(Localization::Get(L"profile.new_name")) == 0)
		{
			CString candidate = VmessUi::FromUtf8(parsed.remark);
			candidate.Trim();
			if (ProfileIniSection::IsValidName(candidate))
			{
				m_cfgls.SetCurSel(-1);
				m_cfgls.SetWindowText(candidate);
				m_draftProfileName = candidate;
			}
		}
	}
	m_loadingProfile = wasLoading;

	OnProfileFieldChanged();
	LayoutSettingsPage();
	ShowProfileNotice(Localization::Get(L"vmess.import_success"), NULL, CStatusLabel::TONE_SUCCESS);
}

void CPage1::OnVmessViewLog()
{
	if (!m_vmessCore)
		return;
	const Vmess::CoreStatusSnapshot snap = m_vmessCore->GetSnapshot();
	CStatusLabel::Tone tone = CStatusLabel::TONE_NEUTRAL;
	const CString summary = VmessUi::FormatCoreStateLabel(snap, tone);
	const CString logText = VmessUi::FromUtf8(m_vmessCore->RecentLog());
	CVmessLogDialog dlg(summary, logText, this);
	dlg.DoModal();
}

void CPage1::OnVmessStopCore()
{
	if (!m_vmessCore)
		return;
	m_vmessCore->Stop();
	m_vmessControls.SetCoreStatus(m_vmessCore->GetSnapshot());
	if ((m_runningVmess || m_runningSubscription || m_runningManagedChain) && IsProxyRunning())
		StopProxy();
	LayoutSettingsPage();
}

void CPage1::OnVmessFieldChanged()
{
	if (m_loadingProfile)
		return;
	OnProfileFieldChanged();
}

void CPage1::OnVmessLayoutChanged()
{
	if (m_loadingProfile)
		return;
	OnProfileFieldChanged();
	LayoutSettingsPage();
}

LRESULT CPage1::OnVmessCoreStateChanged(WPARAM, LPARAM)
{
	if (!m_vmessCore)
		return 0;
	const Vmess::CoreStatusSnapshot snap = m_vmessCore->GetSnapshot();
	const bool wasActive = m_vmessControls.IsCoreActive();
	m_vmessControls.SetCoreStatus(snap);
	if (wasActive != m_vmessControls.IsCoreActive())
		LayoutSettingsPage();
	if (g_MainTab)
		g_MainTab->RefreshSidebarStatus();
	if (CWnd* mainWnd = AfxGetMainWnd())
		mainWnd->PostMessage(WM_PROXY_STATUS_CHANGED, 0, 0);
	return 0;
}

BOOL CPage1::IsVmessCoreBlockingLaunch(CString* reason) const
{
	if (!m_runningVmess && !m_runningSubscription && !m_runningManagedChain)
		return FALSE;
	if (m_vmessCore && m_vmessCore->IsReady())
		return FALSE;
	if (reason)
		*reason = Localization::Get(L"vmess.launch_blocked");
	return TRUE;
}

void CPage1::RecordVmessLaunchedProcess(DWORD pid, ULONGLONG createTime, LPCTSTR name)
{
	if ((!m_runningVmess && !m_runningSubscription && !m_runningManagedChain) || !m_vmessCore || pid == 0)
		return;
	m_vmessCore->RecordLaunchedProcess(pid, createTime, name ? std::wstring(name) : std::wstring());
}

void CPage1::RestoreLastSessionState()
{
	if (!IsProxyRunning() && g_ini.GetInt(L"options", L"LastProxyRunning", 0) == 1)
		StartProxy(TRUE);
}

bool CPage1::CanAutomaticallyProbeLatency() const
{
	return !m_tunDecision;
}

bool CPage1::ConfirmTunStart(bool monitored, TunConflict::ActiveAdapter& adapter)
{
	if (!monitored) return true;
	if (!TunConflict::Read(adapter) || adapter.id.IsEmpty()) return true;
	const bool nonInteractive = theApp.GetAutomationOptions().enabled != FALSE;
	m_tunDecision = true;
	g_MainTab->GetPage3()->CancelLatencyProbe();
	const bool accepted = nonInteractive ||
		static_cast<CProxyLaneDlg*>(g_MainTab->GetParent())->ConfirmTunConflict(adapter.name, false);
	m_tunDecision = false;
	g_MainTab->AddLogText(0, accepted
		? (nonInteractive ? L"Third-party TUN detected; automation is starting the proxy.\r\n"
			: L"User accepted the third-party TUN warning and started the proxy.\r\n")
		: L"Third-party TUN detected; proxy startup cancelled.\r\n");
	return accepted;
}

void CPage1::UpdateTunWatch(bool enabled, const TunConflict::ActiveAdapter& adapter)
{
	const bool starting = enabled && !m_tunWatching;
	m_tunWatching = enabled;
	m_tunAcknowledged = enabled ? adapter : TunConflict::ActiveAdapter();
	if (!enabled)
	{
		KillTimer(TunConflict::DebounceTimer);
		m_tunWatcher.Stop();
	}
	if (starting)
	{
		{
			CSingleLock lock(&m_runtimeLock, TRUE);
			m_tunFakeIpNotified = false;
		}
		if (m_tunWatcher.Start(m_hWnd))
			SetTimer(TunConflict::DebounceTimer, 500, nullptr);
	}
	if (g_MainTab && g_MainTab->GetSafeHwnd())
		static_cast<CProxyLaneDlg*>(g_MainTab->GetParent())->ShowTunWarning(m_tunAcknowledged.name);
}

LRESULT CPage1::OnTunRouteChanged(WPARAM generation, LPARAM fromFakeIp)
{
	if (!m_tunWatching || !IsProxyRunning() || m_tunDecision ||
		(!fromFakeIp && !m_tunWatcher.Accept(generation))) return 0;
	if (fromFakeIp)
		g_MainTab->AddLogText(0, L"Fake-IP route observed; checking for third-party TUN.\r\n");
	KillTimer(TunConflict::DebounceTimer);
	SetTimer(TunConflict::DebounceTimer, 500, nullptr);
	return 0;
}

void CPage1::CheckRunningTun()
{
	if (!m_tunWatching || !IsProxyRunning() || m_tunDecision) return;
	TunConflict::ActiveAdapter adapter;
	const bool valid = TunConflict::Read(adapter);
	const auto action = TunConflict::Observe(true, m_tunAcknowledged.id, valid, adapter.id);
	const bool outboundChanged = valid && adapter.id == m_tunAcknowledged.id &&
		adapter.outboundInterface != m_tunAcknowledged.outboundInterface && m_tunCoreTargetValid;
	if (action == TunConflict::Action::None && !outboundChanged) return;

	const CString profile = g_MainTab->GetRunningProfileName();
	const bool vmess = !!m_runningVmess, subscription = !!m_runningSubscription;
	const bool managedChain = m_runningManagedChain;
	const bool managed = vmess || subscription || managedChain;
	if (action == TunConflict::Action::Recover || outboundChanged)
	{
		const bool rebind = adapter.outboundInterface != m_tunAcknowledged.outboundInterface;
		UpdateTunWatch(true, adapter);
		g_MainTab->AddLogText(0, outboundChanged ? L"Outbound interface changed; rebinding active proxy node.\r\n" :
			L"TUN mode disabled; recovering active proxy node.\r\n");
		if (managed && m_tunCoreTargetValid)
		{
			auto target = m_tunCoreTarget;
			target.recoverConnections = true;
			target.forceReload = target.forceReload || rebind;
			const HWND owner = m_hWnd;
			const UINT_PTR generation = ++m_tunRecoveryGeneration;
			{
				CSingleLock lock(&m_runtimeLock, TRUE);
				ResetAutoLanguageRouteLocked(true);
			}
			m_vmessCore->StartOrSwitchAsync(VmessUi::ToUtf8(profile), target,
				[owner, generation](const Vmess::OperationResult& result) {
					::PostMessage(owner, WM_APP + 318, generation, result.ok);
				});
		}
		else
			OnTunRecovered(++m_tunRecoveryGeneration, !managed);
		return;
	}

	ProxyTimezonePayload timezone = {};
	GetProxyTimezoneInfo(&timezone);
	const auto target = m_tunCoreTarget;
	const bool canRestore = !managed || m_tunCoreTargetValid;
	const BOOL runtimeWasDirty = m_runtimeDirty;
	m_tunDecision = true;
	if (!StopProxy())
	{
		m_tunDecision = false;
		g_MainTab->ShowTransientStatus(Localization::Get(L"tun.stop_failed"), CStatusLabel::TONE_DANGER);
		g_MainTab->AddLogText(0, L"Third-party TUN detected; proxy stop failed.\r\n");
		return;
	}
	g_MainTab->AddLogText(0, Localization::Format(L"Detected active TUN (%s); proxy stopped pending user decision.\r\n",
		static_cast<LPCTSTR>(adapter.name)));
	g_MainTab->GetPage3()->CancelLatencyProbe();
	const bool restart = !theApp.GetAutomationOptions().enabled &&
		static_cast<CProxyLaneDlg*>(g_MainTab->GetParent())->ConfirmTunConflict(adapter.name, true);
	if (restart)
	{
		Vmess::OperationResult result;
		if (managed && canRestore)
			result = m_vmessCore->StartOrSwitch(VmessUi::ToUtf8(profile), target);
		bool started = false;
		if (canRestore && (!managed || result.ok))
		{
			{
				CSingleLock lock(&m_runtimeLock, TRUE);
				m_runtimeTimezone = timezone;
			}
			TunConflict::ActiveAdapter currentAdapter;
			if (!TunConflict::Read(currentAdapter) ||
				(!currentAdapter.id.IsEmpty() && currentAdapter.id != adapter.id)) currentAdapter = adapter;
			started = RestartTunTransport(profile, currentAdapter, vmess, subscription, managedChain, managed ? &result.endpoint : nullptr);
		}
		if (started)
		{
			m_runtimeDirty = runtimeWasDirty;
			if (managed)
			{
				m_tunCoreTarget = target;
				m_tunCoreTargetValid = true;
			}
		}
		if (!started)
			g_MainTab->ShowTransientStatus(Localization::Get(L"tun.recovery_failed"), CStatusLabel::TONE_DANGER);
	}
	m_tunDecision = false;
}

LRESULT CPage1::OnTunRecovered(WPARAM generation, LPARAM succeeded)
{
	if (generation != m_tunRecoveryGeneration || !IsProxyRunning() || !m_tunWatching) return 0;

	const bool managed = m_runningVmess || m_runningSubscription || m_runningManagedChain;
	Vmess::SessionEndpoint endpoint;
	if (managed)
		endpoint = m_vmessCore->GetSnapshot().endpoint;
	const auto adapter = m_tunAcknowledged;
	const bool recovered = RestartTunTransport(g_MainTab->GetRunningProfileName(), adapter,
		!!m_runningVmess, !!m_runningSubscription, m_runningManagedChain, succeeded && managed ? &endpoint : nullptr);
	g_MainTab->ShowTransientStatus(Localization::Get(recovered && succeeded ? L"tun.recovered" : L"tun.recovery_failed"),
		recovered && succeeded ? CStatusLabel::TONE_SUCCESS : CStatusLabel::TONE_DANGER);
	return 0;
}

bool CPage1::RestartTunTransport(const CString& profile, const TunConflict::ActiveAdapter& adapter, bool vmess,
	bool subscription, bool managedChain, const Vmess::SessionEndpoint* endpoint)
{
	// Stop the event thread first. Its shutdown closes PRC connections and
	// clears DoH and SSH state before a fresh listener accepts connections.
	bool keepFixed;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		keepFixed = !m_fixedRoutes.empty();
	}
	if (keepFixed) DisconnectUnifiedProcesses();
	else if (!m_proxyController.Stop())
	{
		{
			CSingleLock lock(&m_runtimeLock, TRUE);
			ResetAutoLanguageRouteLocked();
		}
		g_MainTab->GetPage3()->OnTimezoneRouteChanged();
		return false;
	}
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		ResetAutoLanguageRouteLocked();
		if (endpoint && endpoint->IsValid())
		{
			m_ProxyInfo.nProxyPort = endpoint->port;
			m_ProxyInfo.strProxyUser = VmessUi::FromUtf8(endpoint->user);
			m_ProxyInfo.strProxyPass = VmessUi::FromUtf8(endpoint->pass);
		}
		m_runtimeSettingsValid = TRUE;
	}
	if (!m_proxyController.Start(this, g_MainTab->GetPage2(), g_MainTab->GetPage3()))
	{
		if ((vmess || subscription || managedChain) && m_vmessCore) m_vmessCore->Stop();
		{
			CSingleLock lock(&m_runtimeLock, TRUE);
			m_runtimeSettingsValid = FALSE;
		}
		m_runningVmess = m_runningSubscription = FALSE;
		m_runningManagedChain = false;
		UpdateTunWatch(false);
		g_MainTab->SetRunningProfile(nullptr, FALSE);
		g_MainTab->GetPage3()->OnTimezoneRouteChanged();
		g_MainTab->GetPage4()->UpdateMonitorStatus();
		UpdateProxyStateUi();
		return false;
	}
	m_runningVmess = vmess;
	m_runningSubscription = subscription;
	m_runningManagedChain = managedChain;
	g_MainTab->SetRunningProfile(profile, TRUE);
	ClearProxyRuntimeFailure();
	// Re-register after recycling the listener and recheck the latest snapshot.
	UpdateTunWatch(false);
	UpdateTunWatch(true, adapter);
	g_MainTab->GetPage3()->OnTimezoneRouteChanged();
	g_MainTab->GetPage4()->UpdateMonitorStatus();
	UpdateProxyStateUi();
	UpdateProxyTestStatus();
	return true;
}

void CPage1::SnapshotRunningConnectionDetails(
	bool isVmess,
	const Vmess::VmessNode* vmessNode,
	bool isSubscription,
	const CString& subName,
	const Vmess::SubscriptionNode* subNode,
	const ProxyInfo& proxyInfo,
	const ProxyChain& chain,
	const ProxySettingsInfo& settings,
	const ResolvedProxyChain* chainDetails)
{
	++m_tunRecoveryGeneration;
	m_runningManagedChain = chainDetails && !chainDetails->managed.empty();
	m_tunCoreTargetValid = (isVmess || isSubscription || m_runningManagedChain) && m_vmessCore &&
		m_vmessCore->CopyActiveTarget(VmessUi::ToUtf8(subName), m_tunCoreTarget);
	m_timezoneCoreRouteRevision.Empty();
	if (m_runningManagedChain && m_tunCoreTargetValid)
		m_timezoneCoreRouteRevision = L"chain:" + VmessUi::FromUtf8(m_tunCoreTarget.chainIdentity);
	else if (isSubscription || (isVmess && vmessNode))
	{
		std::string digest;
		CString selected;
		if (isSubscription)
		{
			std::string cachePath, secret;
			uint16_t port = 0;
			if (m_vmessCore && m_vmessCore->TryGetActiveSubscriptionController(cachePath, port, secret))
				Vmess::ComputeFileSha256Hex(static_cast<LPCWSTR>(VmessUi::FromUtf8(cachePath)), digest);
			if (subNode) selected = VmessUi::FromUtf8(subNode->name);
		}
		else
		{
			const auto node = Vmess::SerializeNodeJson(*vmessNode);
			Vmess::ComputeBufferSha256Hex(node.data(), node.size(), digest);
		}
		if (digest.empty()) Vmess::GenerateRandomHex(16, digest);
		if (!digest.empty())
			m_timezoneCoreRouteRevision = (isSubscription ? CString(L"subscription:") : CString(L"vmess:")) +
				VmessUi::FromUtf8(digest) + L":" + selected;
	}

	m_lastRunningSubName.Empty();
	m_lastRunningSubNodeName.Empty();
	m_lastRunningSubNodeType.Empty();
	m_lastRunningMethod.Empty();
	m_lastRunningEndpoint.Empty();
	m_lastRunningRouting.Empty();
	m_lastRunningIsChain = false;
	m_runningChainNodes.clear();
	m_runningChainGroupName.Empty();

	if (chainDetails)
	{
		m_lastRunningIsChain = true;
		m_runningChainNodes = chainDetails->nodes;
		m_runningChainProfile.strName = subName;
		m_runningChainProfile.chainHops = m_chainHops;
		m_runningChainProfile.chainNodes = m_chainNodes;
		m_runningChainProfile.chainGroup = m_chainGroup;
		std::vector<ChainProfileGroup> groups;
		GetChainGroups(groups);
		for (const auto& group : groups)
			if (group.id == m_chainGroup) m_runningChainGroupName = group.name;
		m_lastRunningMethod = Localization::Format(L"badge.detail_method_chain", (int)m_runningChainNodes.size());
	}
	else if (isSubscription && subNode)
	{
		m_lastRunningSubName = subName;
		m_lastRunningSubNodeName = VmessUi::FromUtf8(subNode->name);
		CString nodeType = VmessUi::FromUtf8(subNode->type);
		nodeType.MakeUpper();
		m_lastRunningSubNodeType = nodeType;
		m_lastRunningMethod = nodeType.IsEmpty() ? Localization::Get(L"profile.tag_subscription") : nodeType;
		CString host = VmessUi::FromUtf8(subNode->server);
		if (host.Find(L':') >= 0 && host.Left(1) != L"[")
			host = L"[" + host + L"]";
		if (!host.IsEmpty() && subNode->port > 0)
			m_lastRunningEndpoint.Format(L"%s:%u", static_cast<LPCTSTR>(host), static_cast<unsigned>(subNode->port));
	}
	else if (isVmess && vmessNode)
	{
		CString net = VmessUi::FromUtf8(vmessNode->network);
		net.MakeUpper();
		if (net.IsEmpty())
			net = L"TCP";
		m_lastRunningMethod = vmessNode->tls
			? (L"VMESS (" + net + L" + TLS)")
			: (L"VMESS (" + net + L")");
		CString host = VmessUi::FromUtf8(vmessNode->address);
		if (host.Find(L':') >= 0 && host.Left(1) != L"[")
			host = L"[" + host + L"]";
		m_lastRunningEndpoint.Format(L"%s:%u", static_cast<LPCTSTR>(host), static_cast<unsigned>(vmessNode->port));
	}
	else
	{
		CString type(proxyInfo.strProxyType.szbuf);
		if (type.CompareNoCase(L"NOPROXY") == 0)
		{
			m_lastRunningMethod = Localization::Get(L"profile.tag_direct");
		}
		else
		{
			m_lastRunningMethod = type;
			if (proxyInfo.reserved == PROXY_TRANSPORT_GONC_TLS_PSK)
				m_lastRunningMethod += L" + TLS-PSK";
			CString host(proxyInfo.strProxyHost.szbuf);
			host.Trim();
			if (host.Find(L':') >= 0 && host.Left(1) != L"[")
				host = L"[" + host + L"]";
			if (!host.IsEmpty() && proxyInfo.nProxyPort > 0)
				m_lastRunningEndpoint.Format(L"%s:%d", static_cast<LPCTSTR>(host), proxyInfo.nProxyPort);
		}
	}

	CString protoFlow;
	if (settings.bHookTCP && settings.bHookUDP)
		protoFlow = L"TCP + UDP";
	else if (settings.bHookTCP)
		protoFlow = L"TCP";
	else if (settings.bHookUDP)
		protoFlow = L"UDP";

	CString dnsMode;
	if (settings.nDNSOption == PSI_DNSOPT_DOH)
		dnsMode = L"DoH";
	else if (settings.nDNSOption == PSI_DNSOPT_LOCAL)
		dnsMode = Localization::Get(L"badge.detail_dns_local");
	else
		dnsMode = Localization::Get(L"badge.detail_dns_remote");

	if (!protoFlow.IsEmpty())
		m_lastRunningRouting = protoFlow + L" \x00b7 DNS: " + dnsMode;
	else
		m_lastRunningRouting = L"DNS: " + dnsMode;
}

void CPage1::ReportProxyRuntimeFailure(bool connectingProxy, bool isTcp, DWORD error)
{
	// Ignore non-fatal UDP request failures (e.g. SOCKS5 servers without UDP ASSOCIATE)
	// unless the proxy handshake itself failed.
	if (!connectingProxy && !isTcp)
		return;
	const DWORD now = GetTickCount();
	m_lastProxyFailureTick.store(now ? now : 1, std::memory_order_relaxed);
	const int count = m_consecutiveProxyFailures.fetch_add(1, std::memory_order_relaxed) + 1;
	if (connectingProxy || error == WSAETIMEDOUT || count >= 3)
		m_lastProxyFailureSevere.store(true, std::memory_order_relaxed);
}

void CPage1::ReportProxyRuntimeTrafficFlow()
{
	const DWORD failTick = m_lastProxyFailureTick.load(std::memory_order_relaxed);
	if (failTick != 0 && (GetTickCount() - failTick) >= 1500)
		ClearProxyRuntimeFailure();
}

void CPage1::ClearProxyRuntimeFailure()
{
	m_lastProxyFailureTick.store(0, std::memory_order_relaxed);
	m_consecutiveProxyFailures.store(0, std::memory_order_relaxed);
	m_lastProxyFailureSevere.store(false, std::memory_order_relaxed);
}

CProxyBadgeOverlay::BadgeState CPage1::GetProxyBadgeState(DWORD pid)
{
	CProxyBadgeOverlay::BadgeState state;
	if (pid)
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		const auto candidate = m_fixedRoutes.lower_bound({pid, 0});
		if (candidate != m_fixedRoutes.end() && candidate->first.first == pid)
		{
			HANDLE process = OpenProcess(0x1000, FALSE, pid);
			if (!process) process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
			const auto created = process ? ProcessActions::CreationTime(process) : 0;
			if (process) CloseHandle(process);
			const auto actual = m_fixedRoutes.find({pid, created});
			if (actual != m_fixedRoutes.end())
			{
				const auto& route = *actual->second;
				state.active = true;
				state.fixedProxy = true;
				state.tone = route.stopped || !m_proxyController.IsRunning() ? CProxyBadgeOverlay::TONE_STOPPED :
					(route.core && !route.core->manager->IsReady() ? CProxyBadgeOverlay::TONE_ERROR : CProxyBadgeOverlay::TONE_ACTIVE);
				state.text = route.stopped ? Localization::Format(L"badge.stopped", (LPCTSTR)route.label) : route.label;
				state.detailText = Localization::Get(L"app_proxy.fixed") + L" · " + route.detail;
				return state;
			}
		}
	}
	state.canPin = m_lastRunningIsChain && IsProxyRunning();
	auto appendDetailLines = [&](CString& detail, const CString& speedSuffix) {
		if (m_lastRunningIsChain && !m_runningChainNodes.empty())
		{
			detail += L"\n" + m_runningChainGroupName + L" / " + m_lastRunningProfileName;
			for (size_t i = 0; i < m_runningChainNodes.size(); ++i)
			{
				const auto& hop = m_runningChainNodes[i];
				const auto key = i == 0 ? L"chain.hop_entry" :
					i + 1 == m_runningChainNodes.size() ? L"chain.hop_exit" : L"chain.hop_relay";
				detail += L"\n" + Localization::Get(key) + L"  " + hop.name + L" · " + hop.protocol;
				if (!hop.source.IsEmpty()) detail += L" · " + hop.source;
			}
			if (!m_runningChainNodes.back().host.IsEmpty())
				detail += L"\n" + Localization::Format(L"badge.detail_server", (LPCTSTR)m_runningChainNodes.back().host);
		}
		if (!m_lastRunningSubName.IsEmpty())
			detail += L"\n" + Localization::Format(L"badge.detail_subscription", static_cast<LPCTSTR>(m_lastRunningSubName));
		if (!m_lastRunningMethod.IsEmpty())
			detail += L"\n" + Localization::Format(L"badge.detail_method", static_cast<LPCTSTR>(m_lastRunningMethod));
		if (!m_lastRunningEndpoint.IsEmpty())
			detail += L"\n" + Localization::Format(
				m_lastRunningIsChain ? L"badge.detail_route" : L"badge.detail_server",
				static_cast<LPCTSTR>(m_lastRunningEndpoint));
		if (!m_lastRunningRouting.IsEmpty())
			detail += L"\n" + Localization::Format(L"badge.detail_routing", static_cast<LPCTSTR>(m_lastRunningRouting));
		if (!speedSuffix.IsEmpty())
			detail += L"\n" + Localization::Format(L"badge.detail_speed", static_cast<LPCTSTR>(speedSuffix));
	};

	if (!IsProxyRunning())
	{
		// Keep showing a muted "Stopped" badge on windows that were launched via ProxyLane.
		state.active = true;
		state.tone = CProxyBadgeOverlay::TONE_STOPPED;
		CString name = m_runningSubscription && !m_lastRunningSubNodeName.IsEmpty()
			? m_lastRunningSubNodeName
			: (!m_lastRunningProfileName.IsEmpty() ? m_lastRunningProfileName : GetCurrentProfileName());
		state.text = name.IsEmpty()
			? Localization::Get(L"badge.stopped_plain")
			: Localization::Format(L"badge.stopped", static_cast<LPCTSTR>(name));
		state.detailText = state.text;
		appendDetailLines(state.detailText, CString());
		return state;
	}

	CString profileName = g_MainTab ? g_MainTab->GetRunningProfileName() : GetCurrentProfileName();
	if (profileName.IsEmpty())
		profileName = L"Proxy";
	CString displayName = (m_runningSubscription && !m_lastRunningSubNodeName.IsEmpty())
		? m_lastRunningSubNodeName
		: profileName;
	if (m_lastRunningIsChain && !m_runningChainNodes.empty())
		displayName = Localization::Get(L"badge.chain_tag") + L" " + m_runningChainNodes.back().name;
	{
		CSingleLock lock(&m_runtimeLock, TRUE);
		if (m_runtimeChainUnavailable)
		{
			state.active = true;
			state.tone = CProxyBadgeOverlay::TONE_ERROR;
			state.text = Localization::Format(L"badge.error", (LPCTSTR)displayName);
			state.detailText = state.text;
			appendDetailLines(state.detailText, CString());
			return state;
		}
	}

	CString protocol;
	if (m_runningVmess || m_runningSubscription || m_runningManagedChain)
	{
		protocol = m_runningManagedChain && !m_runningChainNodes.empty() ? m_runningChainNodes.back().protocol : m_runningSubscription
			? (!m_lastRunningSubNodeType.IsEmpty() ? m_lastRunningSubNodeType : Localization::Get(L"profile.tag_subscription"))
			: CString(L"VMESS");
		state.active = true;
		const Vmess::CoreStatusSnapshot snap = m_vmessCore ? m_vmessCore->GetSnapshot() : Vmess::CoreStatusSnapshot();
		if (snap.state == Vmess::CoreState::Starting || snap.state == Vmess::CoreState::Restarting)
		{
			state.tone = CProxyBadgeOverlay::TONE_WARNING;
			state.text = Localization::Format(L"badge.restarting", static_cast<LPCTSTR>(displayName));
			state.detailText = state.text;
			appendDetailLines(state.detailText, CString());
			return state;
		}
		if (snap.state != Vmess::CoreState::Ready)
		{
			state.tone = CProxyBadgeOverlay::TONE_ERROR;
			state.text = Localization::Format(L"badge.error", static_cast<LPCTSTR>(displayName));
			state.detailText = state.text;
			appendDetailLines(state.detailText, CString());
			return state;
		}
	}
	else
	{
		CSingleLock runtimeLock(&m_runtimeLock, TRUE);
		if (!m_runtimeSettingsValid)
			return state;
		if (m_lastRunningIsChain && !m_runningChainNodes.empty())
			protocol = m_runningChainNodes.back().protocol;
		else
		{
			protocol = (CString)m_ProxyInfo.strProxyType;
			if (protocol.CompareNoCase(L"NOPROXY") == 0)
				protocol = Localization::Get(L"profile.tag_direct");
		}
	}

	const std::wstring dedupLabel = ProxyBadgeGeometry::BuildProfileLabel(
		static_cast<LPCWSTR>(displayName), static_cast<LPCWSTR>(protocol));
	const CString label(dedupLabel.c_str());

	state.active = true;
	const DWORD failTick = m_lastProxyFailureTick.load(std::memory_order_relaxed);
	const bool recentFailure = (failTick != 0 && (GetTickCount() - failTick) < 15000);
	CString headerLine;
	if (recentFailure)
	{
		const bool severe = m_lastProxyFailureSevere.load(std::memory_order_relaxed);
		state.tone = severe ? CProxyBadgeOverlay::TONE_ERROR : CProxyBadgeOverlay::TONE_WARNING;
		state.text = Localization::Format(
			severe ? L"badge.proxy_error" : L"badge.proxy_issue",
			static_cast<LPCTSTR>(label));
		headerLine = state.text;
	}
	else
	{
		state.tone = CProxyBadgeOverlay::TONE_ACTIVE;
		state.text = label;
		headerLine = Localization::Format(L"badge.detail_active", static_cast<LPCTSTR>(displayName));
	}

	CString speedText;
	if (g_MainTab)
	{
		double uploadRate = 0.0, downloadRate = 0.0;
		g_MainTab->GetLastTrafficRates(uploadRate, downloadRate);
		const std::wstring speedSuffix = ProxyBadgeGeometry::FormatCompactRateSuffix(uploadRate, downloadRate);
		if (!speedSuffix.empty())
			speedText = CString(speedSuffix.c_str());
	}

	if ((state.tone == CProxyBadgeOverlay::TONE_ACTIVE || state.tone == CProxyBadgeOverlay::TONE_WARNING) &&
		!speedText.IsEmpty() && g_ini.GetInt(_T("options"), _T("ShowProxyBadgeSpeed"), 1) != 0)
	{
		state.text += L" \x00b7 " + speedText;
	}

	state.detailText = headerLine;
	appendDetailLines(state.detailText, speedText);
	return state;
}
