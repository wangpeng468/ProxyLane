// ProxyLaneDlg.cpp : 实现文件
//

#include "stdafx.h"
#include "ProxyLane.h"
#include "ProxyLaneDlg.h"
#include "AppVersion.h"
#include "Localization.h"
#include "PackagedAppSupport.h"
#include "ExitCleanupDialog.h"
#include "ProcessActions.h"
#include "AppProxyBinding.h"
#include "ApplicationCatalogCache.h"
#include "IniFile.h"
#include "vmess/VmessUiHelpers.h"
#include <afxole.h>
#include <memory>
#include <propkey.h>
#include <propsys.h>

#ifdef _DEBUG
#define new DEBUG_NEW
#endif

#define _MUTEX _T("{BAD09968-F0A9-4818-AD34-B39DFDA840FE}")

#define WM_SHELLICON_NOTIFY				(WM_APP+100)
#define WM_AUTOMATION_START				(WM_APP+101)
#define WM_AUTOMATION_TARGET_EXITED       (WM_APP+111)
#define WM_DEFERRED_FILE_DRAG_LEAVE		(WM_APP+310)
UINT s_uTaskbarRestart = -1;

namespace
{
	void SetTaskbarIdentity(HWND window, bool clear = false)
	{
		// A launcher link carries the target app's icon. Give our window its own
		// identity so Explorer does not reuse that link for ProxyLane's taskbar group.
		// Resolve dynamically to retain compatibility with pre-Windows 7 systems.
		typedef HRESULT (WINAPI* GetWindowStore)(HWND, REFIID, void**);
		HMODULE shell = GetModuleHandleW(L"shell32.dll");
		GetWindowStore getStore = shell ? reinterpret_cast<GetWindowStore>(
			GetProcAddress(shell, "SHGetPropertyStoreForWindow")) : NULL;
		if (!getStore) return;
		CComPtr<IPropertyStore> store;
		if (FAILED(getStore(window, IID_PPV_ARGS(&store)))) return;

		const PROPERTYKEY keys[] = { PKEY_AppUserModel_RelaunchCommand,
			PKEY_AppUserModel_RelaunchDisplayNameResource,
			PKEY_AppUserModel_RelaunchIconResource, PKEY_AppUserModel_ID };
		CString values[4];
		if (!clear)
		{
			WCHAR executable[32768] = {};
			const DWORD length = GetModuleFileNameW(NULL, executable, _countof(executable));
			if (!length || length >= _countof(executable)) return;
			// Pinning the PL window should reopen PL, not repeat the app launch.
			values[0].Format(L"\"%s\"", executable);
			values[1] = L"ProxyLane";
			values[2].Format(L"%s,-%d", executable, IDR_MAINFRAME);
			values[3] = L"ThreatExpert.ProxyLane";
		}
		for (size_t index = 0; index < _countof(keys); ++index)
		{
			PROPVARIANT value = {};
			if (!clear)
			{
				value.vt = VT_LPWSTR;
				value.pwszVal = const_cast<LPWSTR>(static_cast<LPCWSTR>(values[index]));
			}
			// The window store copies the string; VT_EMPTY releases it at teardown.
			if (FAILED(store->SetValue(keys[index], value)) && !clear)
			{
				SetTaskbarIdentity(window, true);
				return;
			}
		}
	}

	enum TaskbarMenuCommand
	{
		TASKBAR_MENU_OPEN = 1,
		TASKBAR_MENU_STOP_PROXY,
		TASKBAR_MENU_EXIT,
		TASKBAR_MENU_CHAIN_REPLACE,
		TASKBAR_MENU_CHAIN_RETRY,
		TASKBAR_MENU_PROFILE_FIRST = 1000
	};

	HICON CreateGrayscaleIcon(HICON sourceIcon)
	{
		if (!sourceIcon)
			return NULL;

		ICONINFO sourceInfo = { 0 };
		if (!GetIconInfo(sourceIcon, &sourceInfo) || !sourceInfo.hbmColor)
		{
			if (sourceInfo.hbmColor)
				DeleteObject(sourceInfo.hbmColor);
			if (sourceInfo.hbmMask)
				DeleteObject(sourceInfo.hbmMask);
			return CopyIcon(sourceIcon);
		}

		BITMAP bitmap = { 0 };
		GetObject(sourceInfo.hbmColor, sizeof(bitmap), &bitmap);
		BITMAPINFO bitmapInfo = { 0 };
		bitmapInfo.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
		bitmapInfo.bmiHeader.biWidth = bitmap.bmWidth;
		bitmapInfo.bmiHeader.biHeight = bitmap.bmHeight;
		bitmapInfo.bmiHeader.biPlanes = 1;
		bitmapInfo.bmiHeader.biBitCount = 32;
		bitmapInfo.bmiHeader.biCompression = BI_RGB;

		std::vector<DWORD> pixels(bitmap.bmWidth * bitmap.bmHeight);
		HDC screenDc = GetDC(NULL);
		HICON grayIcon = NULL;
		if (screenDc && GetDIBits(screenDc, sourceInfo.hbmColor, 0,
			bitmap.bmHeight, &pixels[0], &bitmapInfo, DIB_RGB_COLORS))
		{
			for (size_t index = 0; index < pixels.size(); ++index)
			{
				const DWORD pixel = pixels[index];
				const BYTE blue = static_cast<BYTE>(pixel & 0xff);
				const BYTE green = static_cast<BYTE>((pixel >> 8) & 0xff);
				const BYTE red = static_cast<BYTE>((pixel >> 16) & 0xff);
				const BYTE alpha = static_cast<BYTE>((pixel >> 24) & 0xff);
				const BYTE gray = static_cast<BYTE>((red * 30 + green * 59 + blue * 11) / 100);
				pixels[index] = (static_cast<DWORD>(alpha) << 24)
					| (static_cast<DWORD>(gray) << 16)
					| (static_cast<DWORD>(gray) << 8)
					| gray;
			}

			HBITMAP grayBitmap = CreateDIBitmap(screenDc, &bitmapInfo.bmiHeader,
				CBM_INIT, &pixels[0], &bitmapInfo, DIB_RGB_COLORS);
			if (grayBitmap)
			{
				ICONINFO grayInfo = sourceInfo;
				grayInfo.hbmColor = grayBitmap;
				grayIcon = CreateIconIndirect(&grayInfo);
				DeleteObject(grayBitmap);
			}
		}
		if (screenDc)
			ReleaseDC(NULL, screenDc);
		DeleteObject(sourceInfo.hbmColor);
		if (sourceInfo.hbmMask)
			DeleteObject(sourceInfo.hbmMask);
		return grayIcon ? grayIcon : CopyIcon(sourceIcon);
	}

	CString EscapeMenuText(const CString& text)
	{
		CString escaped(text);
		escaped.Replace(_T("&"), _T("&&"));
		return escaped;
	}

	BOOL IsVistaOrLater()
	{
		OSVERSIONINFO versionInfo = { sizeof(versionInfo) };
		return GetVersionEx(&versionInfo) && versionInfo.dwMajorVersion >= 6;
	}

	NOTIFYICONDATA TrayIconData()
	{
		NOTIFYICONDATA data = {};
		// XP's Shell32 expects the V3 structure, without Vista's hBalloonIcon.
		data.cbSize = IsVistaOrLater() ? sizeof(data) : NOTIFYICONDATA_V3_SIZE;
		return data;
	}

	BOOL SupportsNotificationQuietTime()
	{
		OSVERSIONINFO versionInfo = { sizeof(versionInfo) };
		return GetVersionEx(&versionInfo) && (versionInfo.dwMajorVersion > 6 ||
			(versionInfo.dwMajorVersion == 6 && versionInfo.dwMinorVersion >= 1));
	}
}

class CAdminDropOverlay : public CWnd
{
public:
	CAdminDropOverlay()
		: m_hot(FALSE)
	{
	}

	BOOL CreateOverlay(CWnd* parent)
	{
		LPCTSTR className = AfxRegisterWndClass(
			CS_HREDRAW | CS_VREDRAW,
			LoadCursor(NULL, IDC_ARROW),
			NULL,
			NULL);
		if (!CreateEx(
			WS_EX_NOPARENTNOTIFY,
			className,
			_T(""),
			WS_CHILD | WS_CLIPSIBLINGS,
			CRect(0, 0, 0, 0),
			parent,
			0x7f10))
		{
			return FALSE;
		}

		UiTheme::CreateUiFont(m_titleFont, m_hWnd, 10, FW_SEMIBOLD);
		UiTheme::CreateUiFont(m_hintFont, m_hWnd, 8, FW_NORMAL);
		m_title = Localization::Get(_T("dialog.admin_drop_title"));
		m_hint = Localization::Get(IsVistaOrLater()
			? _T("dialog.admin_drop_hint")
			: _T("dialog.admin_drop_hint_xp"));
		m_hotTitle = Localization::Get(_T("dialog.admin_drop_hot_title"));
		m_hotHint = Localization::Get(IsVistaOrLater()
			? _T("dialog.admin_drop_hot_hint")
			: _T("dialog.admin_drop_hot_hint_xp"));
		return TRUE;
	}

	void SetHot(BOOL hot)
	{
		if (m_hot == hot)
			return;
		m_hot = hot;
		Invalidate(FALSE);
	}

protected:
	afx_msg BOOL OnEraseBkgnd(CDC*)
	{
		return TRUE;
	}

	afx_msg void OnPaint()
	{
		CPaintDC dc(this);
		CRect rect;
		GetClientRect(&rect);
		dc.SetBkMode(TRANSPARENT);

		const COLORREF fill = m_hot ? RGB(219, 234, 254) : UiTheme::AccentSoft();
		const COLORREF border = m_hot ? UiTheme::AccentHover() : UiTheme::Accent();
		CBrush backgroundBrush(fill);
		CPen borderPen(PS_SOLID, UiTheme::ScaleForWindow(m_hWnd, m_hot ? 2 : 1), border);
		CBrush* oldBrush = dc.SelectObject(&backgroundBrush);
		CPen* oldPen = dc.SelectObject(&borderPen);
		CRect frame(rect);
		frame.DeflateRect(1, 1);
		const int radius = UiTheme::ScaleForWindow(m_hWnd, 10);
		dc.RoundRect(frame, CPoint(radius, radius));

		const int shieldLeft = UiTheme::ScaleForWindow(m_hWnd, 18);
		const int shieldTop = (rect.Height() - UiTheme::ScaleForWindow(m_hWnd, 34)) / 2;
		const int shieldWidth = UiTheme::ScaleForWindow(m_hWnd, 30);
		const int shieldHeight = UiTheme::ScaleForWindow(m_hWnd, 34);
		POINT shield[] =
		{
			{ shieldLeft + shieldWidth / 2, shieldTop },
			{ shieldLeft + shieldWidth, shieldTop + shieldHeight / 5 },
			{ shieldLeft + shieldWidth * 9 / 10, shieldTop + shieldHeight * 3 / 5 },
			{ shieldLeft + shieldWidth / 2, shieldTop + shieldHeight },
			{ shieldLeft + shieldWidth / 10, shieldTop + shieldHeight * 3 / 5 },
			{ shieldLeft, shieldTop + shieldHeight / 5 }
		};
		CBrush shieldBrush(border);
		dc.SelectObject(&shieldBrush);
		dc.Polygon(shield, _countof(shield));

		CPen detailPen(PS_SOLID, UiTheme::ScaleForWindow(m_hWnd, 2), RGB(255, 255, 255));
		dc.SelectObject(&detailPen);
		dc.MoveTo(shieldLeft + shieldWidth / 2, shieldTop + UiTheme::ScaleForWindow(m_hWnd, 7));
		dc.LineTo(shieldLeft + shieldWidth / 2, shieldTop + shieldHeight - UiTheme::ScaleForWindow(m_hWnd, 7));

		dc.SelectObject(oldPen);
		dc.SelectObject(oldBrush);

		CRect textRect(rect);
		textRect.left = shieldLeft + shieldWidth + UiTheme::ScaleForWindow(m_hWnd, 13);
		textRect.right -= UiTheme::ScaleForWindow(m_hWnd, 12);
		textRect.top += UiTheme::ScaleForWindow(m_hWnd, 13);
		dc.SetTextColor(UiTheme::TextPrimary());
		CFont* oldFont = dc.SelectObject(&m_titleFont);
		dc.DrawText(m_hot ? m_hotTitle : m_title, textRect,
			DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);

		textRect.top += UiTheme::ScaleForWindow(m_hWnd, 25);
		dc.SelectObject(&m_hintFont);
		dc.SetTextColor(UiTheme::TextSecondary());
		dc.DrawText(m_hot ? m_hotHint : m_hint, textRect,
			DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
		dc.SelectObject(oldFont);
	}

	BOOL m_hot;
	CString m_title;
	CString m_hint;
	CString m_hotTitle;
	CString m_hotHint;
	CFont m_titleFont;
	CFont m_hintFont;

	DECLARE_MESSAGE_MAP()
};

BEGIN_MESSAGE_MAP(CAdminDropOverlay, CWnd)
	ON_WM_ERASEBKGND()
	ON_WM_PAINT()
END_MESSAGE_MAP()

class CNormalDropBanner : public CWnd
{
public:
	BOOL CreateBanner(CWnd* parent)
	{
		LPCTSTR className = AfxRegisterWndClass(
			CS_HREDRAW | CS_VREDRAW,
			LoadCursor(NULL, IDC_ARROW),
			NULL,
			NULL);
		if (!CreateEx(
			WS_EX_NOPARENTNOTIFY,
			className,
			_T(""),
			WS_CHILD | WS_CLIPSIBLINGS,
			CRect(0, 0, 0, 0),
			parent,
			0x7f11))
		{
			return FALSE;
		}

		UiTheme::CreateUiFont(m_font, m_hWnd, 9, FW_SEMIBOLD);
		m_text = Localization::Get(_T("dialog.normal_drop_hint"));
		return TRUE;
	}

protected:
	afx_msg BOOL OnEraseBkgnd(CDC*)
	{
		return TRUE;
	}

	afx_msg void OnPaint()
	{
		CPaintDC dc(this);
		CRect rect;
		GetClientRect(&rect);
		dc.SetBkMode(TRANSPARENT);

		CBrush backgroundBrush(UiTheme::SuccessSoft());
		CPen borderPen(PS_SOLID, UiTheme::ScaleForWindow(m_hWnd, 1), UiTheme::Success());
		CBrush* oldBrush = dc.SelectObject(&backgroundBrush);
		CPen* oldPen = dc.SelectObject(&borderPen);
		CRect frame(rect);
		frame.DeflateRect(1, 1);
		const int radius = UiTheme::ScaleForWindow(m_hWnd, 10);
		dc.RoundRect(frame, CPoint(radius, radius));
		dc.SelectObject(oldPen);
		dc.SelectObject(oldBrush);

		dc.SetTextColor(UiTheme::Success());
		CFont* oldFont = dc.SelectObject(&m_font);
		dc.DrawText(m_text, rect,
			DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
		dc.SelectObject(oldFont);
	}

	CString m_text;
	CFont m_font;

	DECLARE_MESSAGE_MAP()
};

BEGIN_MESSAGE_MAP(CNormalDropBanner, CWnd)
	ON_WM_ERASEBKGND()
	ON_WM_PAINT()
END_MESSAGE_MAP()

class CProxyLaneFileDropTarget : public COleDropTarget
{
public:
	explicit CProxyLaneFileDropTarget(CProxyLaneDlg* owner)
		: m_owner(owner), m_shellIdListFormat(static_cast<CLIPFORMAT>(RegisterClipboardFormat(CFSTR_SHELLIDLIST)))
	{
	}

	virtual DROPEFFECT OnDragEnter(
		CWnd* window,
		COleDataObject* dataObject,
		DWORD keyState,
		CPoint point)
	{
		return OnDragOver(window, dataObject, keyState, point);
	}

	virtual DROPEFFECT OnDragOver(
		CWnd* window,
		COleDataObject* dataObject,
		DWORD,
		CPoint point)
	{
		if (!Supports(dataObject))
			return DROPEFFECT_NONE;

		m_owner->BeginFileDrag();
		CPoint ownerPoint(point);
		if (window && window->GetSafeHwnd())
		{
			window->ClientToScreen(&ownerPoint);
			m_owner->ScreenToClient(&ownerPoint);
		}
		if (m_owner->m_adminDropOverlay)
			m_owner->m_adminDropOverlay->SetHot(
				m_owner->IsPointInAdminDropOverlay(ownerPoint));
		return DROPEFFECT_COPY;
	}

	virtual void OnDragLeave(CWnd*)
	{
		if (m_owner)
			m_owner->ScheduleFileDragLeave();
	}

	virtual BOOL OnDrop(
		CWnd* window,
		COleDataObject* dataObject,
		DROPEFFECT,
		CPoint point)
	{
		if (!Supports(dataObject))
			return FALSE;

		CPoint ownerPoint(point);
		if (window && window->GetSafeHwnd())
		{
			window->ClientToScreen(&ownerPoint);
			m_owner->ScreenToClient(&ownerPoint);
		}
		const AppLaunchElevationMode elevationMode =
			m_owner->IsPointInAdminDropOverlay(ownerPoint)
			? APP_LAUNCH_ELEVATION_FORCE_ADMIN
			: APP_LAUNCH_ELEVATION_AUTO;

		STGMEDIUM medium = { 0 };
		BOOL files = dataObject->IsDataAvailable(CF_HDROP);
		CLIPFORMAT clipboardFormat = files ? CF_HDROP : m_shellIdListFormat;
		FORMATETC format = { clipboardFormat, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
		BOOL acquired = dataObject->GetData(clipboardFormat, &medium, &format);
		if (!acquired && files && m_shellIdListFormat && dataObject->IsDataAvailable(m_shellIdListFormat))
		{
			files = FALSE;
			format.cfFormat = m_shellIdListFormat;
			acquired = dataObject->GetData(m_shellIdListFormat, &medium, &format);
		}
		if (!acquired)
		{
			m_owner->EndFileDrag();
			return FALSE;
		}

		m_owner->EndFileDrag();
		BOOL handled = FALSE;
		if (medium.tymed == TYMED_HGLOBAL && medium.hGlobal)
			handled = files ? m_owner->HandleDroppedFiles(
				reinterpret_cast<HDROP>(medium.hGlobal), elevationMode) :
				m_owner->HandleDroppedShellItems(medium.hGlobal, elevationMode);
		ReleaseStgMedium(&medium);
		return handled;
	}

private:
	BOOL Supports(COleDataObject* dataObject) const
	{
		return m_owner && dataObject && (dataObject->IsDataAvailable(CF_HDROP) ||
			(m_shellIdListFormat && dataObject->IsDataAvailable(m_shellIdListFormat)));
	}
	CProxyLaneDlg* m_owner;
	CLIPFORMAT m_shellIdListFormat;
};

//////////////////////////////////////////////////////////////////////////
// ShellNotifyIcon
BOOL
ShellNotifyIcon_Add(
	HWND hWnd,
	UINT nID,
	UINT nCallbackMessage,
	HICON hIcon,
	PCTSTR szTip,
	UINT nFlags /*= NIF_MESSAGE|NIF_ICON|NIF_TIP*/)
{
	NOTIFYICONDATA tnid = TrayIconData();
	tnid.hWnd = hWnd;
	tnid.uID = nID;
	tnid.uCallbackMessage = nCallbackMessage;
	tnid.uFlags = nFlags;
	tnid.hIcon = hIcon;
	if(szTip)
	{
		_tcsncpy(
			tnid.szTip,
			szTip,
			_countof(tnid.szTip)-1);
		tnid.szTip[_countof(tnid.szTip)-1] = _T('\0');
	}
	return Shell_NotifyIcon(
		NIM_ADD,
		&tnid);
}

BOOL
ShellNotifyIcon_Delete(
	HWND hWnd,
	UINT nID)
{
	NOTIFYICONDATA tnid = TrayIconData();
	tnid.hWnd = hWnd;
	tnid.uID = nID;
	return Shell_NotifyIcon(
		NIM_DELETE,
		&tnid);
}

BOOL
ShellNotifyIcon_Modify(
	HWND hWnd,
	UINT nID,
	UINT nCallbackMessage,
	HICON hIcon,
	PCTSTR szTip,
	UINT nFlags)
{
	NOTIFYICONDATA tnid = TrayIconData();
	tnid.hWnd = hWnd;
	tnid.uID = nID;
	tnid.uCallbackMessage = nCallbackMessage;
	tnid.uFlags = nFlags;
	tnid.hIcon = hIcon;
	if(szTip)
	{
		_tcsncpy(
			tnid.szTip,
			szTip,
			_countof(tnid.szTip)-1);
		tnid.szTip[_countof(tnid.szTip)-1] = _T('\0');
	}
	return Shell_NotifyIcon(
		NIM_MODIFY,
		&tnid);
}


// CProxyLaneDlg 对话框




CProxyLaneDlg::CProxyLaneDlg(CWnd* pParent /*=NULL*/)
	: CModernDialog(CProxyLaneDlg::IDD, pParent)
	, m_hInactiveIcon(NULL)
	, m_adminDropOverlay(NULL)
	, m_normalDropBanner(NULL)
	, m_fileDragGeneration(0)
{
	m_hIcon = AfxGetApp()->LoadIcon(IDR_MAINFRAME);
}

void CProxyLaneDlg::DoDataExchange(CDataExchange* pDX)
{
	CDialog::DoDataExchange(pDX);
}

namespace
{
constexpr UINT TunWarningId = 0x2480, TunStopId = 0x2481, TunIgnoreId = 0x2482;
}

BEGIN_MESSAGE_MAP(CProxyLaneDlg, CModernDialog)
	ON_BN_CLICKED(TunStopId, OnTunStop)
	ON_BN_CLICKED(TunIgnoreId, OnTunIgnore)
	ON_WM_SYSCOMMAND()
	ON_WM_PAINT()
	ON_WM_QUERYDRAGICON()
	ON_MESSAGE(WM_SHELLICON_NOTIFY, OnShellIconNotify)
	ON_REGISTERED_MESSAGE(s_uTaskbarRestart, OnTaskbarRestartNotify)
	ON_MESSAGE(WM_AUTOMATION_START, OnAutomationStart)
	ON_MESSAGE(WM_AUTOMATION_TARGET_EXITED, OnAutomationTargetExited)
	ON_WM_WINDOWPOSCHANGING()
	ON_MESSAGE(WM_PRELOAD_APPLICATIONS, OnPreloadApplications)
	ON_MESSAGE(WM_PROXY_STATUS_CHANGED, OnProxyStatusChanged)
	ON_MESSAGE(WM_PROFILE_COMMAND_REQUEST, OnProfileCommandRequest)
	ON_MESSAGE(WM_CONFIG_IMPORT_RESTART, OnConfigImportRestart)
	ON_MESSAGE(WM_DEFERRED_FILE_DRAG_LEAVE, OnDeferredFileDragLeave)
	//}}AFX_MSG_MAP
	ON_WM_DESTROY()
	ON_WM_SIZE()
	ON_WM_GETMINMAXINFO()
	ON_WM_DROPFILES()
END_MESSAGE_MAP()


// CProxyLaneDlg 消息处理程序

LRESULT CProxyLaneDlg::OnPreloadApplications(WPARAM, LPARAM)
{
	PreloadApplicationCatalog();
	m_MainTab.GetPage1()->PreloadRecentApplications();
	return 0;
}

BOOL CProxyLaneDlg::OnInitDialog()
{
	m_stayInTray = theApp.GetAutomationOptions().enabled;
	CModernDialog::OnInitDialog();
	// Do not expose a half-initialized child-dialog tree. On a busy machine
	// Windows can otherwise compose individual controls before page creation,
	// localization and profile loading have all completed.
	ShowWindow(SW_HIDE);
	SetRedraw(FALSE);

	SetIcon(m_hIcon, TRUE);			// 设置大图标
	SetIcon(m_hIcon, FALSE);		// 设置小图标
	SetTaskbarIdentity(m_hWnd);
	m_hInactiveIcon = CreateGrayscaleIcon(GetIcon(FALSE));

	// 启动时确保当前程序目录具备 ALL APPLICATION PACKAGES 读与执行权限，适配 UWP/AppContainer 进程注入
	TCHAR szStartupModulePath[MAX_PATH] = { 0 };
	if (GetModuleFileName(NULL, szStartupModulePath, _countof(szStartupModulePath)))
	{
		szStartupModulePath[_countof(szStartupModulePath) - 1] = _T('\0');
		TCHAR* pLastSlash = _tcsrchr(szStartupModulePath, _T('\\'));
		if (pLastSlash)
		{
			*pLastSlash = _T('\0');
			PackagedAppSupport::EnsureAppContainerAccess(szStartupModulePath);
		}
	}

	// TODO: 在此添加额外的初始化代码

	//HANDLE hMutex = CreateMutex(0, 0, _MUTEX);
	//if(hMutex && GetLastError() == ERROR_ALREADY_EXISTS)
	//{
	//	MessageBox(_T("已经在运行中……"));
	//	OnOK();
	//	return FALSE;
	//}

	if (!m_MainTab.CreateTabCtrl(this))
	{
		SetRedraw(TRUE);
		EndDialog(IDCANCEL);
		return FALSE;
	}

	UiTheme::CreateUiFont(m_tunFont, m_hWnd, 9, FW_NORMAL);
	m_tunWarning.Create(L"", WS_CHILD | SS_OWNERDRAW, CRect(), this, TunWarningId);
	m_tunWarning.SetFont(&m_tunFont);
	m_tunStop.Create(Localization::Get(L"tun.stop"), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
		CRect(), this, TunStopId);
	m_tunIgnore.Create(Localization::Get(L"tun.ignore"), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
		CRect(), this, TunIgnoreId);
	m_tunStop.SetFont(&m_tunFont);
	m_tunIgnore.SetFont(&m_tunFont);
	m_tunStop.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_tunIgnore.SetVisualStyle(CModernButton::STYLE_GHOST);

	m_adminDropOverlay = new CAdminDropOverlay();
	if (!m_adminDropOverlay->CreateOverlay(this))
	{
		delete m_adminDropOverlay;
		m_adminDropOverlay = NULL;
	}
	else
	{
		PositionAdminDropOverlay();
		m_adminDropOverlay->ShowWindow(SW_HIDE);
	}
	m_normalDropBanner = new CNormalDropBanner();
	if (!m_normalDropBanner->CreateBanner(this))
	{
		delete m_normalDropBanner;
		m_normalDropBanner = NULL;
	}
	else
	{
		PositionNormalDropBanner();
		m_normalDropBanner->ShowWindow(SW_HIDE);
	}

	RegisterFileDropTarget(this);
	RegisterFileDropTarget(&m_MainTab);
	RegisterFileDropTarget(m_MainTab.GetPage1());
	RegisterFileDropTarget(m_MainTab.GetPage2());
	RegisterFileDropTarget(m_MainTab.GetPage3());
	RegisterFileDropTarget(m_MainTab.GetPage4());
	RegisterFileDropTarget(m_MainTab.GetPage5());
	if (m_adminDropOverlay)
		RegisterFileDropTarget(m_adminDropOverlay);
	if (m_normalDropBanner)
		RegisterFileDropTarget(m_normalDropBanner);

	// Keep the legacy shell-drop path as a fallback if OLE registration is not
	// available on a particular window or third-party shell implementation.
	DragAcceptFiles(TRUE);

	SetWindowText(AppVersion::DisplayTitle());

	s_uTaskbarRestart = RegisterWindowMessage(TEXT("TaskbarCreated"));

	AddTaskbarIcons();
	// The dialog template is smaller than the pages need (Settings scrolled at
	// the default size). Open roomier, but never beyond the monitor's work area.
	{
		CRect window;
		GetWindowRect(&window);
		MONITORINFO monitor = { sizeof(monitor) };
		if (::GetMonitorInfo(::MonitorFromWindow(m_hWnd, MONITOR_DEFAULTTONEAREST), &monitor))
		{
			const CRect work(monitor.rcWork);
			const int width = min(max(window.Width(), UiTheme::ScaleForWindow(m_hWnd, 900)), work.Width() * 9 / 10);
			const int height = min(max(window.Height(), UiTheme::ScaleForWindow(m_hWnd, 620)), work.Height() * 9 / 10);
			SetWindowPos(NULL, 0, 0, width, height, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
		}
	}
	m_MainTab.FinalizeLayout(FALSE);
	// The dialog is hidden while its child pages are initialized, so explicitly
	// apply the normal dialog centering before its first visible frame.
	CenterWindow();
	SetRedraw(TRUE);

	if (theApp.GetAutomationOptions().enabled)
	{
		ShowWindow(SW_HIDE);
		PostMessage(WM_AUTOMATION_START);
	}
	else
	{
		theApp.ActivateUnifiedCommandServer(GetSafeHwnd());
		ShowWindow(SW_SHOW);
		RedrawWindow(NULL, NULL,
			RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
		PostMessage(WM_PRELOAD_APPLICATIONS);
		// Also acknowledge a normal GUI restart after a complete INI import.
		theApp.SignalAutomationReady();
		if (theApp.GetAutomationOptions().bootstrapEventName.Left(21) != L"Local\\ProxyLaneImport")
			m_MainTab.GetPage1()->RestoreLastSessionState();
	}

	extern CIniFile g_ini;
	const bool badgeEnabled = !theApp.GetAutomationOptions().waitExit &&
		(g_ini.GetInt(_T("options"), _T("ShowProxyBadge"), 1) != 0);
	m_badgeOverlay.Initialize(
		[this](DWORD pid) -> bool {
			CPage3* page3 = m_MainTab.GetPage3();
			return page3 && page3->IsProcessHooked(pid) != FALSE;
		},
		[this](DWORD pid) -> CProxyBadgeOverlay::BadgeState {
			CPage1* page1 = m_MainTab.GetPage1();
			return page1 ? page1->GetProxyBadgeState(pid) : CProxyBadgeOverlay::BadgeState();
		},
		badgeEnabled,
		[this]() {
			if (IsWindowEnabled())
				ShowAndActivate();
		},
		[this](HWND badge, HWND target, POINT position) {
			if (IsWindowEnabled()) ShowProxyMenu(badge, target, &position);
		});

	m_MainTab.GetPage3()->EnableAutomaticLatencyProbes();
	return TRUE;  // 除非将焦点设置到控件，否则返回 TRUE
}

void CProxyLaneDlg::OnCancel()
{
	// Modal dialogs pump messages; ignore another close request while confirming.
	if (m_confirmingExit) return;
	m_confirmingExit = TRUE;
	CPage1* page1 = m_MainTab.GetPage1();
	if (page1 && !theApp.GetAutomationOptions().enabled
		&& !page1->ConfirmDiscardUnsavedChanges())
	{
		m_confirmingExit = FALSE;
		return;
	}
	// A user can close a GUI originally launched with --auto too. Explicit
	// automation failures use EndDialog directly and remain non-interactive.
	{
		std::vector<_myPROCESSINFO> processes;
		if (!m_MainTab.GetPage3()->GetRunningHookedProcesses(processes))
		{
			MessageBox(Localization::Format(_T("exit.cleanup_error"), ERROR_RETRY),
				Localization::Get(_T("exit.processes_title")), MB_OK | MB_ICONWARNING);
			m_confirmingExit = FALSE;
			return;
		}
		if (!processes.empty())
		{
			CString details;
			for (size_t i = 0; i < processes.size(); ++i)
			{
				CString line;
				line.Format(_T("%s  (PID %lu)\r\n"), processes[i].proname, processes[i].pid);
				details += line;
			}
			ShowAndActivate();
			CExitCleanupDialog dialog(m_MainTab.GetPage3(), static_cast<UINT>(processes.size()), details, this);
			const INT_PTR choice = dialog.DoModal();
			if (choice == IDC_EXIT_HIDE_TRAY)
			{
				m_confirmingExit = FALSE;
				ShowWindow(SW_HIDE);
				return;
			}
			if (choice != IDOK)
			{
				if (choice != IDCANCEL)
				{
					CString failures;
					UINT failed = 0;
					for (size_t i = 0; i < dialog.result.errors.size(); ++i)
					{
						if (!dialog.result.errors[i]) continue;
						if (++failed <= 10)
							failures += Localization::Format(_T("page3.end_error"),
								dialog.result.processes[i].proname,
								dialog.result.processes[i].pid, dialog.result.errors[i]);
					}
					if (failed > 10) failures += _T("...\r\n");
					const CString message = failed ?
						Localization::Format(_T("exit.terminate_failed"), failed) + _T("\r\n\r\n") + failures :
						Localization::Format(_T("exit.cleanup_error"),
							dialog.workerError ? dialog.workerError : ERROR_GEN_FAILURE);
					MessageBox(message, Localization::Get(_T("exit.processes_title")), MB_OK | MB_ICONWARNING);
				}
				m_confirmingExit = FALSE;
				return;
			}
		}
	}
	CModernDialog::OnCancel();
}

LRESULT CProxyLaneDlg::OnConfigImportRestart(WPARAM, LPARAM)
{
	if (theApp.HasPendingConfigImport()) EndDialog(IDOK);
	return 0;
}

void CProxyLaneDlg::FailAutomation(int exitCode)
{
	theApp.SetAutomationExitCode(exitCode);
	CPage1 *page1 = m_MainTab.GetPage1();
	if (page1)
		page1->StopProxy();
	EndDialog(IDCANCEL);
}

LRESULT CProxyLaneDlg::OnAutomationStart(WPARAM wParam, LPARAM lParam)
{
	const AutomationOptions& options = theApp.GetAutomationOptions();
	if (!options.enabled)
		return 0;

	CPage1* page1 = m_MainTab.GetPage1();
	if (!page1)
	{
		FailAutomation(AUTOMATION_EXIT_PROXY_START_FAILED);
		return 0;
	}

	if (options.proxyMode != LaunchProxyMode::Named && !theApp.ActivateUnifiedCommandServer(GetSafeHwnd()))
	{
		FailAutomation(AUTOMATION_EXIT_COMMAND_FORWARD_FAILED);
		return 0;
	}

	const int proxyResult = options.proxyMode == LaunchProxyMode::Fixed ?
		AUTOMATION_EXIT_SUCCESS : page1->StartAutomationProxy(options);
	if (proxyResult != AUTOMATION_EXIT_SUCCESS)
	{
		FailAutomation(proxyResult);
		return 0;
	}
	if (!RefreshProfileCommandServer() && theApp.RequiresProfileCommandOwnership() &&
		options.proxyMode == LaunchProxyMode::Named)
	{
		FailAutomation(AUTOMATION_EXIT_COMMAND_FORWARD_FAILED);
		return 0;
	}

	AutomationProcessIdentity process = {};
	const int exitCode = LaunchAutomationTarget(options, process);
	if (exitCode != AUTOMATION_EXIT_SUCCESS)
	{
		FailAutomation(exitCode);
		return 0;
	}

	theApp.SignalAutomationReady();
	if (options.waitExit)
	{
		// This instance owns the proxy: keep its message loop serving the target.
		m_automationTarget = OpenAutomationProcess(process);
		if (!m_automationTarget || !RegisterWaitForSingleObject(&m_automationWait,
			m_automationTarget, AutomationTargetExited, this, INFINITE, WT_EXECUTEONLYONCE))
			PostMessage(WM_AUTOMATION_TARGET_EXITED, 0);
	}
	return 0;
}

int CProxyLaneDlg::LaunchAutomationTarget(const AutomationOptions& options, AutomationProcessIdentity& process)
{
	CPage3* page3 = m_MainTab.GetPage3();
	if (!page3) return AUTOMATION_EXIT_CREATE_PROCESS_FAILED;
	CPage1* page1 = m_MainTab.GetPage1();
	if (options.proxyMode == LaunchProxyMode::Unified && (!page1 ||
		page1->IsVmessCoreBlockingLaunch() || page1->GetRunningChainHealth() != CPage1::ChainHealth::Ready))
		return AUTOMATION_EXIT_PROXY_START_FAILED;

	switch (page3->LaunchAutomationApplication(options, options.waitExit ? &process : NULL))
	{
	case APP_LAUNCH_SUCCESS:
		if (options.shortcut) NotifyShortcutLaunch(options);
		return AUTOMATION_EXIT_SUCCESS;
	case APP_LAUNCH_INVALID_TARGET: return AUTOMATION_EXIT_TARGET_INVALID;
	case APP_LAUNCH_ROUTE_INVALID: return AUTOMATION_EXIT_ROUTE_INVALID;
	case APP_LAUNCH_PROXY_START_FAILED: return AUTOMATION_EXIT_PROXY_START_FAILED;
	case APP_LAUNCH_POLICY_BLOCKED: return AUTOMATION_EXIT_POLICY_BLOCKED;
	case APP_LAUNCH_INJECTION_FAILED:
	case APP_LAUNCH_PACKAGED_INJECTION_FAILED: return AUTOMATION_EXIT_INJECTION_FAILED;
	case APP_LAUNCH_CANCELLED: return AUTOMATION_EXIT_CANCELLED;
	default: return AUTOMATION_EXIT_CREATE_PROCESS_FAILED;
	}
}

VOID CALLBACK CProxyLaneDlg::AutomationTargetExited(PVOID context, BOOLEAN)
{
	CProxyLaneDlg* dialog = static_cast<CProxyLaneDlg*>(context);
	DWORD code = 0;
	GetExitCodeProcess(dialog->m_automationTarget, &code);
	::PostMessage(dialog->m_hWnd, WM_AUTOMATION_TARGET_EXITED, code, 0);
}

LRESULT CProxyLaneDlg::OnAutomationTargetExited(WPARAM exitCode, LPARAM)
{
	theApp.SetAutomationTargetExitCode(static_cast<DWORD>(exitCode));
	EndDialog(IDOK);
	return 0;
}

BOOL CProxyLaneDlg::RefreshProfileCommandServer()
{
	if (!m_MainTab.IsProxyRunning())
	{
		theApp.DeactivateProfileCommandServer();
		return TRUE;
	}

	return theApp.ActivateProfileCommandServer(m_MainTab.GetRunningProfileName(), GetSafeHwnd());
}

BOOL CProxyLaneDlg::AddTaskbarIcons()
{
	const CString tooltip = BuildTaskbarTooltip();
	return ShellNotifyIcon_Add(
		m_hWnd,
		IDD,
		WM_SHELLICON_NOTIFY,
		GetTaskbarIcon(),
		tooltip);
}

CString CProxyLaneDlg::BuildTaskbarTooltip() const
{
	CString tooltip = AppVersion::DisplayTitle();
	if (m_MainTab.IsProxyRunning())
	{
		CString reason;
		const auto health = m_MainTab.GetPage1()->GetRunningChainHealth(&reason);
		if (health == CPage1::ChainHealth::Ready)
			tooltip += Localization::Format(L"dialog.running_suffix", (LPCTSTR)m_MainTab.GetRunningProfileName());
		else
			tooltip += L"\n" + Localization::Get(health == CPage1::ChainHealth::Unavailable ?
				L"profile.chain_unavailable" : L"profile.chain_recovering") + L" · " +
				(reason.IsEmpty() ? m_MainTab.GetRunningProfileName() : reason);
	}
	else
	{
		tooltip += Localization::Get(_T("dialog.stopped_suffix"));
	}
	return tooltip;
}

HICON CProxyLaneDlg::GetTaskbarIcon() const
{
	return (m_MainTab.IsProxyRunning() && m_MainTab.GetPage1()->GetRunningChainHealth() == CPage1::ChainHealth::Ready) || !m_hInactiveIcon
		? GetIcon(FALSE) : m_hInactiveIcon;
}

void CProxyLaneDlg::UpdateTaskbarIcon()
{
	const CString tooltip = BuildTaskbarTooltip();
	ShellNotifyIcon_Modify(
		m_hWnd,
		IDD,
		WM_SHELLICON_NOTIFY,
		GetTaskbarIcon(),
		tooltip,
		NIF_ICON | NIF_TIP);
}

LRESULT CProxyLaneDlg::OnProxyStatusChanged(WPARAM, LPARAM)
{
	if (!m_MainTab.IsProxyRunning()) m_MainTab.GetPage3()->ClearBrowserNotifications();
	m_MainTab.RefreshSidebarStatus();
	RefreshProfileCommandServer();
	UpdateTaskbarIcon();
	m_badgeOverlay.RefreshNow();
	return 0;
}

void CProxyLaneDlg::SetProxyBadgeEnabled(bool enabled)
{
	m_badgeOverlay.SetEnabled(enabled);
}

void CProxyLaneDlg::RefreshProxyBadge()
{
	m_badgeOverlay.RefreshNow();
}

LRESULT CProxyLaneDlg::OnProfileCommandRequest(WPARAM, LPARAM lParam)
{
	CProfileCommandRequest* request = reinterpret_cast<CProfileCommandRequest*>(lParam);
	if (!request)
		return 0;

	int exitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED;
	const AutomationOptions& options = request->options;
	const CString key = AutomationCommandKey(options);
	if (!InterlockedCompareExchange(&request->cancelled, FALSE, FALSE))
	{
		if (options.proxyMode != LaunchProxyMode::Named && theApp.IsUnifiedCommandServerActive())
		{
			if (options.fixedOperation != FixedProxyOperation::None)
				exitCode = m_MainTab.GetPage3()->FixedProxyCommand(options, request->process);
			else if (options.proxyMode == LaunchProxyMode::Fixed)
				exitCode = LaunchAutomationTarget(options, request->process);
			else
			{
				CPage1* page1 = m_MainTab.GetPage1();
				exitCode = page1 ? page1->StartAutomationProxy(options) : AUTOMATION_EXIT_PROXY_START_FAILED;
				if (exitCode == AUTOMATION_EXIT_SUCCESS)
					exitCode = LaunchAutomationTarget(options, request->process);
			}
		}
		else if (options.proxyMode == LaunchProxyMode::Named && m_MainTab.IsProxyRunning() &&
			theApp.IsProfileCommandServerActive(key) &&
			m_MainTab.GetRunningProfileName().CompareNoCase(options.profileName) == 0)
			exitCode = LaunchAutomationTarget(options, request->process);
	}

	request->exitCode = exitCode;
	if (request->completedEvent)
		SetEvent(request->completedEvent);
	request->Release();
	return 0;
}

void CProxyLaneDlg::OnSysCommand(UINT nID, LPARAM lParam)
{
	switch (nID)
	{
	case SC_MINIMIZE:
		ShowWindow(SW_HIDE);
		break;
	default:
		CModernDialog::OnSysCommand(nID, lParam);
		break;
	}
}
void CProxyLaneDlg::OnPaint()
{
	if (IsIconic())
	{
		CPaintDC dc(this); // 用于绘制的设备上下文

		SendMessage(WM_ICONERASEBKGND, reinterpret_cast<WPARAM>(dc.GetSafeHdc()), 0);

		// 使图标在工作矩形中居中
		int cxIcon = GetSystemMetrics(SM_CXICON);
		int cyIcon = GetSystemMetrics(SM_CYICON);
		CRect rect;
		GetClientRect(&rect);
		int x = (rect.Width() - cxIcon + 1) / 2;
		int y = (rect.Height() - cyIcon + 1) / 2;

		// 绘制图标
		dc.DrawIcon(x, y, m_hIcon);
	}
	else
	{
		CDialog::OnPaint();
	}
}

//当用户拖动最小化窗口时系统调用此函数取得光标显示。
//
HCURSOR CProxyLaneDlg::OnQueryDragIcon()
{
	return static_cast<HCURSOR>(m_hIcon);
}


void CProxyLaneDlg::OnDestroy()
{
	theApp.DeactivateUnifiedCommandServer();
	m_badgeOverlay.Shutdown();
	if (m_automationWait) UnregisterWaitEx(m_automationWait, INVALID_HANDLE_VALUE);
	m_automationWait = NULL;
	if (m_automationTarget) CloseHandle(m_automationTarget);
	m_automationTarget = NULL;
	SetTaskbarIdentity(m_hWnd, true);
	EndFileDrag();
	for (size_t index = 0; index < m_fileDropTargets.size(); ++index)
	{
		m_fileDropTargets[index]->Revoke();
		delete m_fileDropTargets[index];
	}
	m_fileDropTargets.clear();
	if (m_adminDropOverlay)
	{
		if (m_adminDropOverlay->GetSafeHwnd())
			m_adminDropOverlay->DestroyWindow();
		delete m_adminDropOverlay;
		m_adminDropOverlay = NULL;
	}
	if (m_normalDropBanner)
	{
		if (m_normalDropBanner->GetSafeHwnd())
			m_normalDropBanner->DestroyWindow();
		delete m_normalDropBanner;
		m_normalDropBanner = NULL;
	}

	theApp.DeactivateProfileCommandServer();
	theApp.ReleaseAutomationLaunchGate();
	ShellNotifyIcon_Delete(
		m_hWnd,
		IDD_PROXYLANE_DIALOG);
	if (m_hInactiveIcon)
	{
		DestroyIcon(m_hInactiveIcon);
		m_hInactiveIcon = NULL;
	}
	CDialog::OnDestroy();
}


LRESULT
CProxyLaneDlg::OnTaskbarRestartNotify(
							   WPARAM wParam,
							   LPARAM lParam
							   )
{
	m_trayNoticeKind = TRAY_NOTICE_NONE;
	m_pendingBrowserNotice.Empty();
	m_MainTab.GetPage3()->ClearBrowserNotifications();
	AddTaskbarIcons();
	ShowNextTrayNotification();
	return 0;
}

LRESULT
CProxyLaneDlg::OnShellIconNotify(
							WPARAM wParam,
							LPARAM lParam
							)
{
	if(wParam == IDD)
	{
		switch(lParam)
		{
		case NIN_BALLOONSHOW:
			if (m_trayNoticeKind == TRAY_NOTICE_BROWSER && m_MainTab.GetPage3()->HasBrowserNotification())
				m_MainTab.AddLogText(0, Localization::Get(_T("browser_reuse.log_shown")));
			break;
		case NIN_BALLOONUSERCLICK:
			{
				const TrayNoticeKind kind = m_trayNoticeKind;
				m_trayNoticeKind = TRAY_NOTICE_NONE;
				if (kind != TRAY_NOTICE_NONE && IsWindowEnabled()) ShowAndActivate();
				if (kind == TRAY_NOTICE_BROWSER)
				{
					if (IsWindowEnabled()) m_MainTab.GetPage3()->OpenBrowserNotification();
					else m_MainTab.GetPage3()->DismissBrowserNotification();
				}
				ShowNextTrayNotification();
			}
			break;
		case NIN_BALLOONHIDE:
		case NIN_BALLOONTIMEOUT:
			{
				const TrayNoticeKind kind = m_trayNoticeKind;
				m_trayNoticeKind = TRAY_NOTICE_NONE;
				if (kind == TRAY_NOTICE_BROWSER) m_MainTab.GetPage3()->DismissBrowserNotification();
				ShowNextTrayNotification();
			}
			break;
		case WM_LBUTTONDBLCLK:
			ShowAndActivate();
			break;
		case WM_RBUTTONUP:
			ShowProxyMenu();
			break;
		default:
			break;
		}
	}

	return 1;
}

BOOL CProxyLaneDlg::ShowBrowserNotification(const CString& name)
{
	m_pendingBrowserNotice = Localization::Format(_T("browser_reuse.notification"), (LPCTSTR)name);
	ShowNextTrayNotification();
	return TRUE;
}

void CProxyLaneDlg::NotifyShortcutLaunch(const AutomationOptions& options)
{
	// Launching an application must not change the user's window visibility or focus.
	UpdateTaskbarIcon();
	CString name = options.applicationName;
	if (name.IsEmpty()) name = options.packaged ? options.targetPath : CString(PathFindFileName(options.targetPath));
	name.Replace(L'\r', L' '); name.Replace(L'\n', L' ');
	CString profile = options.proxyMode == LaunchProxyMode::Named ? options.profileName :
		m_MainTab.GetPage1()->RunningProxyLabel();
	profile.Replace(L'\r', L' '); profile.Replace(L'\n', L' ');
	m_MainTab.AddLogText(0, Localization::Format(L"shortcut.started_log", (LPCTSTR)name, (LPCTSTR)profile));
	if (IsWindowVisible())
	{
		m_MainTab.ShowTransientStatus(Localization::Format(L"dialog.started_proxy", (LPCTSTR)name), CStatusLabel::TONE_SUCCESS);
		return;
	}
	// Leave room for both fields in the Shell's fixed-size balloon text.
	const CString body = Localization::Format(L"shortcut.started_notification", (LPCTSTR)name.Left(100), (LPCTSTR)profile.Left(80));
	if (m_pendingLaunchNotices.size() >= 16) m_pendingLaunchNotices.pop_front();
	m_pendingLaunchNotices.push_back(body);
	ShowNextTrayNotification();
}

void CProxyLaneDlg::ShowNextTrayNotification()
{
	// The tray callback has no per-balloon identity. Submit only one at a time
	// so an informational launch click cannot act on a queued browser warning.
	if (m_trayNoticeKind != TRAY_NOTICE_NONE) return;
	CString body;
	if (!m_pendingBrowserNotice.IsEmpty())
	{
		m_trayNoticeKind = TRAY_NOTICE_BROWSER; body = m_pendingBrowserNotice; m_pendingBrowserNotice.Empty();
	}
	else if (!m_pendingLaunchNotices.empty())
	{
		m_trayNoticeKind = TRAY_NOTICE_LAUNCH; body = m_pendingLaunchNotices.front(); m_pendingLaunchNotices.pop_front();
	}
	else return;
	NOTIFYICONDATA data = TrayIconData();
	data.hWnd = m_hWnd;
	data.uID = IDD;
	data.uFlags = NIF_INFO;
	// NIIF_RESPECT_QUIET_TIME is Windows 7+, and hidden by the XP SDK headers.
	const DWORD respectQuietTime = 0x80;
	data.dwInfoFlags = m_trayNoticeKind == TRAY_NOTICE_BROWSER ? NIIF_WARNING : NIIF_INFO;
	if (SupportsNotificationQuietTime()) data.dwInfoFlags |= respectQuietTime;
	data.uTimeout = 15000; // XP uses this; Vista+ uses the system accessibility setting.
	const CString title = m_trayNoticeKind == TRAY_NOTICE_BROWSER ? Localization::Get(_T("browser_reuse.title")) : CString(L"ProxyLane");
	_tcsncpy_s(data.szInfoTitle, _countof(data.szInfoTitle), title, _TRUNCATE);
	_tcsncpy_s(data.szInfo, _countof(data.szInfo), body, _TRUNCATE);
	// Modify the existing icon; no attention badge, menu item or taskbar flash.
	const BOOL sent = Shell_NotifyIcon(NIM_MODIFY, &data);
	// Shell_NotifyIcon does not promise a meaningful GetLastError value.
	// Acceptance is distinct from the later NIN_BALLOONSHOW callback.
	if (m_trayNoticeKind == TRAY_NOTICE_BROWSER)
		m_MainTab.AddLogText(0, Localization::Get(sent ? _T("browser_reuse.log_sent") : _T("browser_reuse.log_failed")));
	if (!sent)
	{
		const TrayNoticeKind kind = m_trayNoticeKind; m_trayNoticeKind = TRAY_NOTICE_NONE;
		if (kind == TRAY_NOTICE_BROWSER) m_MainTab.GetPage3()->DismissBrowserNotification();
		else m_MainTab.AddLogText(0, Localization::Get(L"shortcut.notification_failed"));
		ShowNextTrayNotification();
	}
}

void CProxyLaneDlg::HideBrowserNotification()
{
	m_pendingBrowserNotice.Empty();
	if (m_trayNoticeKind != TRAY_NOTICE_BROWSER) return;
	NOTIFYICONDATA data = TrayIconData();
	data.hWnd = m_hWnd;
	data.uID = IDD;
	data.uFlags = NIF_INFO; // Empty szInfo dismisses the outstanding balloon.
	Shell_NotifyIcon(NIM_MODIFY, &data);
}

bool CProxyLaneDlg::GetOtherUnifiedApps(DWORD pid, ULONGLONG created, CString& names)
{
	names.Empty();
	std::vector<_myPROCESSINFO> hooked;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!m_MainTab.GetPage3()->GetRunningHookedProcesses(hooked) ||
		!ProxyProcessIdentity::QuerySnapshot(snapshot) || !snapshot.complete) return false;
	std::map<DWORD, const _myPROCESSINFO*> unified;
	for (const auto& process : hooked)
	{
		const auto live = snapshot.creationTimes.find(process.pid);
		if (live != snapshot.creationTimes.end() && live->second == process.startTimeValue &&
			m_MainTab.GetPage1()->MatchesRuntimeRoute(process.pid, process.startTimeValue, nullptr))
			unified.emplace(process.pid, &process);
	}
	const auto source = unified.find(pid);
	if (source == unified.end() || source->second->startTimeValue != created) return false;
	std::map<DWORD, DWORD> parents;
	for (const auto& process : snapshot.processes)
	{
		const auto parent = unified.find(process.parentPid);
		if (unified.count(process.pid) && parent != unified.end() &&
			parent->second->startTimeValue <= process.creationTime) parents.emplace(process.pid, process.parentPid);
	}
	auto root = pid;
	for (auto parent = parents.find(root); parent != parents.end(); parent = parents.find(root))
		root = parent->second;
	for (const auto& entry : unified)
	{
		if (entry.first == root || parents.count(entry.first)) continue;
		CString name;
		name.Format(L"\r\n  %s (PID %lu)", entry.second->proname, entry.first);
		names += name;
	}
	return true;
}

void CProxyLaneDlg::ShowProxyMenu(HWND badge, HWND target, const POINT* anchor)
{
	const bool fromBadge = badge != NULL;
	CPage1* page1 = m_MainTab.GetPage1();
	if (!page1) return;
	DWORD pid = 0;
	ULONGLONG created = 0;
	HANDLE process = NULL;
	if (fromBadge)
	{
		::GetWindowThreadProcessId(target, &pid);
		if (!pid || !m_MainTab.GetPage3()->IsProcessHooked(pid)) return;
		process = OpenProcess(SYNCHRONIZE | 0x1000, FALSE, pid);
		if (!process) process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, pid);
		if (!process) return;
		created = ProcessActions::CreationTime(process);
		if (!created) { CloseHandle(process); return; }
	}
	struct ProcessHandle
	{
		HANDLE value;
		~ProcessHandle() { if (value) CloseHandle(value); }
	} identity{process};
	const auto fixed = fromBadge ? page1->GetFixedRuntimeRoute(pid, created) : nullptr;
	const auto stillCurrent = [&]() {
		DWORD ownerPid = 0;
		::GetWindowThreadProcessId(target, &ownerPid);
		return !fromBadge || (ownerPid == pid && ::IsWindow(badge) &&
			WaitForSingleObject(process, 0) == WAIT_TIMEOUT && page1->GetFixedRuntimeRoute(pid, created) == fixed);
	};
	const HWND menuOwner = fromBadge ? badge : m_hWnd;
	const CString badgeTitle = Localization::Get(L"badge.menu_title");
	const auto badgeError = [&]() {
		::MessageBoxW(menuOwner, Localization::Get(L"badge.menu_failed"), badgeTitle, MB_OK | MB_ICONWARNING);
	};
	CMenu menu;
	if (!menu.CreatePopupMenu())
		return;

	if (!fromBadge)
	{
		menu.AppendMenu(MF_STRING, TASKBAR_MENU_OPEN, Localization::Get(_T("tray.open")));
		menu.AppendMenu(MF_SEPARATOR);
	}
	std::vector<CString> profiles;
	const BOOL running = fixed ? !fixed->stopped : m_MainTab.IsProxyRunning();
	const CString activeProfile = fixed ? AppProxyBinding::ProfileName(fixed->target.profileId) :
		running ? m_MainTab.GetRunningProfileName() : page1->GetSelectedProfileName();

	if (running && !fromBadge)
	{
		CString reason;
		const auto health = page1->GetRunningChainHealth(&reason);
		const CString runningText = health == CPage1::ChainHealth::Ready ?
			Localization::Format(L"tray.running_profile", (LPCTSTR)activeProfile) :
			Localization::Get(health == CPage1::ChainHealth::Unavailable ? L"profile.chain_unavailable" :
				L"profile.chain_recovering") + L" · " + (reason.IsEmpty() ? activeProfile : reason);
		menu.AppendMenu(MF_STRING | MF_DISABLED | MF_GRAYED, 0, EscapeMenuText(runningText));
		if (health == CPage1::ChainHealth::Unavailable)
		{
			menu.AppendMenu(MF_STRING, TASKBAR_MENU_CHAIN_REPLACE, Localization::Get(L"profile.chain_replace_hop"));
			menu.AppendMenu(MF_STRING, TASKBAR_MENU_CHAIN_RETRY, Localization::Get(L"profile.chain_retry"));
		}
	}

	struct TrayProfileAction
	{
		CString profileName;
		CString nodeName;
		bool selected = false;
	};
	std::vector<TrayProfileAction> trayActions;
	std::vector<std::unique_ptr<CMenu>> subMenus;

	CMenu profileMenu;
	if (profileMenu.CreatePopupMenu())
	{
		if (page1)
			page1->GetSavedProfileNames(profiles);

		if (profiles.empty())
		{
			profileMenu.AppendMenu(MF_STRING | MF_DISABLED | MF_GRAYED, 0,
				Localization::Get(_T("tray.no_profiles")));
		}
		else
		{
			std::vector<CPage1::CustomProfileEntry> customProfiles;
			if (page1)
				page1->GetCustomProfiles(customProfiles);

			for (size_t index = 0; index < profiles.size(); ++index)
			{
				const CString& profileName = profiles[index];
				CString chainGroup;
				if (page1 && page1->GetProfileChainGroup(profileName, chainGroup))
					continue;
				const bool isActiveProfile = !activeProfile.IsEmpty() && profileName.CompareNoCase(activeProfile) == 0;
				bool isDirect = false, isSub = false, isCustom = false;
				CString typeTag;
				if (page1 && page1->ClassifyProfile(profileName, isDirect, isSub, isCustom, typeTag))
				{
					if (isCustom)
						continue; // Placed under the Custom group submenu below.
				}

				std::vector<Vmess::SubscriptionNode> subNodes;
				CString selectedNode;
				if (page1 && page1->GetSubscriptionNodesForProfile(profileName, subNodes, selectedNode))
				{
					std::unique_ptr<CMenu> subMenu(new CMenu());
					if (subMenu->CreatePopupMenu())
					{
						if (fixed && isActiveProfile) selectedNode = fixed->target.node;
						if (subNodes.empty())
						{
							subMenu->AppendMenu(MF_STRING | MF_DISABLED | MF_GRAYED, 0,
								Localization::Get(_T("sub.no_nodes")));
						}
						else
						{
							for (size_t n = 0; n < subNodes.size(); ++n)
							{
								const CString nodeName = VmessUi::FromUtf8(subNodes[n].name);
								CString nodeType = VmessUi::FromUtf8(subNodes[n].type);
								nodeType.MakeUpper();
								const CString label = nodeType.IsEmpty() ? nodeName : (nodeName + L" \x00b7 " + nodeType);
								UINT flags = MF_STRING;
								if (isActiveProfile && !selectedNode.IsEmpty() && nodeName == selectedNode)
									flags |= MF_CHECKED;
								const UINT cmdId = TASKBAR_MENU_PROFILE_FIRST + static_cast<UINT>(trayActions.size());
								TrayProfileAction action;
								action.profileName = profileName;
								action.nodeName = nodeName;
								action.selected = (flags & MF_CHECKED) != 0;
								trayActions.push_back(action);
								subMenu->AppendMenu(flags, cmdId, EscapeMenuText(label));
							}
						}
						UINT popFlags = MF_POPUP;
						if (isActiveProfile)
							popFlags |= MF_CHECKED;
						profileMenu.AppendMenu(popFlags,
							reinterpret_cast<UINT_PTR>(subMenu->GetSafeHmenu()),
							EscapeMenuText(profileName));
						subMenus.push_back(std::move(subMenu));
						continue;
					}
				}

				UINT flags = MF_STRING;
				if (isActiveProfile)
					flags |= MF_CHECKED;
				const UINT cmdId = TASKBAR_MENU_PROFILE_FIRST + static_cast<UINT>(trayActions.size());
				TrayProfileAction action;
				action.profileName = profileName;
				action.selected = isActiveProfile;
				trayActions.push_back(action);
				profileMenu.AppendMenu(flags, cmdId, EscapeMenuText(profileName));
			}

			if (!customProfiles.empty() && page1)
			{
				std::unique_ptr<CMenu> customMenu(new CMenu());
				if (customMenu->CreatePopupMenu())
				{
					bool activeIsCustom = false;
					for (size_t c = 0; c < customProfiles.size(); ++c)
					{
						const CString& customName = customProfiles[c].name;
						const bool isActiveCustom = !activeProfile.IsEmpty() && customName.CompareNoCase(activeProfile) == 0;
						if (isActiveCustom)
							activeIsCustom = true;
						UINT flags = MF_STRING;
						if (isActiveCustom)
							flags |= MF_CHECKED;
						const UINT cmdId = TASKBAR_MENU_PROFILE_FIRST + static_cast<UINT>(trayActions.size());
						TrayProfileAction action;
						action.profileName = customName;
						action.selected = isActiveCustom;
						trayActions.push_back(action);
						customMenu->AppendMenu(flags, cmdId, EscapeMenuText(customName));
					}
					UINT popFlags = MF_POPUP;
					if (activeIsCustom)
						popFlags |= MF_CHECKED;
					profileMenu.AppendMenu(popFlags,
						reinterpret_cast<UINT_PTR>(customMenu->GetSafeHmenu()),
						EscapeMenuText(page1->GetCustomGroupName()));
					subMenus.push_back(std::move(customMenu));
				}
			}
			if (page1)
			{
				std::vector<ChainProfileGroup> groups;
				page1->GetChainGroups(groups);
				for (const auto& group : groups)
				{
					std::vector<CString> members;
					page1->GetChainGroupMembers(group.id, members);
					if (group.id.IsEmpty() && members.empty()) continue;
					auto submenu = std::unique_ptr<CMenu>(new CMenu());
					if (!submenu->CreatePopupMenu()) continue;
					bool activeGroup = false;
					for (const auto& profile : members)
					{
						const bool active = (running || fixed) && profile.CompareNoCase(activeProfile) == 0;
						activeGroup = activeGroup || active;
						const UINT id = TASKBAR_MENU_PROFILE_FIRST + static_cast<UINT>(trayActions.size());
						TrayProfileAction action;
						action.profileName = profile;
						action.selected = active;
						trayActions.push_back(action);
						submenu->AppendMenu(MF_STRING | (active ? MF_CHECKED : 0), id, EscapeMenuText(profile));
					}
					if (members.empty())
						submenu->AppendMenu(MF_STRING | MF_GRAYED, 0, Localization::Get(L"profile.chain_empty_group"));
					profileMenu.AppendMenu(MF_POPUP | (activeGroup ? MF_CHECKED : 0),
						reinterpret_cast<UINT_PTR>(submenu->GetSafeHmenu()), EscapeMenuText(group.name));
					subMenus.push_back(std::move(submenu));
				}
			}
		}

		menu.AppendMenu(MF_POPUP,
			reinterpret_cast<UINT_PTR>(profileMenu.Detach()),
			Localization::Get(fromBadge ? L"badge.menu_change" : L"tray.proxy_menu"));
	}

	if (running || fromBadge)
	{
		menu.AppendMenu(MF_STRING | (running ? 0 : MF_GRAYED), TASKBAR_MENU_STOP_PROXY,
			Localization::Get(fromBadge ? L"badge.menu_stop" : L"action.stop_proxy"));
	}
	if (!fromBadge)
	{
		menu.AppendMenu(MF_SEPARATOR);
		menu.AppendMenu(MF_STRING, TASKBAR_MENU_EXIT, Localization::Get(_T("tray.exit")));
	}

	POINT cursor = {};
	if (anchor) cursor = *anchor;
	else GetCursorPos(&cursor);
	::SetForegroundWindow(menuOwner);
	const UINT command = TrackPopupMenu(menu.GetSafeHmenu(),
		TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
		cursor.x, cursor.y, 0, menuOwner, NULL);
	::PostMessageW(menuOwner, WM_NULL, 0, 0);
	if (!command || !stillCurrent()) return;

	if (command == TASKBAR_MENU_OPEN)
	{
		ShowAndActivate();
	}
	else if (command == TASKBAR_MENU_STOP_PROXY)
	{
		if (fromBadge)
		{
			const CString message = Localization::Get(fixed ? L"badge.confirm_stop_fixed" : L"badge.confirm_stop_unified");
			if (::MessageBoxW(menuOwner, message, badgeTitle, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES ||
				!stillCurrent()) return;
		}
		if (fixed)
		{
			if (!page1->ChangeBadgeFixedRoute(pid, created, nullptr)) badgeError();
		}
		else if (!page1->StopProxy())
		{
			if (fromBadge) badgeError();
			else ShowAndActivate();
		}
	}
	else if (command == TASKBAR_MENU_CHAIN_REPLACE || command == TASKBAR_MENU_CHAIN_RETRY)
	{
		ShowAndActivate();
		if (command == TASKBAR_MENU_CHAIN_REPLACE) page1->ReplaceUnavailableChainHop();
		else page1->RetryRunningChain();
	}
	else if (command == TASKBAR_MENU_EXIT)
	{
		if (page1 && page1->HasUnsavedProfileChanges())
			ShowAndActivate();
		PostMessage(WM_CLOSE);
	}
	else if (command >= TASKBAR_MENU_PROFILE_FIRST &&
		command < TASKBAR_MENU_PROFILE_FIRST + trayActions.size())
	{
		const TrayProfileAction& action = trayActions[command - TASKBAR_MENU_PROFILE_FIRST];
		if (fixed)
		{
			if (action.selected && !fixed->stopped) return;
			LaunchProxyTarget next;
			if (!AppProxyBinding::MakeTarget(action.profileName, action.nodeName, next) ||
				!page1->ChangeBadgeFixedRoute(pid, created, &next)) badgeError();
			return;
		}
		if (fromBadge && !action.selected)
		{
			CString otherApps;
			if (!GetOtherUnifiedApps(pid, created, otherApps)) { badgeError(); return; }
			if (!otherApps.IsEmpty())
			{
				const CString message = Localization::Format(L"badge.confirm_change_unified", (LPCTSTR)otherApps);
				if (::MessageBoxW(menuOwner, message, badgeTitle, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES ||
					!stillCurrent()) return;
			}
		}
		BOOL switched;
		if (!action.nodeName.IsEmpty())
		{
			switched = page1->SwitchSubscriptionNode(action.profileName, action.nodeName, TRUE);
			if (!switched)
			{
				if (fromBadge) badgeError();
				else ShowAndActivate();
			}
		}
		else
		{
			switched = StartProxyFromTaskbarProfile(action.profileName);
		}
		if (fromBadge && running && !action.selected && switched) page1->DisconnectUnifiedProcesses();
	}
}

BOOL CProxyLaneDlg::StartProxyFromTaskbarProfile(LPCTSTR profileName)
{
	CPage1* page1 = m_MainTab.GetPage1();
	if (!page1)
		return FALSE;

	if (page1->HasUnsavedProfileChanges())
	{
		ShowAndActivate();
		if (!page1->ConfirmDiscardUnsavedChanges())
			return FALSE;
	}

	const BOOL switched = page1->SwitchToSavedProfile(profileName, TRUE, TRUE);
	if (!switched)
		ShowAndActivate();
	return switched;
}

void CProxyLaneDlg::ShowAndActivate()
{
	m_stayInTray = FALSE;
	// Background launch notices queued before the user opened the window are
	// no longer useful as system popups. Browser warnings retain their own flow.
	m_pendingLaunchNotices.clear();
	ShowWindow(IsIconic() ? SW_RESTORE : SW_SHOW);

	// Raise the window without leaving it permanently topmost.
	const UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW;
	SetWindowPos(&wndTopMost, 0, 0, 0, 0, flags);
	SetWindowPos(&wndNoTopMost, 0, 0, 0, 0, flags);

	BringWindowToTop();
	SetForegroundWindow();
	SetActiveWindow();
}

void CProxyLaneDlg::OnWindowPosChanging(WINDOWPOS* position)
{
	CModernDialog::OnWindowPosChanging(position);
	// MFC's modal loop can show an initially hidden dialog again on its first
	// idle cycle. Stay hidden until an explicit tray/notification Open action.
	if (m_stayInTray && (position->flags & SWP_SHOWWINDOW))
	{
		position->flags &= ~SWP_SHOWWINDOW;
		position->flags |= SWP_NOACTIVATE;
	}
}

bool CProxyLaneDlg::ConfirmTunConflict(const CString& adapter, bool paused)
{
	if (paused) ShowAndActivate();
	const CString title = Localization::Get(L"tun.title");
	const CString message = Localization::Format(paused ? L"tun.paused" : L"tun.start_warning", static_cast<LPCTSTR>(adapter));
	const CString accept = Localization::Get(paused ? L"tun.restart" : L"tun.continue");
	const CString decline = Localization::Get(paused ? L"tun.keep_stopped" : L"tun.cancel");
	using TaskDialogFn = HRESULT (WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);
	HMODULE module = GetModuleHandleW(L"comctl32.dll");
	const auto dialog = module ? reinterpret_cast<TaskDialogFn>(GetProcAddress(module, "TaskDialogIndirect")) : nullptr;
	if (dialog)
	{
		const TASKDIALOG_BUTTON buttons[] = {{IDNO, decline}, {IDYES, accept}};
		TASKDIALOGCONFIG config = {sizeof(config)};
		config.hwndParent = m_hWnd;
		config.pszWindowTitle = title;
		config.pszContent = message;
		config.pszMainIcon = TD_WARNING_ICON;
		config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
		config.cButtons = _countof(buttons);
		config.pButtons = buttons;
		config.nDefaultButton = IDNO;
		int answer = IDNO;
		if (SUCCEEDED(dialog(&config, &answer, nullptr, nullptr))) return answer == IDYES;
	}
	return MessageBox(message, title, MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES;
}

void CProxyLaneDlg::ShowTunWarning(const CString& adapter)
{
	if (m_tunAdapter != adapter) m_tunIgnored = false;
	m_tunAdapter = adapter;
	const bool visible = !adapter.IsEmpty() && !m_tunIgnored;
	if (!m_tunWarning.GetSafeHwnd()) return;
	if (visible)
		m_tunWarning.SetStatus(Localization::Format(L"tun.banner", static_cast<LPCTSTR>(adapter)),
			CStatusLabel::TONE_WARNING);
	m_tunWarning.ShowWindow(visible ? SW_SHOWNA : SW_HIDE);
	m_tunStop.ShowWindow(visible ? SW_SHOWNA : SW_HIDE);
	m_tunIgnore.ShowWindow(visible ? SW_SHOWNA : SW_HIDE);
	LayoutMainContent();
}

void CProxyLaneDlg::OnTunStop()
{
	m_MainTab.GetPage1()->StopProxy();
}

void CProxyLaneDlg::OnTunIgnore()
{
	m_tunIgnored = true;
	ShowTunWarning(m_tunAdapter);
}

void CProxyLaneDlg::LayoutMainContent()
{
	if (!m_MainTab.GetSafeHwnd()) return;
	CRect rc;
	GetClientRect(rc);
	if (m_tunWarning.GetSafeHwnd() && (m_tunWarning.GetStyle() & WS_VISIBLE))
	{
		const int gap = UiTheme::ScaleForWindow(m_hWnd, 8);
		const int height = UiTheme::ScaleForWindow(m_hWnd, 28);
		const int stopWidth = UiTheme::ScaleForWindow(m_hWnd, 105);
		const int ignoreWidth = UiTheme::ScaleForWindow(m_hWnd, 70);
		m_tunIgnore.MoveWindow(rc.right - ignoreWidth - gap, gap, ignoreWidth, height);
		m_tunStop.MoveWindow(rc.right - stopWidth - ignoreWidth - 2 * gap, gap, stopWidth, height);
		m_tunWarning.MoveWindow(gap, gap, max(0, rc.Width() - stopWidth - ignoreWidth - 4 * gap), height);
		rc.top += height + 2 * gap;
	}
	m_MainTab.MoveWindow(rc);
}

void CProxyLaneDlg::OnSize(UINT nType, int cx, int cy)
{
	CModernDialog::OnSize(nType, cx, cy);
	LayoutMainContent();
	PositionAdminDropOverlay();
	PositionNormalDropBanner();
}

void CProxyLaneDlg::OnGetMinMaxInfo(MINMAXINFO* minMaxInfo)
{
	CModernDialog::OnGetMinMaxInfo(minMaxInfo);
	// English navigation is 34 logical pixels wider; keep the settings column visible.
	const int minimumWidth = Localization::CurrentLanguage().CompareNoCase(_T("en-US")) == 0 ? 674 : 640;
	minMaxInfo->ptMinTrackSize.x = UiTheme::ScaleForWindow(m_hWnd, minimumWidth);
	minMaxInfo->ptMinTrackSize.y = UiTheme::ScaleForWindow(m_hWnd, 488);
}

BOOL CProxyLaneDlg::RegisterFileDropTarget(CWnd* window)
{
	if (!window || !window->GetSafeHwnd())
		return FALSE;

	CProxyLaneFileDropTarget* target = new CProxyLaneFileDropTarget(this);
	if (!target->Register(window))
	{
		delete target;
		return FALSE;
	}
	m_fileDropTargets.push_back(target);
	return TRUE;
}

void CProxyLaneDlg::BeginFileDrag()
{
	++m_fileDragGeneration;
	if (!m_adminDropOverlay && !m_normalDropBanner)
		return;
	if (!m_MainTab.IsProxyRunning())
	{
		if (m_adminDropOverlay && m_adminDropOverlay->IsWindowVisible())
			m_adminDropOverlay->ShowWindow(SW_HIDE);
		if (m_normalDropBanner && m_normalDropBanner->IsWindowVisible())
			m_normalDropBanner->ShowWindow(SW_HIDE);
		return;
	}

	if (m_adminDropOverlay && !m_adminDropOverlay->IsWindowVisible())
	{
		PositionAdminDropOverlay();
		m_adminDropOverlay->SetHot(FALSE);
		m_adminDropOverlay->ShowWindow(SW_SHOWNOACTIVATE);
		m_adminDropOverlay->SetWindowPos(
			&wndTop, 0, 0, 0, 0,
			SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
	}
	if (m_normalDropBanner && !m_normalDropBanner->IsWindowVisible())
	{
		PositionNormalDropBanner();
		m_normalDropBanner->ShowWindow(SW_SHOWNOACTIVATE);
		m_normalDropBanner->SetWindowPos(
			&wndTop, 0, 0, 0, 0,
			SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
	}
}

void CProxyLaneDlg::ScheduleFileDragLeave()
{
	const UINT generation = ++m_fileDragGeneration;
	PostMessage(WM_DEFERRED_FILE_DRAG_LEAVE, generation, 0);
}

void CProxyLaneDlg::EndFileDrag()
{
	++m_fileDragGeneration;
	if (m_adminDropOverlay && m_adminDropOverlay->GetSafeHwnd())
	{
		m_adminDropOverlay->SetHot(FALSE);
		m_adminDropOverlay->ShowWindow(SW_HIDE);
	}
	if (m_normalDropBanner && m_normalDropBanner->GetSafeHwnd())
		m_normalDropBanner->ShowWindow(SW_HIDE);
}

LRESULT CProxyLaneDlg::OnDeferredFileDragLeave(WPARAM wParam, LPARAM)
{
	if (static_cast<UINT>(wParam) == m_fileDragGeneration)
		EndFileDrag();
	return 0;
}

void CProxyLaneDlg::PositionAdminDropOverlay()
{
	if (!m_adminDropOverlay || !m_adminDropOverlay->GetSafeHwnd())
		return;

	CRect clientRect;
	GetClientRect(&clientRect);
	const int width = min(
		UiTheme::ScaleForWindow(m_hWnd, 300),
		max(0, clientRect.Width() - UiTheme::ScaleForWindow(m_hWnd, 32)));
	const int height = UiTheme::ScaleForWindow(m_hWnd, 76);
	const int margin = UiTheme::ScaleForWindow(m_hWnd, 16);
	m_adminDropOverlay->SetWindowPos(
		&wndTop,
		max(margin, clientRect.right - width - margin),
		max(margin, clientRect.bottom - height - margin),
		width,
		height,
		SWP_NOACTIVATE);
}

void CProxyLaneDlg::PositionNormalDropBanner()
{
	if (!m_normalDropBanner || !m_normalDropBanner->GetSafeHwnd())
		return;

	CRect clientRect;
	GetClientRect(&clientRect);
	const int horizontalMargin = UiTheme::ScaleForWindow(m_hWnd, 16);
	const int width = min(
		UiTheme::ScaleForWindow(m_hWnd, 420),
		max(0, clientRect.Width() - horizontalMargin * 2));
	const int height = UiTheme::ScaleForWindow(m_hWnd, 44);
	m_normalDropBanner->SetWindowPos(
		&wndTop,
		clientRect.left + (clientRect.Width() - width) / 2,
		clientRect.top + UiTheme::ScaleForWindow(m_hWnd, 16),
		width,
		height,
		SWP_NOACTIVATE);
}

BOOL CProxyLaneDlg::IsPointInAdminDropOverlay(CPoint clientPoint) const
{
	if (!m_adminDropOverlay || !m_adminDropOverlay->GetSafeHwnd() ||
		!m_adminDropOverlay->IsWindowVisible() || !m_MainTab.IsProxyRunning())
	{
		return FALSE;
	}

	CRect overlayRect;
	m_adminDropOverlay->GetWindowRect(&overlayRect);
	CPoint screenPoint(clientPoint);
	ClientToScreen(&screenPoint);
	return overlayRect.PtInRect(screenPoint);
}

BOOL CProxyLaneDlg::HandleDroppedFiles(
	HDROP dropInfo,
	AppLaunchElevationMode elevationMode)
{
	CPage1* page1 = m_MainTab.GetPage1();
	CPage3* page3 = m_MainTab.GetPage3();
	if (!page1 || !page3 || !page1->IsProxyRunning())
	{
		m_MainTab.ShowTransientStatus(
			Localization::Get(_T("dialog.unsaved_drop")),
			CStatusLabel::TONE_INFO);
		return TRUE;
	}
	CString gateReason;
	if (page1->IsVmessCoreBlockingLaunch(&gateReason))
	{
		m_MainTab.ShowTransientStatus(gateReason, CStatusLabel::TONE_WARNING);
		return TRUE;
	}

	const UINT fileCount = DragQueryFile(dropInfo, 0xFFFFFFFF, NULL, 0);
	for (UINT index = 0; index < fileCount; ++index)
	{
		const UINT pathLength = DragQueryFile(dropInfo, index, NULL, 0);
		if (pathLength == 0)
			continue;

		std::vector<TCHAR> pathBuffer(pathLength + 1, _T('\0'));
		if (!DragQueryFile(dropInfo, index, &pathBuffer[0], pathLength + 1))
			continue;

		InstalledApplications::Application app;
		app.path = &pathBuffer[0];
		const int slash = max(app.path.ReverseFind(_T('\\')), app.path.ReverseFind(_T('/')));
		app.name = slash >= 0 ? app.path.Mid(slash + 1) : app.path;
		LaunchDroppedApplication(app, elevationMode);
	}
	return fileCount > 0;
}

BOOL CProxyLaneDlg::HandleDroppedShellItems(HGLOBAL data, AppLaunchElevationMode elevationMode)
{
	std::vector<InstalledApplications::Application> applications;
	if (!InstalledApplications::ResolveShellDrop(data, applications))
	{
		MessageBox(Localization::Get(_T("dialog.drop_invalid")),
			Localization::Get(_T("dialog.drop_failed_title")), MB_OK | MB_ICONERROR);
		return TRUE;
	}
	for (size_t index = 0; index < applications.size(); ++index)
		LaunchDroppedApplication(applications[index], elevationMode);
	return !applications.empty();
}

void CProxyLaneDlg::LaunchDroppedApplication(const InstalledApplications::Application& app,
	AppLaunchElevationMode elevationMode)
{
	CPage1* page1 = m_MainTab.GetPage1();
	CPage3* page3 = m_MainTab.GetPage3();
	if (!page1 || !page3) return;
	const AppLaunchResult result = page3->LaunchInteractiveApplication(app, elevationMode);
	if (!page1->IsProxyRunning() && result == APP_LAUNCH_CREATE_PROCESS_FAILED)
	{
		m_MainTab.ShowTransientStatus(Localization::Get(_T("dialog.unsaved_drop")), CStatusLabel::TONE_INFO);
		return;
	}
	if (result == APP_LAUNCH_POLICY_BLOCKED)
	{
		page3->ShowApplicationLaunchResult(app.name, result);
		return;
	}
	if (result == APP_LAUNCH_CANCELLED || result == APP_LAUNCH_FORWARDED) return;
	if (result == APP_LAUNCH_SUCCESS)
	{
		m_MainTab.ShowTransientStatus(Localization::Format(
			!app.IsPackaged() && elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN ?
			_T("dialog.started_proxy_admin") : _T("dialog.started_proxy"),
			static_cast<LPCTSTR>(app.name)), CStatusLabel::TONE_SUCCESS);
		return;
	}
	CString message;
	if (result == APP_LAUNCH_INVALID_TARGET)
		message = Localization::Get(_T("dialog.drop_invalid"));
	else if (result == APP_LAUNCH_SHORTCUT_INVALID)
		message = Localization::Get(L"shortcut.recursive");
	else if (result == APP_LAUNCH_UAC_CANCELLED)
		message = Localization::Get(_T("dialog.drop_uac_cancelled"));
	else if (result == APP_LAUNCH_INJECTION_FAILED)
		message = page3->InjectionFailureMessage();
	else if (result == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
		message = Localization::Get(_T("apps.packaged_injection_failed"));
	else if (result == APP_LAUNCH_ELEVATED_HELPER_FAILED)
		message = Localization::Get(_T("dialog.drop_elevated_failed"));
	else
		message = Localization::Get(_T("dialog.drop_launch_failed"));
	MessageBox(message, Localization::Get(_T("dialog.drop_failed_title")), MB_OK | MB_ICONERROR);
}


void CProxyLaneDlg::OnDropFiles(HDROP dropInfo)
{
	EndFileDrag();
	HandleDroppedFiles(dropInfo, APP_LAUNCH_ELEVATION_AUTO);
	DragFinish(dropInfo);
}
