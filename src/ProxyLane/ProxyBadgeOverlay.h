#pragma once

#include <afxwin.h>
#include <functional>
#include <map>
#include <memory>

class CProxyBadgeOverlay : public CWnd
{
public:
    enum BadgeTone
    {
        TONE_ACTIVE = 0,   // Green: proxy active and ready
        TONE_WARNING,      // Amber: VMess core starting / restarting or transient proxy issue
        TONE_ERROR,        // Red: VMess core failed / proxy unreachable
        TONE_STOPPED       // Gray: proxy stopped (window was launched via proxy)
    };

    struct BadgeState
    {
        bool active = false;
        bool canPin = false;
        BadgeTone tone = TONE_ACTIVE;
        CString text;
        CString detailText;
    };

    using PidCheckCallback = std::function<bool(DWORD pid)>;
    using StateQueryCallback = std::function<BadgeState()>;
    using ActivateMainCallback = std::function<void()>;

    CProxyBadgeOverlay();
    virtual ~CProxyBadgeOverlay();

    BOOL Initialize(
        PidCheckCallback pidCheck,
        StateQueryCallback stateQuery,
        bool enabled,
        ActivateMainCallback activateMain = nullptr);
    void Shutdown();

    void SetEnabled(bool enabled);
    bool IsEnabled() const { return m_enabled; }
    void RefreshNow();

protected:
    afx_msg void OnTimer(UINT_PTR timerId);
    afx_msg void OnDestroy();
    afx_msg LRESULT OnDeferredRefresh(WPARAM, LPARAM);
    DECLARE_MESSAGE_MAP()

private:
    enum
    {
        WM_BADGE_REFRESH = WM_APP + 340,
        kGuardTimerId = 0x710,
        kHoverTimerId = 0x711
    };

    struct BadgeEntry
    {
        HWND badgeHwnd = NULL;
        CString renderedText;
        BadgeTone renderedTone = TONE_ACTIVE;
        int renderedDpi = 0;
        CSize badgeSize = CSize(0, 0);
        CRect lastRect = CRect(0, 0, 0, 0);
        HWND lastInsertAfter = NULL;
        bool visible = false;
    };

    void InstallHooks();
    void UninstallHooks();
    void ClearAllBadges();
    void DestroyBadgeEntry(BadgeEntry& entry);
    void SyncAllTargetWindows();
    void UpdateHoverTooltip();
    void TogglePinnedTooltip(HWND badge);
    void HideHoverTooltip();
    void DestroyHoverTooltip();
    HWND CreateBadgeWindow();
    HWND CreateTooltipWindow();
    void RenderBadge(HWND badgeHwnd, const CString& text, BadgeTone tone, int dpi, CSize& outSize);
    void RenderTooltip(HWND tipHwnd, const CString& detailText, BadgeTone tone, int dpi, CSize& outSize);
    static bool GetVisualWindowBounds(HWND hwnd, RECT& outRect);
    static bool IsWindowCloaked(HWND hwnd);
    static bool IsEligibleTopLevelWindow(HWND hwnd);
    static void CALLBACK WinEventProc(
        HWINEVENTHOOK hook,
        DWORD event,
        HWND hwnd,
        LONG idObject,
        LONG idChild,
        DWORD eventThread,
        DWORD eventTime);

    static CProxyBadgeOverlay* s_instance;
    static LRESULT CALLBACK BadgeWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

    PidCheckCallback m_pidCheck;
    StateQueryCallback m_stateQuery;
    ActivateMainCallback m_activateMain;
    bool m_enabled = true;
    bool m_hooksInstalled = false;
    bool m_refreshPosted = false;
    CString m_badgeClassName;
    CString m_pillClassName;

    HWINEVENTHOOK m_hookForeground = NULL;
    HWINEVENTHOOK m_hookLocation = NULL;
    HWINEVENTHOOK m_hookMinimize = NULL;
    HWINEVENTHOOK m_hookLifecycle = NULL;

    std::map<HWND, std::unique_ptr<BadgeEntry>> m_badges;

    CString m_lastDetailText;
    BadgeTone m_lastTone = TONE_ACTIVE;
    HWND m_tooltipHwnd = NULL;
    HWND m_hoveredTarget = NULL;
    HWND m_pinnedTarget = NULL;
    HWND m_suppressedHoverTarget = NULL;
    bool m_canPin = false;
    CString m_tooltipRenderedText;
    BadgeTone m_tooltipRenderedTone = TONE_ACTIVE;
    int m_tooltipRenderedDpi = 0;
    CSize m_tooltipSize = CSize(0, 0);
    CRect m_tooltipLastRect = CRect(0, 0, 0, 0);
    bool m_tooltipVisible = false;
};
