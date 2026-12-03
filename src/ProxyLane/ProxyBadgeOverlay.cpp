#include "stdafx.h"
#include "ProxyBadgeOverlay.h"
#include "ProxyBadgeGeometry.h"
#include "ModernUI.h"

#include <gdiplus.h>
#include <set>
#include <vector>

#pragma comment(lib, "gdiplus.lib")

CProxyBadgeOverlay* CProxyBadgeOverlay::s_instance = NULL;

namespace
{

#ifndef DWMWA_EXTENDED_FRAME_BOUNDS
#define DWMWA_EXTENDED_FRAME_BOUNDS 9
#endif
#ifndef DWMWA_CLOAKED
#define DWMWA_CLOAKED 14
#endif

typedef HRESULT (WINAPI* PFN_DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);

PFN_DwmGetWindowAttribute ResolveDwmGetWindowAttribute()
{
    static bool resolved = false;
    static PFN_DwmGetWindowAttribute fn = NULL;
    if (!resolved)
    {
        resolved = true;
        HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
        if (dwm)
            fn = reinterpret_cast<PFN_DwmGetWindowAttribute>(
                GetProcAddress(dwm, "DwmGetWindowAttribute"));
    }
    return fn;
}

void AddRoundedRectPath(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r)
{
    const float d = r * 2.0f;
    path.AddArc(x, y, d, d, 180.0f, 90.0f);
    path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

int MonitorDpiForWindow(HWND hwnd)
{
    return UiTheme::WindowDpi(hwnd);
}

struct EnumContext
{
    DWORD selfPid = 0;
    const CProxyBadgeOverlay::PidCheckCallback* pidCheck = NULL;
    std::vector<HWND> targets;
};

BOOL CALLBACK EnumVisibleProxiedWindows(HWND hwnd, LPARAM lParam)
{
    EnumContext* ctx = reinterpret_cast<EnumContext*>(lParam);
    if (!ctx || !ctx->pidCheck)
        return FALSE;

    if (!::IsWindowVisible(hwnd) || ::IsIconic(hwnd))
        return TRUE;

    DWORD pid = 0;
    ::GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == ctx->selfPid)
        return TRUE;

    // Skip owned popups/bubbles/tooltips (e.g. browser restore-pages bubble) and captionless tool windows.
    if (::GetWindow(hwnd, GW_OWNER) != NULL)
        return TRUE;
    const LONG_PTR exStyle = ::GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    const LONG_PTR style = ::GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((exStyle & WS_EX_TOOLWINDOW) && !(style & WS_CAPTION))
        return TRUE;
    if (exStyle & WS_EX_NOACTIVATE)
        return TRUE;

    if ((*ctx->pidCheck)(pid))
        ctx->targets.push_back(hwnd);

    return TRUE;
}

} // namespace

BEGIN_MESSAGE_MAP(CProxyBadgeOverlay, CWnd)
    ON_WM_TIMER()
    ON_WM_DESTROY()
    ON_MESSAGE(WM_BADGE_REFRESH, &CProxyBadgeOverlay::OnDeferredRefresh)
END_MESSAGE_MAP()

CProxyBadgeOverlay::CProxyBadgeOverlay()
{
}

CProxyBadgeOverlay::~CProxyBadgeOverlay()
{
    Shutdown();
}

BOOL CProxyBadgeOverlay::Initialize(
    PidCheckCallback pidCheck,
    StateQueryCallback stateQuery,
    bool enabled,
    ActivateMainCallback activateMain,
    ContextMenuCallback contextMenu)
{
    m_pidCheck = std::move(pidCheck);
    m_stateQuery = std::move(stateQuery);
    m_activateMain = std::move(activateMain);
    m_contextMenu = std::move(contextMenu);
    m_enabled = enabled;

    if (m_badgeClassName.IsEmpty())
        m_badgeClassName = AfxRegisterWndClass(0, ::LoadCursor(NULL, IDC_ARROW), NULL, NULL);

    if (m_pillClassName.IsEmpty())
    {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.style = CS_DBLCLKS;
        wc.lpfnWndProc = &CProxyBadgeOverlay::BadgeWndProc;
        wc.hInstance = AfxGetInstanceHandle();
        wc.hCursor = ::LoadCursor(NULL, IDC_HAND);
        wc.lpszClassName = L"ProxyLaneBadgePillWnd";
        if (::RegisterClassExW(&wc) || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS)
            m_pillClassName = L"ProxyLaneBadgePillWnd";
        else
            m_pillClassName = m_badgeClassName;
    }

    if (!GetSafeHwnd())
    {
        // Hidden coordinator window for timers and coalesced WinEvent refresh messages.
        if (!CreateEx(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, m_badgeClassName,
                _T("ProxyLaneBadgeHost"), WS_POPUP, CRect(0, 0, 1, 1), NULL, 0))
        {
            return FALSE;
        }
    }

    s_instance = this;
    if (m_enabled)
    {
        InstallHooks();
        RefreshNow();
    }
    return TRUE;
}

void CProxyBadgeOverlay::Shutdown()
{
    UninstallHooks();
    ClearAllBadges();
    DestroyHoverTooltip();
    if (s_instance == this)
        s_instance = NULL;
    if (GetSafeHwnd())
    {
        KillTimer(kGuardTimerId);
        KillTimer(kHoverTimerId);
        DestroyWindow();
    }
}

void CProxyBadgeOverlay::SetEnabled(bool enabled)
{
    if (m_enabled == enabled)
        return;
    m_enabled = enabled;
    if (!m_enabled)
    {
        UninstallHooks();
        ClearAllBadges();
        HideHoverTooltip();
        if (GetSafeHwnd())
        {
            KillTimer(kGuardTimerId);
            KillTimer(kHoverTimerId);
        }
    }
    else
    {
        InstallHooks();
        RefreshNow();
    }
}

void CProxyBadgeOverlay::RefreshNow()
{
    if (!GetSafeHwnd())
        return;
    if (!m_enabled)
    {
        ClearAllBadges();
        HideHoverTooltip();
        KillTimer(kGuardTimerId);
        KillTimer(kHoverTimerId);
        return;
    }
    SyncAllTargetWindows();
}

void CProxyBadgeOverlay::InstallHooks()
{
    if (m_hooksInstalled || !GetSafeHwnd())
        return;
    const DWORD flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
    m_hookForeground = SetWinEventHook(
        EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND,
        NULL, &CProxyBadgeOverlay::WinEventProc, 0, 0, flags);
    m_hookLocation = SetWinEventHook(
        EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE,
        NULL, &CProxyBadgeOverlay::WinEventProc, 0, 0, flags);
    m_hookMinimize = SetWinEventHook(
        EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZEEND,
        NULL, &CProxyBadgeOverlay::WinEventProc, 0, 0, flags);
    m_hookLifecycle = SetWinEventHook(
        EVENT_OBJECT_CREATE, EVENT_OBJECT_REORDER,
        NULL, &CProxyBadgeOverlay::WinEventProc, 0, 0, flags);
    m_hooksInstalled = true;
}

void CProxyBadgeOverlay::UninstallHooks()
{
    if (m_hookForeground) { UnhookWinEvent(m_hookForeground); m_hookForeground = NULL; }
    if (m_hookLocation) { UnhookWinEvent(m_hookLocation); m_hookLocation = NULL; }
    if (m_hookMinimize) { UnhookWinEvent(m_hookMinimize); m_hookMinimize = NULL; }
    if (m_hookLifecycle) { UnhookWinEvent(m_hookLifecycle); m_hookLifecycle = NULL; }
    m_hooksInstalled = false;
}

void CALLBACK CProxyBadgeOverlay::WinEventProc(
    HWINEVENTHOOK /*hook*/,
    DWORD event,
    HWND hwnd,
    LONG idObject,
    LONG idChild,
    DWORD /*eventThread*/,
    DWORD /*eventTime*/)
{
    CProxyBadgeOverlay* self = s_instance;
    if (!self || !self->m_enabled || !self->GetSafeHwnd())
        return;

    if (event == EVENT_OBJECT_LOCATIONCHANGE)
    {
        if (idObject != OBJID_WINDOW || idChild != CHILDID_SELF || !hwnd)
            return;
        if (self->m_badges.find(hwnd) == self->m_badges.end())
            return;
    }
    else if (event >= EVENT_OBJECT_CREATE && event <= EVENT_OBJECT_REORDER)
    {
        if (idObject != OBJID_WINDOW || idChild != CHILDID_SELF)
            return;
    }

    if (!self->m_refreshPosted)
    {
        self->m_refreshPosted = true;
        self->PostMessage(WM_BADGE_REFRESH, 0, 0);
    }
}

LRESULT CProxyBadgeOverlay::OnDeferredRefresh(WPARAM, LPARAM)
{
    m_refreshPosted = false;
    if (m_enabled)
        SyncAllTargetWindows();
    return 0;
}

void CProxyBadgeOverlay::OnTimer(UINT_PTR timerId)
{
    if (timerId == kGuardTimerId)
    {
        if (m_enabled)
            SyncAllTargetWindows();
        else
        {
            ClearAllBadges();
            HideHoverTooltip();
            KillTimer(kGuardTimerId);
            KillTimer(kHoverTimerId);
        }
        return;
    }
    if (timerId == kHoverTimerId)
    {
        if (m_enabled)
            UpdateHoverTooltip();
        else
        {
            HideHoverTooltip();
            KillTimer(kHoverTimerId);
        }
        return;
    }
    CWnd::OnTimer(timerId);
}

void CProxyBadgeOverlay::OnDestroy()
{
    UninstallHooks();
    ClearAllBadges();
    DestroyHoverTooltip();
    KillTimer(kGuardTimerId);
    KillTimer(kHoverTimerId);
    CWnd::OnDestroy();
}

void CProxyBadgeOverlay::DestroyBadgeEntry(BadgeEntry& entry)
{
    if (entry.badgeHwnd && ::IsWindow(entry.badgeHwnd))
        ::DestroyWindow(entry.badgeHwnd);
    entry.badgeHwnd = NULL;
    entry.visible = false;
}

void CProxyBadgeOverlay::ClearAllBadges()
{
    m_pinnedTarget = NULL;
    m_suppressedHoverTarget = NULL;
    for (auto& pair : m_badges)
    {
        if (pair.second)
            DestroyBadgeEntry(*pair.second);
    }
    m_badges.clear();
}

LRESULT CALLBACK CProxyBadgeOverlay::BadgeWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
    case WM_SETCURSOR:
        ::SetCursor(::LoadCursor(NULL, IDC_HAND));
        return TRUE;
    case WM_LBUTTONDOWN:
        if (s_instance) s_instance->TogglePinnedTooltip(hwnd);
        return 0;
    case WM_LBUTTONDBLCLK:
        if (s_instance && s_instance->m_activateMain)
            s_instance->m_activateMain();
        return 0;
    case WM_CONTEXTMENU:
        if (s_instance)
        {
            POINT position = {static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam))};
            s_instance->ShowContextMenu(hwnd, position);
        }
        return 0;
    default:
        return ::DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void CProxyBadgeOverlay::ShowContextMenu(HWND badge, POINT position)
{
    if (!m_contextMenu || m_menuOpen) return;
    for (const auto& entry : m_badges)
    {
        if (!entry.second || entry.second->badgeHwnd != badge) continue;
        const HWND target = entry.first;
        if (position.x == -1 && position.y == -1)
        {
            position.x = entry.second->lastRect.left;
            position.y = entry.second->lastRect.bottom;
        }
        m_menuOpen = true;
        HideHoverTooltip();
        m_contextMenu(badge, target, position);
        m_menuOpen = false;
        return;
    }
}

HWND CProxyBadgeOverlay::CreateBadgeWindow()
{
    // Allow double-clicks on the badge while preventing focus/activation stealing.
    const DWORD exStyle = WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
    return ::CreateWindowExW(
        exStyle,
        static_cast<LPCWSTR>(m_pillClassName),
        L"ProxyLaneBadge",
        WS_POPUP,
        0, 0, 1, 1,
        NULL, NULL, AfxGetInstanceHandle(), NULL);
}

HWND CProxyBadgeOverlay::CreateTooltipWindow()
{
    const DWORD exStyle =
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST;
    return ::CreateWindowExW(
        exStyle,
        static_cast<LPCWSTR>(m_badgeClassName),
        L"ProxyLaneBadgeTip",
        WS_POPUP,
        0, 0, 1, 1,
        NULL, NULL, AfxGetInstanceHandle(), NULL);
}

void CProxyBadgeOverlay::HideHoverTooltip()
{
    m_hoveredTarget = NULL;
    if (m_tooltipHwnd && ::IsWindow(m_tooltipHwnd) && m_tooltipVisible)
        ::ShowWindow(m_tooltipHwnd, SW_HIDE);
    m_tooltipVisible = false;
}

void CProxyBadgeOverlay::DestroyHoverTooltip()
{
    m_hoveredTarget = NULL;
    if (m_tooltipHwnd && ::IsWindow(m_tooltipHwnd))
        ::DestroyWindow(m_tooltipHwnd);
    m_tooltipHwnd = NULL;
    m_tooltipVisible = false;
    m_tooltipRenderedDpi = 0;
}

void CProxyBadgeOverlay::TogglePinnedTooltip(HWND badge)
{
    for (const auto& pair : m_badges)
        if (pair.second && pair.second->canPin && pair.second->badgeHwnd == badge)
        {
            const bool unpin = m_pinnedTarget == pair.first;
            m_pinnedTarget = unpin ? NULL : pair.first;
            m_suppressedHoverTarget = unpin ? pair.first : NULL;
            UpdateHoverTooltip();
            return;
        }
}

bool CProxyBadgeOverlay::GetVisualWindowBounds(HWND hwnd, RECT& outRect)
{
    if (!hwnd || !::IsWindow(hwnd))
        return false;
    PFN_DwmGetWindowAttribute dwmAttr = ResolveDwmGetWindowAttribute();
    if (dwmAttr && SUCCEEDED(dwmAttr(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &outRect, sizeof(outRect))))
        return true;
    return ::GetWindowRect(hwnd, &outRect) != FALSE;
}

bool CProxyBadgeOverlay::IsWindowCloaked(HWND hwnd)
{
    PFN_DwmGetWindowAttribute dwmAttr = ResolveDwmGetWindowAttribute();
    if (!dwmAttr)
        return false;
    DWORD cloaked = 0;
    return SUCCEEDED(dwmAttr(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked != 0;
}

bool CProxyBadgeOverlay::IsEligibleTopLevelWindow(HWND hwnd)
{
    return hwnd && ::IsWindow(hwnd) && ::IsWindowVisible(hwnd) &&
           !::IsIconic(hwnd) && !IsWindowCloaked(hwnd);
}

void CProxyBadgeOverlay::SyncAllTargetWindows()
{
    if (!m_enabled || !m_stateQuery || !m_pidCheck || !GetSafeHwnd())
    {
        ClearAllBadges();
        if (GetSafeHwnd())
            KillTimer(kGuardTimerId);
        return;
    }

    EnumContext ctx;
    ctx.selfPid = ::GetCurrentProcessId();
    ctx.pidCheck = &m_pidCheck;
    ::EnumWindows(&EnumVisibleProxiedWindows, reinterpret_cast<LPARAM>(&ctx));

    std::set<HWND> activeTargets;
    for (size_t i = 0; i < ctx.targets.size(); ++i)
    {
        HWND target = ctx.targets[i];
        if (!IsEligibleTopLevelWindow(target))
            continue;
        DWORD pid = 0;
        ::GetWindowThreadProcessId(target, &pid);
        const BadgeState state = m_stateQuery(pid);
        if (!state.active || state.text.IsEmpty()) continue;

        RECT targetRect = {};
        if (!GetVisualWindowBounds(target, targetRect))
            continue;

        HMONITOR monitor = ::MonitorFromWindow(target, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi = { sizeof(mi) };
        if (!monitor || !::GetMonitorInfoW(monitor, &mi))
            continue;

        auto& slot = m_badges[target];
        if (!slot)
            slot.reset(new BadgeEntry());
        slot->detailText = state.detailText;
        slot->canPin = state.canPin;
        if (!slot->badgeHwnd || !::IsWindow(slot->badgeHwnd))
        {
            slot->badgeHwnd = CreateBadgeWindow();
            if (!slot->badgeHwnd)
                continue;
            slot->visible = false;
            slot->renderedDpi = 0;
        }

        const int dpi = MonitorDpiForWindow(target);
        const bool needRender =
            !slot->visible ||
            slot->renderedText != state.text ||
            slot->renderedTone != state.tone ||
            slot->renderedFixedProxy != state.fixedProxy ||
            slot->renderedDpi != dpi ||
            slot->badgeSize.cx <= 0 ||
            slot->badgeSize.cy <= 0;

        if (needRender)
        {
            RenderBadge(slot->badgeHwnd, state, dpi, slot->badgeSize);
            ::SetWindowTextW(slot->badgeHwnd, state.text);
            slot->renderedText = state.text;
            slot->renderedTone = state.tone;
            slot->renderedFixedProxy = state.fixedProxy;
            slot->renderedDpi = dpi;
        }

        RECT badgeRect = {};
        if (!ProxyBadgeGeometry::ComputeBadgeRect(
                targetRect, mi.rcMonitor, slot->badgeSize.cx, slot->badgeSize.cy, dpi, badgeRect))
        {
            continue;
        }

        activeTargets.insert(target);

        // Place the badge immediately above `target` in Z-order (never forcing global topmost
        // unless `target` itself is topmost), so windows above `target` naturally cover the badge.
        const bool targetTopmost = (::GetWindowLongPtrW(target, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        HWND prev = ::GetWindow(target, GW_HWNDPREV);
        bool alreadyDirectlyAbove = (prev == slot->badgeHwnd);
        HWND insertAfter = targetTopmost ? HWND_TOPMOST : HWND_TOP;
        if (prev && !alreadyDirectlyAbove)
            insertAfter = prev;

        const CRect nextRect(badgeRect);
        const bool posChanged = !slot->visible || nextRect != slot->lastRect;
        const bool zChanged = !slot->visible || !alreadyDirectlyAbove;

        if (posChanged || zChanged)
        {
            UINT flags = SWP_NOACTIVATE | SWP_SHOWWINDOW;
            if (!zChanged)
                flags |= SWP_NOZORDER;
            ::SetWindowPos(
                slot->badgeHwnd,
                insertAfter,
                nextRect.left,
                nextRect.top,
                nextRect.Width(),
                nextRect.Height(),
                flags);
            slot->lastRect = nextRect;
            slot->lastInsertAfter = insertAfter;
            slot->visible = true;
        }
    }

    // Remove badges whose target windows closed, minimized, went fullscreen, or became cloaked.
    for (auto it = m_badges.begin(); it != m_badges.end();)
    {
        if (activeTargets.find(it->first) == activeTargets.end())
        {
            if (it->second)
                DestroyBadgeEntry(*it->second);
            it = m_badges.erase(it);
        }
        else
        {
            ++it;
        }
    }

    // Keep a lightweight guard timer while proxy is active so newly opened proxied windows
    // or Z-order changes are always reflected promptly.
    SetTimer(kGuardTimerId, 500, NULL);
    if (!m_badges.empty())
    {
        SetTimer(kHoverTimerId, 120, NULL);
        UpdateHoverTooltip();
    }
    else
    {
        KillTimer(kHoverTimerId);
        HideHoverTooltip();
    }
}

void CProxyBadgeOverlay::UpdateHoverTooltip()
{
    if (!m_enabled || m_menuOpen || m_badges.empty())
    {
        HideHoverTooltip();
        return;
    }

    const auto pinned = m_badges.find(m_pinnedTarget);
    if (pinned == m_badges.end() || !pinned->second || !pinned->second->canPin) m_pinnedTarget = NULL;
    HWND hitTarget = m_pinnedTarget;
    const BadgeEntry* hitEntry = m_pinnedTarget ? pinned->second.get() : NULL;

    POINT pt = {};
    if (!hitEntry && !::GetCursorPos(&pt))
    {
        HideHoverTooltip();
        return;
    }
    if (!hitEntry && m_suppressedHoverTarget)
    {
        const auto suppressed = m_badges.find(m_suppressedHoverTarget);
        if (suppressed != m_badges.end() && suppressed->second &&
            ::PtInRect(&suppressed->second->lastRect, pt))
        {
            HideHoverTooltip();
            return;
        }
        m_suppressedHoverTarget = NULL;
    }

    if (!hitEntry) for (const auto& pair : m_badges)
    {
        const HWND target = pair.first;
        const BadgeEntry* entry = pair.second.get();
        if (!entry || !entry->visible || !::PtInRect(&entry->lastRect, pt))
            continue;
        // Ensure no foreground window occludes this badge at the cursor position.
        HWND under = ::WindowFromPoint(pt);
        HWND root = under ? ::GetAncestor(under, GA_ROOT) : NULL;
        if (under == entry->badgeHwnd || under == target || root == target)
        {
            hitTarget = target;
            hitEntry = entry;
            break;
        }
    }

    if (!hitTarget || !hitEntry || !hitEntry->visible || hitEntry->detailText.IsEmpty())
    {
        HideHoverTooltip();
        return;
    }

    HMONITOR monitor = ::MonitorFromWindow(hitTarget, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi = { sizeof(mi) };
    if (!monitor || !::GetMonitorInfoW(monitor, &mi))
    {
        HideHoverTooltip();
        return;
    }

    if (!m_tooltipHwnd || !::IsWindow(m_tooltipHwnd))
    {
        m_tooltipHwnd = CreateTooltipWindow();
        if (!m_tooltipHwnd)
            return;
        m_tooltipVisible = false;
        m_tooltipRenderedDpi = 0;
    }

    const int dpi = MonitorDpiForWindow(hitTarget);
    const bool needRender =
        !m_tooltipVisible ||
        m_tooltipRenderedText != hitEntry->detailText ||
        m_tooltipRenderedTone != hitEntry->renderedTone ||
        m_tooltipRenderedDpi != dpi ||
        m_tooltipSize.cx <= 0 ||
        m_tooltipSize.cy <= 0;

    if (needRender)
    {
        RenderTooltip(m_tooltipHwnd, hitEntry->detailText, hitEntry->renderedTone, dpi, m_tooltipSize);
        m_tooltipRenderedText = hitEntry->detailText;
        m_tooltipRenderedTone = hitEntry->renderedTone;
        m_tooltipRenderedDpi = dpi;
    }

    RECT tipRect = {};
    if (!ProxyBadgeGeometry::ComputeTooltipRect(
            hitEntry->lastRect, mi.rcMonitor, m_tooltipSize.cx, m_tooltipSize.cy, dpi, tipRect))
    {
        HideHoverTooltip();
        return;
    }

    const CRect nextRect(tipRect);
    const bool pin = m_pinnedTarget == hitTarget;
    const bool badgeTopmost = (::GetWindowLongPtrW(hitEntry->badgeHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
    const bool tipTopmost = (::GetWindowLongPtrW(m_tooltipHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
    const bool topmost = !pin || badgeTopmost;
    if (tipTopmost && !topmost)
        ::SetWindowPos(m_tooltipHwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE);
    const HWND aboveBadge = pin ? ::GetWindow(hitEntry->badgeHwnd, GW_HWNDPREV) : NULL;
    if (!m_tooltipVisible || nextRect != m_tooltipLastRect || m_hoveredTarget != hitTarget ||
        tipTopmost != topmost || (pin && aboveBadge != m_tooltipHwnd))
    {
        HWND insertAfter = topmost ? HWND_TOPMOST : HWND_TOP;
        if (aboveBadge && (::GetWindowLongPtrW(aboveBadge, GWL_EXSTYLE) & WS_EX_TOPMOST) ==
            (topmost ? WS_EX_TOPMOST : 0))
            insertAfter = aboveBadge;
        ::SetWindowPos(
            m_tooltipHwnd,
            insertAfter,
            nextRect.left,
            nextRect.top,
            nextRect.Width(),
            nextRect.Height(),
            SWP_NOACTIVATE | SWP_SHOWWINDOW | (insertAfter == m_tooltipHwnd ? SWP_NOZORDER : 0));
        m_tooltipLastRect = nextRect;
        m_hoveredTarget = hitTarget;
        m_tooltipVisible = true;
    }
}

void CProxyBadgeOverlay::RenderTooltip(HWND tipHwnd, const CString& detailText, BadgeTone tone, int dpi, CSize& outSize)
{
    auto S = [dpi](int v) { return ProxyBadgeGeometry::ScaleDip(v, dpi); };

    std::vector<CString> lines;
    int start = 0;
    while (start < detailText.GetLength())
    {
        int end = detailText.Find(L'\n', start);
        if (end < 0)
            end = detailText.GetLength();
        CString line = detailText.Mid(start, end - start);
        line.TrimRight(L"\r");
        if (!line.IsEmpty())
            lines.push_back(line);
        start = end + 1;
    }
    if (lines.empty())
    {
        outSize = CSize(0, 0);
        return;
    }

    const float fontSizePx = static_cast<float>(S(12));
    Gdiplus::FontFamily family(L"Microsoft YaHei UI");
    const Gdiplus::FontFamily* fam = family.IsAvailable() ? &family : Gdiplus::FontFamily::GenericSansSerif();
    Gdiplus::Font boldFont(fam, fontSizePx, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
    Gdiplus::Font regularFont(fam, fontSizePx, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

    const int padX = S(12);
    const int padY = S(9);
    const int dotSize = S(8);
    const int dotGap = S(6);
    const int lineGap = S(4);
    const int headerExtraGap = S(3);
    const int maxContentW = S(440);

    HDC screenDc = ::GetDC(NULL);
    HDC memDc = ::CreateCompatibleDC(screenDc);
    std::vector<int> lineHeights(lines.size(), S(18));
    int contentW = 0;
    {
        Gdiplus::Graphics scratch(memDc);
        scratch.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        Gdiplus::StringFormat fmt(Gdiplus::StringFormat::GenericTypographic());
        fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
        for (size_t i = 0; i < lines.size(); ++i)
        {
            Gdiplus::RectF box;
            const Gdiplus::Font& f = (i == 0) ? boldFont : regularFont;
            scratch.MeasureString(static_cast<LPCWSTR>(lines[i]), lines[i].GetLength(), &f,
                Gdiplus::PointF(0.0f, 0.0f), &fmt, &box);
            const int extraLeft = (i == 0) ? (dotSize + dotGap) : 0;
            const int w = min(maxContentW, extraLeft + static_cast<int>(box.Width + 6.0f));
            if (w > contentW)
                contentW = w;
            lineHeights[i] = max(S(18), static_cast<int>(box.Height + 3.0f));
        }
    }

    int totalH = padY * 2;
    for (size_t i = 0; i < lines.size(); ++i)
    {
        totalH += lineHeights[i];
        if (i + 1 < lines.size())
            totalH += lineGap + (i == 0 ? headerExtraGap : 0);
    }

    const int width = contentW + padX * 2;
    const int height = totalH;
    outSize = CSize(width, height);

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = NULL;
    HBITMAP bmp = ::CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp)
    {
        HGDIOBJ oldBmp = ::SelectObject(memDc, bmp);
        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
            g.Clear(Gdiplus::Color(0, 0, 0, 0));

            Gdiplus::GraphicsPath card;
            const float radius = static_cast<float>(S(8));
            AddRoundedRectPath(card, 0.5f, 0.5f,
                static_cast<float>(width - 1), static_cast<float>(height - 1), radius);

            Gdiplus::SolidBrush bgBrush(Gdiplus::Color(238, 22, 27, 34));
            Gdiplus::Pen borderPen(Gdiplus::Color(165, 255, 255, 255), 1.0f);
            g.FillPath(&bgBrush, &card);
            g.DrawPath(&borderPen, &card);

            Gdiplus::Color dotColor = Gdiplus::Color(255, 34, 197, 94);
            if (tone == TONE_ERROR)
                dotColor = Gdiplus::Color(255, 239, 68, 68);
            else if (tone == TONE_WARNING)
                dotColor = Gdiplus::Color(255, 245, 158, 11);
            else if (tone == TONE_STOPPED)
                dotColor = Gdiplus::Color(255, 148, 163, 184);

            Gdiplus::SolidBrush headerBrush(Gdiplus::Color(250, 248, 250, 252));
            Gdiplus::SolidBrush bodyBrush(Gdiplus::Color(232, 203, 213, 225));
            Gdiplus::StringFormat fmt(Gdiplus::StringFormat::GenericTypographic());
            fmt.SetAlignment(Gdiplus::StringAlignmentNear);
            fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
            fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);

            int y = padY;
            for (size_t i = 0; i < lines.size(); ++i)
            {
                const int lh = lineHeights[i];
                if (i == 0)
                {
                    Gdiplus::SolidBrush dotBrush(dotColor);
                    const float dotY = static_cast<float>(y) + static_cast<float>(lh - dotSize) * 0.5f;
                    g.FillEllipse(&dotBrush, static_cast<float>(padX), dotY,
                        static_cast<float>(dotSize), static_cast<float>(dotSize));
                    Gdiplus::RectF r(
                        static_cast<float>(padX + dotSize + dotGap),
                        static_cast<float>(y),
                        static_cast<float>(contentW - dotSize - dotGap),
                        static_cast<float>(lh));
                    g.DrawString(static_cast<LPCWSTR>(lines[i]), lines[i].GetLength(),
                        &boldFont, r, &fmt, &headerBrush);
                }
                else
                {
                    Gdiplus::RectF r(
                        static_cast<float>(padX),
                        static_cast<float>(y),
                        static_cast<float>(contentW),
                        static_cast<float>(lh));
                    g.DrawString(static_cast<LPCWSTR>(lines[i]), lines[i].GetLength(),
                        &regularFont, r, &fmt, &bodyBrush);
                }
                y += lh + lineGap + (i == 0 ? headerExtraGap : 0);
            }
        }

        POINT ptSrc = { 0, 0 };
        SIZE sz = { width, height };
        BLENDFUNCTION blend = {};
        blend.BlendOp = AC_SRC_OVER;
        blend.SourceConstantAlpha = 255;
        blend.AlphaFormat = AC_SRC_ALPHA;
        ::UpdateLayeredWindow(tipHwnd, screenDc, NULL, &sz, memDc, &ptSrc, 0, &blend, ULW_ALPHA);

        ::SelectObject(memDc, oldBmp);
        ::DeleteObject(bmp);
    }

    ::DeleteDC(memDc);
    ::ReleaseDC(NULL, screenDc);
}

void CProxyBadgeOverlay::RenderBadge(HWND badgeHwnd, const BadgeState& state, int dpi, CSize& outSize)
{
    // A shortcut can show a badge before the main window paints.
    if (!UiTheme::EnsureGdiplus())
    {
        outSize = CSize(0, 0);
        return;
    }
    auto S = [dpi](int v) { return ProxyBadgeGeometry::ScaleDip(v, dpi); };
    const CString& text = state.text;

    const float fontSizePx = static_cast<float>(S(12));
    Gdiplus::FontFamily family(L"Microsoft YaHei UI");
    Gdiplus::Font font(
        family.IsAvailable() ? &family : Gdiplus::FontFamily::GenericSansSerif(),
        fontSizePx,
        Gdiplus::FontStyleRegular,
        Gdiplus::UnitPixel);

    HDC screenDc = ::GetDC(NULL);
    HDC memDc = ::CreateCompatibleDC(screenDc);
    Gdiplus::RectF measured;
    {
        Gdiplus::Graphics scratch(memDc);
        scratch.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        Gdiplus::StringFormat fmt(Gdiplus::StringFormat::GenericTypographic());
        fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
        scratch.MeasureString(static_cast<LPCWSTR>(text), text.GetLength(), &font,
            Gdiplus::PointF(0.0f, 0.0f), &fmt, &measured);
    }

    const int padX = S(10);
    const int markerSize = S(state.fixedProxy ? 12 : 8);
    const int markerGap = S(6);
    const int height = S(24);
    const int maxTextW = S(420);
    const int textW = min(maxTextW, static_cast<int>(measured.Width + 4.0f));
    const int textX = padX + markerSize + markerGap;
    const int width = textX + textW + padX;
    outSize = CSize(width, height);

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = NULL;
    HBITMAP bmp = ::CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp)
    {
        HGDIOBJ oldBmp = ::SelectObject(memDc, bmp);
        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
            g.Clear(Gdiplus::Color(0, 0, 0, 0));

            Gdiplus::GraphicsPath pill;
            const float radius = static_cast<float>(height - 2) * 0.5f;
            AddRoundedRectPath(pill, 0.5f, 0.5f,
                static_cast<float>(width - 1), static_cast<float>(height - 1), radius);

            Gdiplus::SolidBrush bgBrush(Gdiplus::Color(218, 22, 27, 34));
            Gdiplus::Pen borderPen(Gdiplus::Color(150, 255, 255, 255), 1.0f);
            g.FillPath(&bgBrush, &pill);
            g.DrawPath(&borderPen, &pill);

            Gdiplus::Color dotColor = Gdiplus::Color(255, 34, 197, 94);
            Gdiplus::Color textColor = Gdiplus::Color(245, 248, 250, 252);
            if (state.tone == TONE_ERROR)
            {
                dotColor = Gdiplus::Color(255, 239, 68, 68);
            }
            else if (state.tone == TONE_WARNING)
            {
                dotColor = Gdiplus::Color(255, 245, 158, 11);
            }
            else if (state.tone == TONE_STOPPED)
            {
                dotColor = Gdiplus::Color(255, 148, 163, 184);
                textColor = Gdiplus::Color(210, 203, 213, 225);
            }
            Gdiplus::SolidBrush markerBrush(dotColor);
            const float markerX = static_cast<float>(padX);
            const float markerY = static_cast<float>(height - markerSize) * 0.5f;
            if (state.fixedProxy)
            {
                const float scale = markerSize / 12.0f;
                Gdiplus::Pen shackle(dotColor, 1.5f * scale);
                g.DrawArc(&shackle, markerX + 3.0f * scale, markerY + 1.5f * scale,
                    6.0f * scale, 8.0f * scale, 180.0f, 180.0f);
                Gdiplus::GraphicsPath body;
                AddRoundedRectPath(body, markerX + scale, markerY + 5.5f * scale,
                    10.0f * scale, 6.0f * scale, 1.5f * scale);
                g.FillPath(&markerBrush, &body);
            }
            else
            {
                g.FillEllipse(&markerBrush, markerX, markerY,
                    static_cast<float>(markerSize), static_cast<float>(markerSize));
            }

            Gdiplus::SolidBrush textBrush(textColor);
            Gdiplus::RectF textRect(
                static_cast<float>(textX),
                0.0f,
                static_cast<float>(textW),
                static_cast<float>(height));
            Gdiplus::StringFormat fmt(Gdiplus::StringFormat::GenericTypographic());
            fmt.SetAlignment(Gdiplus::StringAlignmentNear);
            fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
            fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
            g.DrawString(static_cast<LPCWSTR>(text), text.GetLength(), &font, textRect, &fmt, &textBrush);
        }

        POINT ptSrc = { 0, 0 };
        SIZE sz = { width, height };
        BLENDFUNCTION blend = {};
        blend.BlendOp = AC_SRC_OVER;
        blend.SourceConstantAlpha = 255;
        blend.AlphaFormat = AC_SRC_ALPHA;
        ::UpdateLayeredWindow(badgeHwnd, screenDc, NULL, &sz, memDc, &ptSrc, 0, &blend, ULW_ALPHA);

        ::SelectObject(memDc, oldBmp);
        ::DeleteObject(bmp);
    }

    ::DeleteDC(memDc);
    ::ReleaseDC(NULL, screenDc);
}
