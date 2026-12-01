#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cwctype>
#include <cstdio>
#include <string>

namespace ProxyBadgeGeometry
{

inline std::wstring TrimWhitespace(const std::wstring& input)
{
    size_t start = 0;
    while (start < input.size() && std::iswspace(input[start]))
        ++start;
    size_t end = input.size();
    while (end > start && std::iswspace(input[end - 1]))
        --end;
    return input.substr(start, end - start);
}

inline bool ContainsCaseInsensitive(const std::wstring& haystack, const std::wstring& needle)
{
    if (needle.empty())
        return true;
    if (haystack.size() < needle.size())
        return false;
    std::wstring lowerHaystack(haystack.size(), L'\0');
    std::wstring lowerNeedle(needle.size(), L'\0');
    std::transform(haystack.begin(), haystack.end(), lowerHaystack.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    std::transform(needle.begin(), needle.end(), lowerNeedle.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return lowerHaystack.find(lowerNeedle) != std::wstring::npos;
}

// Builds a concise, deduplicated label such as "HK400-SOCKS5" (when the profile
// name already contains the protocol) or "HK-Node · SOCKS5" (otherwise).
inline std::wstring BuildProfileLabel(const std::wstring& profileName, const std::wstring& protocol)
{
    const std::wstring name = TrimWhitespace(profileName);
    const std::wstring proto = TrimWhitespace(protocol);
    if (name.empty())
        return proto.empty() ? L"Proxy" : proto;
    if (proto.empty() || ContainsCaseInsensitive(name, proto))
        return name;
    return name + L" \x00b7 " + proto;
}

inline std::wstring FormatCompactSpeed(double bytesPerSec)
{
    if (bytesPerSec < 1.0)
        return L"0";
    wchar_t buf[32] = {};
    if (bytesPerSec < 1024.0)
    {
        swprintf_s(buf, L"%.0fB", bytesPerSec);
    }
    else if (bytesPerSec < 1024.0 * 1024.0)
    {
        const double kb = bytesPerSec / 1024.0;
        if (kb < 10.0)
            swprintf_s(buf, L"%.1fK", kb);
        else
            swprintf_s(buf, L"%.0fK", kb);
    }
    else if (bytesPerSec < 1024.0 * 1024.0 * 1024.0)
    {
        swprintf_s(buf, L"%.1fM", bytesPerSec / (1024.0 * 1024.0));
    }
    else
    {
        swprintf_s(buf, L"%.1fG", bytesPerSec / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

// Formats a compact live throughput string (up/down arrows + compact rate), showing 0 when idle.
inline std::wstring FormatCompactRateSuffix(double uploadBytesPerSec, double downloadBytesPerSec)
{
    const std::wstring up = FormatCompactSpeed(uploadBytesPerSec);
    const std::wstring down = FormatCompactSpeed(downloadBytesPerSec);
    return L"\x2191" + up + L" \x2193" + down;
}

inline int ScaleDip(int value, int dpi)
{
    const int effectiveDpi = dpi > 0 ? dpi : 96;
    return MulDiv(value, effectiveDpi, 96);
}

inline bool IsFullscreenWindow(const RECT& targetBounds, const RECT& monitorBounds)
{
    const int tol = 2;
    return targetBounds.left <= monitorBounds.left + tol &&
           targetBounds.top <= monitorBounds.top + tol &&
           targetBounds.right >= monitorBounds.right - tol &&
           targetBounds.bottom >= monitorBounds.bottom - tol;
}

// Computes the screen rectangle for the top-right proxy badge on a target window.
// Returns false if the badge should be hidden (e.g., fullscreen or tiny window).
inline bool ComputeBadgeRect(
    const RECT& targetBounds,
    const RECT& monitorBounds,
    int badgeWidth,
    int badgeHeight,
    int dpi,
    RECT& outRect)
{
    outRect = { 0, 0, 0, 0 };
    const int targetW = targetBounds.right - targetBounds.left;
    const int targetH = targetBounds.bottom - targetBounds.top;
    if (targetW < ScaleDip(220, dpi) || targetH < ScaleDip(60, dpi))
        return false;
    if (badgeWidth <= 0 || badgeHeight <= 0)
        return false;
    if (IsFullscreenWindow(targetBounds, monitorBounds))
        return false;

    // Reserve space for the standard top-right minimize/maximize/close caption buttons.
    const int captionButtonsReserve = ScaleDip(148, dpi);
    const int marginX = ScaleDip(8, dpi);
    const int marginTopTitle = ScaleDip(6, dpi);
    const int fallbackTop = ScaleDip(36, dpi);

    int x = targetBounds.right - captionButtonsReserve - badgeWidth;
    int y = targetBounds.top + marginTopTitle;

    // If the window is too narrow to fit left of the caption buttons, drop below the title bar.
    if (x < targetBounds.left + marginX)
    {
        x = targetBounds.right - badgeWidth - ScaleDip(12, dpi);
        y = targetBounds.top + fallbackTop;
    }

    // Clamp to monitor bounds so the badge never floats off-screen.
    if (x + badgeWidth > monitorBounds.right - marginX)
        x = monitorBounds.right - marginX - badgeWidth;
    if (x < monitorBounds.left + marginX)
        x = monitorBounds.left + marginX;
    if (y < monitorBounds.top + marginTopTitle)
        y = monitorBounds.top + marginTopTitle;
    if (y + badgeHeight > monitorBounds.bottom - marginTopTitle)
        y = monitorBounds.bottom - marginTopTitle - badgeHeight;

    outRect.left = x;
    outRect.top = y;
    outRect.right = x + badgeWidth;
    outRect.bottom = y + badgeHeight;
    return true;
}

// Computes the screen rectangle for the hover detail card anchored to a badge.
inline bool ComputeTooltipRect(
    const RECT& badgeRect,
    const RECT& monitorBounds,
    int tipWidth,
    int tipHeight,
    int dpi,
    RECT& outRect)
{
    outRect = { 0, 0, 0, 0 };
    if (tipWidth <= 0 || tipHeight <= 0)
        return false;

    const int gap = ScaleDip(6, dpi);
    const int margin = ScaleDip(8, dpi);

    int x = badgeRect.right - tipWidth;
    int y = badgeRect.bottom + gap;

    if (y + tipHeight > monitorBounds.bottom - margin)
        y = badgeRect.top - gap - tipHeight;

    if (x + tipWidth > monitorBounds.right - margin)
        x = monitorBounds.right - margin - tipWidth;
    if (x < monitorBounds.left + margin)
        x = monitorBounds.left + margin;
    if (y < monitorBounds.top + margin)
        y = monitorBounds.top + margin;
    if (y + tipHeight > monitorBounds.bottom - margin)
        y = monitorBounds.bottom - margin - tipHeight;

    outRect.left = x;
    outRect.top = y;
    outRect.right = x + tipWidth;
    outRect.bottom = y + tipHeight;
    return true;
}

} // namespace ProxyBadgeGeometry
