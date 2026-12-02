#include <windows.h>
#include "ProxyBadgeGeometry.h"

#include <iostream>

namespace
{

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << std::endl; \
        return 1; \
    } \
} while (0)

} // namespace

int ProxyBadgeGeometryTestsMain()
{
    const RECT monitor = { 0, 0, 1920, 1080 };
    RECT out = {};

    // 1. Standard window: badge sits in title bar, left of the 148px caption buttons.
    const RECT normalWin = { 100, 100, 1100, 800 };
    CHECK(ProxyBadgeGeometry::ComputeBadgeRect(normalWin, monitor, 180, 24, 96, out));
    CHECK(out.right == 1100 - 148);
    CHECK(out.left == out.right - 180);
    CHECK(out.top == 100 + 6);
    CHECK(out.bottom == out.top + 24);

    // 2. Fullscreen window: badge must hide.
    const RECT fullscreenWin = { 0, 0, 1920, 1080 };
    CHECK(!ProxyBadgeGeometry::ComputeBadgeRect(fullscreenWin, monitor, 180, 24, 96, out));

    // 3. Tiny / toolbar window: badge must hide.
    const RECT tinyWin = { 200, 200, 380, 240 };
    CHECK(!ProxyBadgeGeometry::ComputeBadgeRect(tinyWin, monitor, 180, 24, 96, out));

    // 4. Narrow window (width=280): cannot fit left of caption buttons -> falls back below title bar.
    const RECT narrowWin = { 100, 100, 380, 500 };
    CHECK(ProxyBadgeGeometry::ComputeBadgeRect(narrowWin, monitor, 180, 24, 96, out));
    CHECK(out.top == 100 + 36);
    CHECK(out.right <= narrowWin.right);

    // 5. Window partially off-screen right: badge clamps inside monitor bounds.
    const RECT offRightWin = { 1400, 100, 2200, 800 };
    CHECK(ProxyBadgeGeometry::ComputeBadgeRect(offRightWin, monitor, 180, 24, 96, out));
    CHECK(out.right <= monitor.right - 8);
    CHECK(out.left >= monitor.left + 8);

    // 6. Profile label deduplication.
    CHECK(ProxyBadgeGeometry::BuildProfileLabel(L"香港400-SOCKS5", L"SOCKS5") == L"香港400-SOCKS5");
    CHECK(ProxyBadgeGeometry::BuildProfileLabel(L"美国vmess节点", L"VMESS") == L"美国vmess节点");
    CHECK(ProxyBadgeGeometry::BuildProfileLabel(L"香港节点", L"SOCKS5") == L"香港节点 \x00b7 SOCKS5");
    CHECK(ProxyBadgeGeometry::BuildProfileLabel(L"", L"VMESS") == L"VMESS");

    // 7. Compact speed formatting (always displays 0 when idle).
    CHECK(ProxyBadgeGeometry::FormatCompactRateSuffix(0.0, 0.0) == L"\x2191" L"0 \x2193" L"0");
    CHECK(ProxyBadgeGeometry::FormatCompactRateSuffix(0.0, 512.0) == L"\x2191" L"0 \x2193" L"512B");
    CHECK(ProxyBadgeGeometry::FormatCompactRateSuffix(2560.0, 0.0) == L"\x2191" L"2.5K \x2193" L"0");
    CHECK(ProxyBadgeGeometry::FormatCompactRateSuffix(12.0 * 1024.0, 180.0 * 1024.0) ==
          L"\x2191" L"12K \x2193" L"180K");
    CHECK(ProxyBadgeGeometry::FormatCompactRateSuffix(0.0, 2.5 * 1024.0 * 1024.0) ==
          L"\x2191" L"0 \x2193" L"2.5M");

    // 8. Hover tooltip card placement: below badge right-aligned, flipping above near bottom edge.
    const RECT badgeRect = { 900, 106, 1080, 130 };
    CHECK(ProxyBadgeGeometry::ComputeTooltipRect(badgeRect, monitor, 260, 100, 96, out));
    CHECK(out.right == badgeRect.right);
    CHECK(out.top == badgeRect.bottom + 6);
    const RECT bottomBadge = { 900, 1020, 1080, 1044 };
    CHECK(ProxyBadgeGeometry::ComputeTooltipRect(bottomBadge, monitor, 260, 100, 96, out));
    CHECK(out.bottom == bottomBadge.top - 6);

    std::cout << "ProxyBadgeGeometry tests passed" << std::endl;
    return 0;
}
