#pragma once

namespace TunConflict
{
constexpr UINT RouteChanged = WM_APP + 317;
constexpr UINT_PTR DebounceTimer = 0x247A;

struct ActiveAdapter
{
    CString id;
    CString name;
    CString outboundInterface;
};

// False denotes an unavailable snapshot. An empty ID after success means clear.
bool Read(ActiveAdapter& adapter);

class Watcher
{
public:
    ~Watcher() { Stop(); }
    bool Start(HWND owner);
    void Stop();
    bool Accept(WPARAM generation) const { return m_owner && generation == m_generation; }

private:
    struct Context { HWND owner; UINT_PTR generation; } m_context = {};

    HWND m_owner = NULL;
    UINT_PTR m_generation = 0;
    HANDLE m_route = NULL, m_interface = NULL;
    ULONG (WINAPI* m_cancel)(HANDLE) = NULL;
};
}
