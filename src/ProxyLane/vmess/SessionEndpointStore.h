#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace Vmess
{

struct SessionEndpoint
{
    uint16_t port = 0;
    std::string user;
    std::string pass;

    bool IsValid() const
    {
        return port != 0 && !user.empty() && !pass.empty();
    }
};

struct TrackedProcess
{
    DWORD pid = 0;
    ULONGLONG createTime = 0;
    std::wstring name;
};

struct PersistedSessionState
{
    SessionEndpoint endpoint;
    bool wasCoreRunning = false;
    bool autoRecoverOnStartup = true;
    std::string lastProfileName; // UTF-8
    std::vector<TrackedProcess> trackedProcesses;
};

// Queries a process's FILETIME creation timestamp as a 64-bit integer.
bool QueryProcessCreateTime(DWORD pid, ULONGLONG& outCreateTime);

// Returns true iff the exact process (matching PID and creation time) is still running.
bool IsTrackedProcessAlive(const TrackedProcess& proc);

// Removes exited or PID-reused entries in place.
void PruneAliveProcesses(std::vector<TrackedProcess>& processes);

class SessionEndpointStore
{
public:
    explicit SessionEndpointStore(std::wstring filePath);

    bool Load(PersistedSessionState& outState) const;
    bool Save(const PersistedSessionState& state) const;

    static bool GenerateFreshEndpoint(uint16_t port, SessionEndpoint& outEndpoint);

private:
    std::wstring m_filePath;
};

} // namespace Vmess
