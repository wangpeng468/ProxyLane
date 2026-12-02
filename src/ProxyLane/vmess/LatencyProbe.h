#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "VmessConfig.h"
#include "SessionEndpointStore.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace Vmess
{

struct ChainProbeMeasurement
{
    DWORD elapsed = 0;
    DWORD bytes = 0;
    BOOL limited = FALSE;
};

struct ChainProbeRequest
{
    std::string name;
    std::vector<MihomoChainHop> managed;
    std::function<ChainProbeMeasurement(const SessionEndpoint&, HANDLE)> measure;
    std::string routeKey;
};

struct CustomProbeTarget
{
    std::string profileName;
    std::string host;
    uint16_t port = 0;
};

// Measures TCP handshake RTT to host:port in milliseconds. Returns >= 1 on success, -1 on failure/timeout.
int MeasureTcpConnectDelayMs(const std::string& host, uint16_t port, DWORD timeoutMs = 4000);

// Concurrently measures TCP handshake RTT for all custom proxy targets.
// Each profileName receives >= 1 ms on success or -1 on failure/timeout.
void MeasureCustomProfilesLatency(
    const std::vector<CustomProbeTarget>& targets,
    DWORD timeoutMs,
    std::map<std::string, int>& outDelays);

// Measures all nodes in a subscription. If liveApiPort != 0, queries the already-running
// mihomo controller directly; otherwise silently launches an ephemeral probe mihomo instance
// (no socks-port, auto-stopped immediately after measurement).
bool MeasureSubscriptionLatency(
    const std::wstring& coreExePath,
    const std::wstring& runtimeDir,
    const std::string& cacheFilePathUtf8,
    uint16_t liveApiPort,
    const std::string& liveApiSecret,
    DWORD delayTimeoutMs,
    std::map<std::string, int>& outDelays,
    std::string& outError);

// Manages a cancellable Clash Verge-style streaming URLTest latency session.
// Subscription nodes use their provider health-check API, while custom proxies use /proxies/<name>/delay.
class LatencyProbeSession
{
public:
    using ItemCallback = std::function<void(const std::string& name, int delayMs)>;
    using CompletionCallback = std::function<void()>;

    LatencyProbeSession() = default;
    ~LatencyProbeSession() { CancelAndJoin(); }

    LatencyProbeSession(const LatencyProbeSession&) = delete;
    LatencyProbeSession& operator=(const LatencyProbeSession&) = delete;

    bool IsCancelled() const { return m_cancelled.load(); }
    void CancelAndJoin();

    void StartSubscriptionProbe(
        const std::wstring& coreExePath,
        const std::wstring& runtimeDir,
        const std::string& cacheFilePathUtf8,
        uint16_t liveApiPort,
        const std::string& liveApiSecret,
        const std::vector<std::string>& nodeNames,
        DWORD delayTimeoutMs,
        ItemCallback onItemResult,
        CompletionCallback onCompleted);

    void StartCustomMihomoProbe(
        const std::wstring& coreExePath,
        const std::wstring& runtimeDir,
        const std::vector<CustomMihomoProbeEntry>& entries,
        DWORD delayTimeoutMs,
        ItemCallback onItemResult,
        CompletionCallback onCompleted);
    void StartChainProbe(const std::wstring& coreExePath, const std::wstring& runtimeDir,
        std::vector<ChainProbeRequest> requests,
        std::function<void(const std::string&, ChainProbeMeasurement)> onItem,
        CompletionCallback onCompleted = {});

private:
    void SetEphemeralProcess(HANDLE processHandle);
    void TerminateEphemeralProcess();

    std::atomic<bool> m_cancelled{ false };
    std::mutex m_procMutex;
    HANDLE m_ephemeralProcess = NULL;
    HANDLE m_chainCancel = NULL;
    std::thread m_worker;
};

} // namespace Vmess
