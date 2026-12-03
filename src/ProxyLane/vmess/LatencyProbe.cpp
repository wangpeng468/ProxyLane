#include "LatencyProbe.h"
#include "CoreCrypto.h"
#include "CoreSidecar.h"
#include "MihomoApi.h"
#include "VmessConfig.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <cstdio>
#include <mutex>
#include <thread>

#pragma comment(lib, "ws2_32.lib")

namespace Vmess
{
namespace
{

std::atomic<unsigned long> g_probeCounter{ 0 };

class ScopedWsa
{
public:
    ScopedWsa()
    {
        WSADATA data = {};
        m_ok = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
    }
    ~ScopedWsa()
    {
        if (m_ok)
            WSACleanup();
    }
    bool Ok() const { return m_ok; }
private:
    bool m_ok = false;
};

bool WriteProbeFile(const std::wstring& path, const std::string& content)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    const char* p = content.data();
    size_t left = content.size();
    bool ok = true;
    while (left > 0)
    {
        DWORD written = 0;
        const DWORD chunk = left > 65536 ? 65536 : static_cast<DWORD>(left);
        if (!WriteFile(h, p, chunk, &written, NULL) || written != chunk)
        {
            ok = false;
            break;
        }
        p += written;
        left -= written;
    }
    CloseHandle(h);
    return ok;
}

} // namespace

int MeasureTcpConnectDelayMs(const std::string& host, uint16_t port, DWORD timeoutMs)
{
    if (host.empty() || port == 0)
        return -1;

    ScopedWsa wsa;
    if (!wsa.Ok())
        return -1;

    addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portStr[16] = {};
    sprintf_s(portStr, "%u", static_cast<unsigned>(port));

    addrinfo* result = NULL;
    if (getaddrinfo(host.c_str(), portStr, &hints, &result) != 0 || !result)
        return -1;

    LARGE_INTEGER freq = {}, t0 = {}, t1 = {};
    QueryPerformanceFrequency(&freq);
    const DWORD effectiveTimeout = timeoutMs > 0 ? timeoutMs : 4000;
    int measuredMs = -1;

    for (addrinfo* rp = result; rp != NULL; rp = rp->ai_next)
    {
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET)
            continue;

        u_long nonBlocking = 1;
        ioctlsocket(s, FIONBIO, &nonBlocking);

        QueryPerformanceCounter(&t0);
        bool connected = false;
        const int rc = connect(s, rp->ai_addr, static_cast<int>(rp->ai_addrlen));
        if (rc == 0)
        {
            connected = true;
        }
        else if (WSAGetLastError() == WSAEWOULDBLOCK)
        {
            fd_set writeSet, exceptSet;
            FD_ZERO(&writeSet);
            FD_ZERO(&exceptSet);
            FD_SET(s, &writeSet);
            FD_SET(s, &exceptSet);

            timeval tv = {};
            tv.tv_sec = static_cast<long>(effectiveTimeout / 1000);
            tv.tv_usec = static_cast<long>((effectiveTimeout % 1000) * 1000);
            if (select(0, NULL, &writeSet, &exceptSet, &tv) > 0 && FD_ISSET(s, &writeSet))
            {
                int soErr = 0;
                int soLen = sizeof(soErr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0)
                    connected = true;
            }
        }
        QueryPerformanceCounter(&t1);
        closesocket(s);

        if (connected)
        {
            const double elapsedMs = freq.QuadPart > 0
                ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
                : 1.0;
            measuredMs = elapsedMs < 1.0 ? 1 : static_cast<int>(elapsedMs + 0.5);
            break;
        }
    }

    freeaddrinfo(result);
    return measuredMs;
}

void MeasureCustomProfilesLatency(
    const std::vector<CustomProbeTarget>& targets,
    DWORD timeoutMs,
    std::map<std::string, int>& outDelays)
{
    outDelays.clear();
    if (targets.empty())
        return;

    std::mutex outMutex;
    std::atomic<size_t> nextIndex{ 0 };
    const size_t maxWorkers = targets.size() < 8 ? targets.size() : 8;
    std::vector<std::thread> workers;
    workers.reserve(maxWorkers);

    for (size_t w = 0; w < maxWorkers; ++w)
    {
        workers.emplace_back([&]() {
            for (;;)
            {
                const size_t idx = nextIndex.fetch_add(1);
                if (idx >= targets.size())
                    break;
                const CustomProbeTarget& t = targets[idx];
                const int ms = MeasureTcpConnectDelayMs(t.host, t.port, timeoutMs);
                std::lock_guard<std::mutex> lk(outMutex);
                outDelays[t.profileName] = ms;
            }
        });
    }
    for (size_t w = 0; w < workers.size(); ++w)
        workers[w].join();
}

bool MeasureSubscriptionLatency(
    const std::wstring& coreExePath,
    const std::wstring& runtimeDir,
    const std::string& cacheFilePathUtf8,
    uint16_t liveApiPort,
    const std::string& liveApiSecret,
    DWORD delayTimeoutMs,
    std::map<std::string, int>& outDelays,
    std::string& outError)
{
    outDelays.clear();
    outError.clear();

    const std::string testUrl = "https://connectivitycheck.gstatic.com/generate_204";
    const DWORD effectiveDelayTimeout = delayTimeoutMs > 0 ? delayTimeoutMs : 10000;

    // Fast path: reuse already-running mihomo instance when it serves this exact subscription.
    if (liveApiPort != 0 && !liveApiSecret.empty())
    {
        if (MihomoApi::MeasureGroupDelay(
                liveApiPort, liveApiSecret, "PL-SELECT", testUrl,
                effectiveDelayTimeout, outDelays, outError))
        {
            return true;
        }
    }

    // Silent ephemeral probe path: launch a temporary mihomo process with no socks-port,
    // wait for controller API readiness, measure group delay, then immediately terminate and clean up.
    std::string verifyErr;
    if (!VerifyCoreBinary(coreExePath, std::string(), verifyErr))
    {
        outError = verifyErr;
        return false;
    }

    const uint16_t apiPort = GetFreeLocalPort();
    std::string apiSecret;
    if (apiPort == 0 || !GenerateRandomHex(16, apiSecret))
    {
        outError = "Failed to allocate ephemeral probe controller port.";
        return false;
    }

    std::string probeConfig;
    if (!BuildMihomoDelayProbeConfig(cacheFilePathUtf8, apiPort, apiSecret, probeConfig))
    {
        outError = "Failed to build delay probe config.";
        return false;
    }

    std::wstring tempDir = runtimeDir;
    if (tempDir.empty())
    {
        wchar_t buf[MAX_PATH] = {};
        GetTempPathW(_countof(buf), buf);
        tempDir = buf;
    }
    if (!EnsureDirectoryTree(tempDir))
    {
        outError = "Failed to create probe runtime directory.";
        return false;
    }

    const unsigned long seq = g_probeCounter.fetch_add(1) + 1;
    wchar_t fileName[128] = {};
    swprintf_s(fileName, L"probe_%lu_%lu_%lu.yaml", GetCurrentProcessId(), GetTickCount(), seq);
    std::wstring probePath = tempDir;
    if (probePath.back() != L'\\' && probePath.back() != L'/')
        probePath.push_back(L'\\');
    probePath += fileName;

    if (!WriteProbeFile(probePath, probeConfig))
    {
        outError = "Failed to write temporary probe configuration.";
        return false;
    }

    CoreSidecar probeSidecar;
    if (!probeSidecar.Start(coreExePath, tempDir, probePath))
    {
        RemoveFileIfExists(probePath);
        outError = "Failed to launch mihomo for silent latency probe.";
        return false;
    }

    bool apiReady = false;
    const DWORD startTick = GetTickCount();
    while ((GetTickCount() - startTick) < 4000)
    {
        if (WaitForSingleObject(probeSidecar.ProcessHandle(), 0) == WAIT_OBJECT_0)
            break;
        if (MihomoApi::CheckVersion(apiPort, apiSecret, 400))
        {
            apiReady = true;
            break;
        }
        Sleep(50);
    }

    bool ok = false;
    if (apiReady)
    {
        ok = MihomoApi::MeasureGroupDelay(
            apiPort, apiSecret, "PL-SELECT", testUrl,
            effectiveDelayTimeout, outDelays, outError);
    }
    else
    {
        outError = "Silent probe mihomo controller did not become ready.";
    }

    probeSidecar.Stop();
    RemoveFileIfExists(probePath);
    return ok;
}

namespace
{

const char kDefaultUrlTestEndpoint[] = "https://connectivitycheck.gstatic.com/generate_204";

std::wstring ResolveRuntimeDir(const std::wstring& runtimeDir)
{
    std::wstring dir = runtimeDir;
    if (dir.empty())
    {
        wchar_t buf[MAX_PATH] = {};
        GetTempPathW(_countof(buf), buf);
        dir = buf;
    }
    return dir;
}

std::wstring MakeUniqueProbePath(const std::wstring& dir)
{
    const unsigned long seq = g_probeCounter.fetch_add(1) + 1;
    wchar_t fileName[128] = {};
    swprintf_s(fileName, L"probe_%lu_%lu_%lu.yaml", GetCurrentProcessId(), GetTickCount(), seq);
    std::wstring path = dir;
    if (!path.empty() && path.back() != L'\\' && path.back() != L'/')
        path.push_back(L'\\');
    path += fileName;
    return path;
}

void RunConcurrentProxyDelayPool(
    uint16_t apiPort,
    const std::string& apiSecret,
    const std::string& providerName,
    const std::vector<std::string>& names,
    DWORD delayTimeoutMs,
    const std::atomic<bool>& cancelled,
    HANDLE cancelEvent,
    const LatencyProbeSession::ItemCallback& onItemResult)
{
    if (names.empty())
        return;

    const DWORD effectiveTimeout = delayTimeoutMs > 0 ? delayTimeoutMs : 10000;
    std::atomic<size_t> nextIndex{ 0 };
    const size_t maxWorkers = names.size() < 8 ? names.size() : 8;
    std::vector<std::thread> workers;
    workers.reserve(maxWorkers);

    for (size_t w = 0; w < maxWorkers; ++w)
    {
        workers.emplace_back([&]() {
            for (;;)
            {
                if (cancelled.load())
                    break;
                const size_t idx = nextIndex.fetch_add(1);
                if (idx >= names.size())
                    break;

                int delayMs = -1;
                std::string err;
                for (int attempt = 0; attempt < 2 && !cancelled.load(); ++attempt)
                {
                    const bool measured = providerName.empty()
                        ? MihomoApi::MeasureProxyDelay(
                            apiPort, apiSecret, names[idx], kDefaultUrlTestEndpoint,
                            effectiveTimeout, delayMs, err, cancelEvent)
                        : MihomoApi::MeasureProviderProxyDelay(
                            apiPort, apiSecret, providerName, names[idx], kDefaultUrlTestEndpoint,
                            effectiveTimeout, delayMs, err, cancelEvent);
                    if (!measured || delayMs != 0)
                        break;
                }

                if (cancelled.load())
                    break;
                if (onItemResult)
                    onItemResult(names[idx], delayMs);
            }
        });
    }
    for (size_t w = 0; w < workers.size(); ++w)
        workers[w].join();
}

void FailAllRemaining(
    const std::vector<std::string>& names,
    const std::atomic<bool>& cancelled,
    const LatencyProbeSession::ItemCallback& onItemResult)
{
    for (size_t i = 0; i < names.size(); ++i)
    {
        if (cancelled.load())
            break;
        if (onItemResult)
            onItemResult(names[i], -1);
    }
}

void CleanProbeFiles(const std::wstring& path, bool privateHome)
{
    RemoveFileIfExists(path);
    if (privateHome)
    {
        const std::wstring home = path + L".d";
        RemoveFileIfExists(home + L"\\cache.db");
        RemoveDirectoryW(home.c_str());
    }
}

bool LaunchEphemeralProbeCore(
    const std::wstring& coreExePath,
    const std::wstring& runtimeDir,
    const std::string& configText,
    uint16_t apiPort,
    const std::string& apiSecret,
    const std::atomic<bool>& cancelled,
    const std::function<void(HANDLE)>& setHandle,
    CoreSidecar& outSidecar,
    std::wstring& outProbePath,
    const std::function<bool()>& verifyRoute = {})
{
    std::string verifyErr;
    if (!VerifyCoreBinary(coreExePath, std::string(), verifyErr))
        return false;

    const std::wstring dir = ResolveRuntimeDir(runtimeDir);
    if (!EnsureDirectoryTree(dir))
        return false;

    outProbePath = MakeUniqueProbePath(dir);
    if (!WriteProbeFile(outProbePath, configText))
    {
        RemoveFileIfExists(outProbePath);
        outProbePath.clear();
        return false;
    }

    // A chain probe can run beside the production core. Give each core its own
    // cache.db while allowing the probe to read the verified provider snapshots.
    const std::wstring home = verifyRoute ? outProbePath + L".d" : dir;
    if ((verifyRoute && !CreateDirectoryW(home.c_str(), NULL)) ||
        !outSidecar.Start(coreExePath, home, outProbePath, verifyRoute ? dir : L""))
    {
        CleanProbeFiles(outProbePath, bool(verifyRoute));
        outProbePath.clear();
        return false;
    }

    setHandle(outSidecar.ProcessHandle());

    bool apiReady = false;
    const DWORD startTick = GetTickCount();
    while (!cancelled.load() && (GetTickCount() - startTick) < 4000)
    {
        if (WaitForSingleObject(outSidecar.ProcessHandle(), 0) == WAIT_OBJECT_0)
            break;
        if (MihomoApi::CheckVersion(apiPort, apiSecret, 400) && (!verifyRoute || verifyRoute()))
        {
            apiReady = true;
            break;
        }
        Sleep(50);
    }

    if (!apiReady || cancelled.load())
    {
        setHandle(NULL);
        outSidecar.Stop();
        CleanProbeFiles(outProbePath, bool(verifyRoute));
        outProbePath.clear();
        return false;
    }
    return true;
}

} // namespace

void LatencyProbeSession::SetEphemeralProcess(HANDLE processHandle)
{
    std::lock_guard<std::mutex> lk(m_procMutex);
    m_ephemeralProcess = processHandle;
}

void LatencyProbeSession::TerminateEphemeralProcess()
{
    std::lock_guard<std::mutex> lk(m_procMutex);
    if (m_ephemeralProcess)
        TerminateProcess(m_ephemeralProcess, 1);
}

void LatencyProbeSession::CancelAndJoin()
{
    m_cancelled.store(true);
    if (m_cancelEvent) SetEvent(m_cancelEvent);
    TerminateEphemeralProcess();
    if (m_worker.joinable())
        m_worker.join();
    SetEphemeralProcess(NULL);
    if (m_cancelEvent)
    {
        CloseHandle(m_cancelEvent);
        m_cancelEvent = NULL;
    }
}

void LatencyProbeSession::StartChainProbe(const std::wstring& coreExePath, const std::wstring& runtimeDir,
    std::vector<ChainProbeRequest> requests,
    std::function<void(const std::string&, ChainProbeMeasurement)> onItem,
    CompletionCallback onCompleted)
{
    CancelAndJoin();
    m_cancelled.store(false);
    m_cancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    m_worker = std::thread([this, coreExePath, runtimeDir, requests = std::move(requests), onItem, onCompleted]() {
        for (const auto& request : requests)
        {
            if (m_cancelled.load()) break;
            ChainProbeMeasurement result;
            if (m_cancelEvent && request.measure)
            {
                if (request.managed.empty())
                    result = request.measure({}, m_cancelEvent);
                else
                {
                    SessionEndpoint endpoint;
                    const uint16_t port = GetFreeLocalPort();
                    const uint16_t apiPort = GetFreeLocalPort();
                    std::string secret, config;
                    ValidationError error;
                    CoreSidecar sidecar;
                    std::wstring path;
                    const auto verifyRoute = [&]() {
                        for (size_t i = 0; i < request.managed.size(); ++i)
                            if (m_cancelled.load() || !MihomoApi::CheckSingleSelection(apiPort, secret,
                                ChainPolicyName(i), ChainMemberName(request.managed[i], i), 400)) return false;
                        return true;
                    };
                    if (port && apiPort && port != apiPort && SessionEndpointStore::GenerateFreshEndpoint(port, endpoint) &&
                        GenerateRandomHex(16, secret) &&
                        BuildMihomoChainConfig(request.managed, port, endpoint.user, endpoint.pass, apiPort, secret, config, error, true) &&
                        LaunchEphemeralProbeCore(coreExePath, runtimeDir, config, apiPort, secret, m_cancelled,
                            [this](HANDLE process) { SetEphemeralProcess(process); }, sidecar, path, verifyRoute))
                    {
                        if (!m_cancelled.load())
                            result = request.measure(endpoint, m_cancelEvent);
                        SetEphemeralProcess(NULL);
                        sidecar.Stop();
                        CleanProbeFiles(path, true);
                    }
                }
            }
            if (!m_cancelled.load() && onItem) onItem(request.name, result);
        }
        if (!m_cancelled.load() && onCompleted) onCompleted();
    });
}

void LatencyProbeSession::StartSubscriptionProbe(
    const std::wstring& coreExePath,
    const std::wstring& runtimeDir,
    const std::string& cacheFilePathUtf8,
    uint16_t liveApiPort,
    const std::string& liveApiSecret,
    const std::vector<std::string>& nodeNames,
    DWORD delayTimeoutMs,
    ItemCallback onItemResult,
    CompletionCallback onCompleted)
{
    CancelAndJoin();
    m_cancelled.store(false);
    m_cancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    m_worker = std::thread([this, coreExePath, runtimeDir, cacheFilePathUtf8,
        liveApiPort, liveApiSecret, nodeNames, delayTimeoutMs, onItemResult, onCompleted]() {
        bool probed = false;
        if (m_cancelEvent && liveApiPort != 0 && !liveApiSecret.empty() &&
            MihomoApi::CheckVersion(liveApiPort, liveApiSecret, 500))
        {
            RunConcurrentProxyDelayPool(
                liveApiPort, liveApiSecret, "sub", nodeNames, delayTimeoutMs,
                m_cancelled, m_cancelEvent, onItemResult);
            probed = true;
        }
        else if (m_cancelEvent && !m_cancelled.load())
        {
            const uint16_t apiPort = GetFreeLocalPort();
            std::string apiSecret;
            std::string probeConfig;
            if (apiPort != 0 && GenerateRandomHex(16, apiSecret) &&
                BuildMihomoDelayProbeConfig(cacheFilePathUtf8, apiPort, apiSecret, probeConfig))
            {
                CoreSidecar sidecar;
                std::wstring probePath;
                if (LaunchEphemeralProbeCore(
                        coreExePath, runtimeDir, probeConfig, apiPort, apiSecret, m_cancelled,
                        [this](HANDLE h) { SetEphemeralProcess(h); }, sidecar, probePath))
                {
                    RunConcurrentProxyDelayPool(
                        apiPort, apiSecret, "sub", nodeNames, delayTimeoutMs,
                        m_cancelled, m_cancelEvent, onItemResult);
                    probed = true;
                    SetEphemeralProcess(NULL);
                    sidecar.Stop();
                    RemoveFileIfExists(probePath);
                }
            }
        }

        if (!probed && !m_cancelled.load())
            FailAllRemaining(nodeNames, m_cancelled, onItemResult);

        if (!m_cancelled.load() && onCompleted)
            onCompleted();
    });
}

void LatencyProbeSession::StartCustomMihomoProbe(
    const std::wstring& coreExePath,
    const std::wstring& runtimeDir,
    const std::vector<CustomMihomoProbeEntry>& entries,
    DWORD delayTimeoutMs,
    ItemCallback onItemResult,
    CompletionCallback onCompleted)
{
    CancelAndJoin();
    m_cancelled.store(false);
    m_cancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    m_worker = std::thread([this, coreExePath, runtimeDir, entries, delayTimeoutMs, onItemResult, onCompleted]() {
        std::vector<std::string> names;
        names.reserve(entries.size());
        for (size_t i = 0; i < entries.size(); ++i)
            names.push_back(entries[i].name);

        bool probed = false;
        const uint16_t apiPort = GetFreeLocalPort();
        std::string apiSecret;
        std::string probeConfig;
        if (m_cancelEvent && apiPort != 0 && GenerateRandomHex(16, apiSecret) &&
            BuildMihomoCustomDelayProbeConfig(entries, apiPort, apiSecret, probeConfig))
        {
            CoreSidecar sidecar;
            std::wstring probePath;
            if (LaunchEphemeralProbeCore(
                    coreExePath, runtimeDir, probeConfig, apiPort, apiSecret, m_cancelled,
                    [this](HANDLE h) { SetEphemeralProcess(h); }, sidecar, probePath))
            {
                RunConcurrentProxyDelayPool(
                    apiPort, apiSecret, std::string(), names, delayTimeoutMs,
                    m_cancelled, m_cancelEvent, onItemResult);
                probed = true;
                SetEphemeralProcess(NULL);
                sidecar.Stop();
                RemoveFileIfExists(probePath);
            }
        }

        if (!probed && !m_cancelled.load())
            FailAllRemaining(names, m_cancelled, onItemResult);

        if (!m_cancelled.load() && onCompleted)
            onCompleted();
    });
}

} // namespace Vmess
