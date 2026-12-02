#pragma once

#include "CoreSidecar.h"
#include "SessionEndpointStore.h"
#include "VmessConfig.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace Vmess
{

enum class CoreState
{
    Stopped = 0,
    Starting,
    Ready,
    Restarting,
    Failed
};

struct CoreTarget
{
    enum class Kind
    {
        Vmess = 0,
        Subscription,
        Chain
    };

    Kind kind = Kind::Vmess;
    VmessNode vmessNode;
    std::string subscriptionCachePathUtf8;
    std::string subscriptionNodeName;
    std::vector<MihomoChainHop> chain;
    std::string chainIdentity;
    bool forceReload = false;
    bool recoverConnections = false;

    static CoreTarget FromVmess(const VmessNode& node)
    {
        CoreTarget t;
        t.kind = Kind::Vmess;
        t.vmessNode = node;
        return t;
    }

    static CoreTarget FromSubscription(
        const std::string& cachePathUtf8,
        const std::string& nodeName,
        bool forceReload = false)
    {
        CoreTarget t;
        t.kind = Kind::Subscription;
        t.subscriptionCachePathUtf8 = cachePathUtf8;
        t.subscriptionNodeName = nodeName;
        t.forceReload = forceReload;
        return t;
    }
};

struct OperationResult
{
    bool ok = false;
    bool endpointChanged = false;
    SessionEndpoint endpoint;
    std::string errorCode;
    std::string errorDetail;
    std::string coreLog;
    std::vector<TrackedProcess> affectedProcesses;
};

struct CoreStatusSnapshot
{
    CoreState state = CoreState::Stopped;
    SessionEndpoint endpoint;
    std::string activeProfileName;
    std::string lastErrorCode;
    std::string lastErrorDetail;
    std::string recentLog;
    bool endpointChanged = false;
    std::vector<TrackedProcess> affectedProcesses;
};

class ICoreBackend
{
public:
    virtual ~ICoreBackend() = default;

    virtual bool VerifyBinary(const std::wstring& exePath, const std::string& expectedSha256, std::string& outError) = 0;
    virtual uint16_t AllocateFreePort() = 0;
    virtual bool TestConfig(const std::wstring& exePath, const std::wstring& runtimeDir, const std::string& configText, std::string& outLog) = 0;
    virtual bool Start(const std::wstring& exePath, const std::wstring& runtimeDir, const std::wstring& configFilePath) = 0;
    virtual bool WaitReady(uint16_t socksPort, uint16_t apiPort, const std::string& apiSecret, DWORD timeoutMs) = 0;
    virtual bool ReloadConfig(uint16_t apiPort, const std::string& apiSecret, const std::string& configPayload, std::string& outError) = 0;
    virtual bool SelectProxy(uint16_t apiPort, const std::string& apiSecret, const std::string& groupName, const std::string& proxyName, std::string& outError) = 0;
    virtual bool CheckSingleSelection(uint16_t, const std::string&, const std::string&, const std::string&) { return false; }
    virtual bool CloseAllConnections(uint16_t apiPort, const std::string& apiSecret, std::string& outError) = 0;
    virtual void Stop() = 0;
    virtual bool IsRunning() const = 0;
    virtual HANDLE ProcessHandle() const = 0;
    virtual std::string RecentLog() const = 0;
};

std::unique_ptr<ICoreBackend> CreateDefaultCoreBackend();

struct CoreManagerOptions
{
    std::wstring coreExePath;
    std::wstring coreWorkDir;
    std::wstring runtimeDir;
    std::wstring sessionStorePath;
    std::string expectedCoreSha256;
    DWORD readyTimeoutMs = 5000;
    std::vector<DWORD> restartBackoffMs = { 500, 1000, 2000 };
    int maxPortAllocAttempts = 3;
};

class CoreManager
{
public:
    using StateCallback = std::function<void(const CoreStatusSnapshot&)>;

    explicit CoreManager(
        CoreManagerOptions options,
        std::unique_ptr<ICoreBackend> backend = nullptr);
    ~CoreManager();

    CoreManager(const CoreManager&) = delete;
    CoreManager& operator=(const CoreManager&) = delete;

    void SetStateCallback(StateCallback callback);

    // Starts the core (or hot-switches the active VMess node / subscription on the same session endpoint).
    // Safe to call from any thread; executes serially on the internal control thread.
    OperationResult StartOrSwitch(const std::string& profileName, const CoreTarget& target);
    OperationResult StartOrSwitch(const std::string& profileName, const VmessNode& node);

    // Asynchronous variant that delivers the final result via onComplete (invoked on control thread).
    void StartOrSwitchAsync(
        const std::string& profileName,
        const CoreTarget& target,
        std::function<void(const OperationResult&)> onComplete);
    void StartOrSwitchAsync(
        const std::string& profileName,
        const VmessNode& node,
        std::function<void(const OperationResult&)> onComplete);

    // Explicitly stops the core and marks wasCoreRunning = false.
    void Stop();

    // Stops the core during host shutdown while preserving wasCoreRunning for next-launch recovery.
    void ShutdownForHostExit();

    // Records a target process launched through mihomo so port-reallocation notices stay accurate.
    void RecordLaunchedProcess(DWORD pid, ULONGLONG createTime, const std::wstring& name);

    // Queries persisted recovery state (true if last exit had core running and autoRecover is enabled).
    bool ShouldAutoRecover(std::string& outLastProfileName) const;

    // Configures whether auto-recovery on startup is enabled.
    void SetAutoRecoverOnStartup(bool enabled);
    void RenameProfile(const std::string& oldName, const std::string& newName);

    CoreStatusSnapshot GetSnapshot() const;
    bool IsReady() const;
    bool CopyActiveTarget(const std::string& profileName, CoreTarget& target) const;
    std::string RecentLog() const;

    // If the core is Ready and currently serving expectedCachePathUtf8, returns its controller endpoint.
    bool TryGetActiveSubscriptionController(
        const std::string& expectedCachePathUtf8,
        uint16_t& outApiPort,
        std::string& outApiSecret) const;

    // Exposed for unit testing: simulates an unexpected process exit for the current generation.
    void NotifyProcessExitedForTest(uint64_t generation);
    uint64_t CurrentGenerationForTest() const;

private:
    struct ControlTask
    {
        enum Kind
        {
            TASK_START_OR_SWITCH,
            TASK_STOP,
            TASK_SHUTDOWN,
            TASK_PROCESS_EXITED,
            TASK_RENAME_PROFILE
        };
        Kind kind = TASK_STOP;
        std::string profileName;
        std::string renamedProfile;
        CoreTarget target;
        uint64_t exitedGeneration = 0;
        std::shared_ptr<std::promise<OperationResult>> promise;
        std::function<void(const OperationResult&)> asyncCallback;
    };

    void ControlThreadLoop();
    OperationResult HandleStartOrSwitch(const std::string& profileName, const CoreTarget& target);
    void HandleStop(bool preserveRunningFlag);
    void HandleUnexpectedExit(uint64_t generation);

    bool ValidateTarget(const CoreTarget& target, ValidationError& error) const;
    bool BuildTargetConfig(
        const CoreTarget& target,
        const SessionEndpoint& endpoint,
        uint16_t apiPort,
        const std::string& apiSecret,
        std::string& outConfig,
        ValidationError& error) const;

    bool TryLaunchCore(
        const CoreTarget& target,
        const SessionEndpoint& endpoint,
        uint16_t apiPort,
        const std::string& apiSecret,
        std::string& outCoreLog,
        std::string& outErrorCode,
        std::string& outErrorDetail);
    bool VerifyChain(uint16_t apiPort, const std::string& apiSecret, const CoreTarget& target);
    void RestoreCoreAfterChainFailure(const CoreTarget& previous, const SessionEndpoint& endpoint,
        uint16_t apiPort, const std::string& apiSecret);

    void CleanupRuntimeArtifacts();

    void RegisterExitWaitLocked(HANDLE processHandle, uint64_t generation);
    void UnregisterExitWait();
    static VOID CALLBACK OnProcessWaitCallback(PVOID context, BOOLEAN timedOut);

    void UpdateState(CoreState state, const std::string& errCode = std::string(), const std::string& errDetail = std::string());
    void PersistSessionState();
    void NotifyState();

    CoreManagerOptions m_options;
    std::unique_ptr<ICoreBackend> m_backend;
    SessionEndpointStore m_store;
    std::mutex m_persistMutex;

    // Wait-object context allocated per registration so callback never touches freed memory.
    struct WaitContext
    {
        CoreManager* manager = nullptr;
        uint64_t generation = 0;
    };
    HANDLE m_waitHandle = NULL;
    std::unique_ptr<WaitContext> m_waitContext;

    // Active runtime state (mutated only on control thread, read under m_stateMutex).
    mutable std::mutex m_stateMutex;
    CoreState m_state = CoreState::Stopped;
    SessionEndpoint m_endpoint;
    uint16_t m_apiPort = 0;
    std::string m_apiSecret;
    bool m_hasActiveTarget = false;
    CoreTarget m_activeTarget;
    std::string m_activeProfileName;
    bool m_wasCoreRunning = false;
    bool m_autoRecoverOnStartup = true;
    std::vector<TrackedProcess> m_trackedProcesses;
    std::vector<TrackedProcess> m_lastAffectedProcesses;
    bool m_lastEndpointChanged = false;
    std::string m_lastErrorCode;
    std::string m_lastErrorDetail;
    std::string m_lastLog;
    uint64_t m_generation = 0;

    mutable std::mutex m_callbackMutex;
    StateCallback m_stateCallback;

    // Serial control thread queue.
    std::mutex m_queueMutex;
    std::condition_variable m_queueCv;
    std::deque<ControlTask> m_queue;
    bool m_stoppingThread = false;
    std::atomic<bool> m_cancelBackoff{ false };
    std::thread m_controlThread;
};

} // namespace Vmess
