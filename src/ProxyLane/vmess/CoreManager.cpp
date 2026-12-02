#include "CoreManager.h"
#include "CoreCrypto.h"
#include "MihomoApi.h"

#include <algorithm>
#include <fstream>

namespace Vmess
{
namespace
{

const char kSelectGroupName[] = "PL-SELECT";

std::wstring JoinPath(const std::wstring& dir, const wchar_t* file)
{
    if (dir.empty())
        return file ? std::wstring(file) : std::wstring();
    std::wstring res = dir;
    if (res.back() != L'\\' && res.back() != L'/')
        res.push_back(L'\\');
    if (file)
        res += file;
    return res;
}

bool WriteTextFileUtf8(const std::wstring& filePath, const std::string& text)
{
    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    const char* p = text.data();
    size_t left = text.size();
    bool ok = true;
    while (left > 0)
    {
        DWORD written = 0;
        const DWORD chunk = left > 65536 ? 65536 : static_cast<DWORD>(left);
        if (!WriteFile(hFile, p, chunk, &written, NULL) || written != chunk)
        {
            ok = false;
            break;
        }
        p += written;
        left -= written;
    }
    CloseHandle(hFile);
    return ok;
}

class SidecarCoreBackend : public ICoreBackend
{
public:
    bool VerifyBinary(const std::wstring& exePath, const std::string& expectedSha256, std::string& outError) override
    {
        return VerifyCoreBinary(exePath, expectedSha256, outError);
    }

    uint16_t AllocateFreePort() override
    {
        return GetFreeLocalPort();
    }

    bool TestConfig(const std::wstring& exePath, const std::wstring& runtimeDir, const std::string& configText, std::string& outLog) override
    {
        return CoreSidecar::TestConfig(exePath, runtimeDir, configText, outLog);
    }

    bool Start(const std::wstring& exePath, const std::wstring& runtimeDir, const std::wstring& configFilePath) override
    {
        return m_sidecar.Start(exePath, runtimeDir, configFilePath);
    }

    bool WaitReady(uint16_t socksPort, uint16_t apiPort, const std::string& apiSecret, DWORD timeoutMs) override
    {
        return WaitCoreReady(socksPort, m_sidecar.ProcessHandle(), timeoutMs, apiPort, apiSecret);
    }

    bool ReloadConfig(uint16_t apiPort, const std::string& apiSecret, const std::string& configPayload, std::string& outError) override
    {
        return MihomoApi::ReloadConfigPayload(apiPort, apiSecret, configPayload, outError);
    }

    bool SelectProxy(uint16_t apiPort, const std::string& apiSecret, const std::string& groupName, const std::string& proxyName, std::string& outError) override
    {
        return MihomoApi::SelectProxy(apiPort, apiSecret, groupName, proxyName, outError);
    }

    bool CloseAllConnections(uint16_t apiPort, const std::string& apiSecret, std::string& outError) override
    {
        return MihomoApi::CloseAllConnections(apiPort, apiSecret, outError);
    }

    bool CheckSingleSelection(uint16_t apiPort, const std::string& apiSecret,
        const std::string& group, const std::string& member) override
    {
        return MihomoApi::CheckSingleSelection(apiPort, apiSecret, group, member);
    }

    void Stop() override
    {
        m_sidecar.Stop();
    }

    bool IsRunning() const override
    {
        return m_sidecar.IsRunning();
    }

    HANDLE ProcessHandle() const override
    {
        return m_sidecar.ProcessHandle();
    }

    std::string RecentLog() const override
    {
        return m_sidecar.RecentLog();
    }

private:
    CoreSidecar m_sidecar;
};

} // namespace

std::unique_ptr<ICoreBackend> CreateDefaultCoreBackend()
{
    return std::unique_ptr<ICoreBackend>(new SidecarCoreBackend());
}

CoreManager::CoreManager(
    CoreManagerOptions options,
    std::unique_ptr<ICoreBackend> backend)
    : m_options(std::move(options))
    , m_backend(backend ? std::move(backend) : CreateDefaultCoreBackend())
    , m_store(m_options.sessionStorePath)
{
    if (m_options.coreExePath.empty())
        m_options.coreExePath = ResolveDefaultCorePath();
    if (m_options.coreWorkDir.empty() && !m_options.coreExePath.empty())
    {
        const size_t slash = m_options.coreExePath.find_last_of(L"\\/");
        if (slash != std::wstring::npos)
            m_options.coreWorkDir = m_options.coreExePath.substr(0, slash);
    }
    if (m_options.runtimeDir.empty())
    {
        if (!m_options.sessionStorePath.empty())
        {
            const size_t slash = m_options.sessionStorePath.find_last_of(L"\\/");
            if (slash != std::wstring::npos)
                m_options.runtimeDir = m_options.sessionStorePath.substr(0, slash) + L"\\core-runtime";
        }
        if (m_options.runtimeDir.empty() && !m_options.coreWorkDir.empty())
            m_options.runtimeDir = m_options.coreWorkDir + L"\\core-runtime";
    }
    if (m_options.maxPortAllocAttempts < 1)
        m_options.maxPortAllocAttempts = 1;

    PersistedSessionState persisted;
    if (m_store.Load(persisted))
    {
        PruneAliveProcesses(persisted.trackedProcesses);
        m_endpoint = persisted.endpoint;
        m_wasCoreRunning = persisted.wasCoreRunning;
        m_autoRecoverOnStartup = persisted.autoRecoverOnStartup;
        m_activeProfileName = persisted.lastProfileName;
        m_trackedProcesses = persisted.trackedProcesses;
    }

    m_controlThread = std::thread([this]() { ControlThreadLoop(); });
}

CoreManager::~CoreManager()
{
    ShutdownForHostExit();
    if (m_controlThread.joinable())
        m_controlThread.join();
}

void CoreManager::SetStateCallback(StateCallback callback)
{
    std::lock_guard<std::mutex> lk(m_callbackMutex);
    m_stateCallback = std::move(callback);
}

OperationResult CoreManager::StartOrSwitch(const std::string& profileName, const CoreTarget& target)
{
    auto promise = std::make_shared<std::promise<OperationResult>>();
    std::future<OperationResult> fut = promise->get_future();

    {
        std::lock_guard<std::mutex> lk(m_queueMutex);
        if (m_stoppingThread)
        {
            OperationResult r;
            r.errorCode = "vmess.err_stopped";
            return r;
        }
        m_cancelBackoff.store(true);
        ControlTask task;
        task.kind = ControlTask::TASK_START_OR_SWITCH;
        task.profileName = profileName;
        task.target = target;
        task.promise = promise;
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_all();
    return fut.get();
}

OperationResult CoreManager::StartOrSwitch(const std::string& profileName, const VmessNode& node)
{
    return StartOrSwitch(profileName, CoreTarget::FromVmess(node));
}

void CoreManager::StartOrSwitchAsync(
    const std::string& profileName,
    const CoreTarget& target,
    std::function<void(const OperationResult&)> onComplete)
{
    {
        std::lock_guard<std::mutex> lk(m_queueMutex);
        if (m_stoppingThread)
            return;
        m_cancelBackoff.store(true);
        ControlTask task;
        task.kind = ControlTask::TASK_START_OR_SWITCH;
        task.profileName = profileName;
        task.target = target;
        task.asyncCallback = std::move(onComplete);
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_all();
}

void CoreManager::StartOrSwitchAsync(
    const std::string& profileName,
    const VmessNode& node,
    std::function<void(const OperationResult&)> onComplete)
{
    StartOrSwitchAsync(profileName, CoreTarget::FromVmess(node), std::move(onComplete));
}

void CoreManager::Stop()
{
    auto promise = std::make_shared<std::promise<OperationResult>>();
    std::future<OperationResult> fut = promise->get_future();
    {
        std::lock_guard<std::mutex> lk(m_queueMutex);
        if (m_stoppingThread)
            return;
        m_cancelBackoff.store(true);
        ControlTask task;
        task.kind = ControlTask::TASK_STOP;
        task.promise = promise;
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_all();
    fut.wait();
}

void CoreManager::ShutdownForHostExit()
{
    std::shared_ptr<std::promise<OperationResult>> promise;
    {
        std::lock_guard<std::mutex> lk(m_queueMutex);
        if (m_stoppingThread)
            return;
        m_stoppingThread = true;
        m_cancelBackoff.store(true);
        promise = std::make_shared<std::promise<OperationResult>>();
        ControlTask task;
        task.kind = ControlTask::TASK_SHUTDOWN;
        task.promise = promise;
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_all();
    if (promise)
        promise->get_future().wait();
}

void CoreManager::RecordLaunchedProcess(DWORD pid, ULONGLONG createTime, const std::wstring& name)
{
    if (pid == 0)
        return;
    if (createTime == 0 && !QueryProcessCreateTime(pid, createTime))
        return;

    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        PruneAliveProcesses(m_trackedProcesses);
        bool exists = false;
        for (size_t i = 0; i < m_trackedProcesses.size(); ++i)
        {
            if (m_trackedProcesses[i].pid == pid && m_trackedProcesses[i].createTime == createTime)
            {
                exists = true;
                break;
            }
        }
        if (!exists)
        {
            TrackedProcess tp;
            tp.pid = pid;
            tp.createTime = createTime;
            tp.name = name;
            m_trackedProcesses.push_back(tp);
        }
    }
    PersistSessionState();
}

bool CoreManager::ShouldAutoRecover(std::string& outLastProfileName) const
{
    std::lock_guard<std::mutex> lk(m_stateMutex);
    outLastProfileName = m_activeProfileName;
    return m_wasCoreRunning && m_autoRecoverOnStartup && !m_activeProfileName.empty();
}

void CoreManager::SetAutoRecoverOnStartup(bool enabled)
{
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        m_autoRecoverOnStartup = enabled;
    }
    PersistSessionState();
}

void CoreManager::RenameProfile(const std::string& oldName, const std::string& newName)
{
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        if (m_stoppingThread) return;
        ControlTask task;
        task.kind = ControlTask::TASK_RENAME_PROFILE;
        task.profileName = oldName;
        task.renamedProfile = newName;
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_one();
}

CoreStatusSnapshot CoreManager::GetSnapshot() const
{
    CoreStatusSnapshot snap;
    std::lock_guard<std::mutex> lk(m_stateMutex);
    snap.state = m_state;
    snap.endpoint = m_endpoint;
    snap.activeProfileName = m_activeProfileName;
    snap.lastErrorCode = m_lastErrorCode;
    snap.lastErrorDetail = m_lastErrorDetail;
    snap.recentLog = m_lastLog;
    snap.endpointChanged = m_lastEndpointChanged;
    snap.affectedProcesses = m_lastAffectedProcesses;
    return snap;
}

bool CoreManager::IsReady() const
{
    std::lock_guard<std::mutex> lk(m_stateMutex);
    return m_state == CoreState::Ready;
}

std::string CoreManager::RecentLog() const
{
    std::string live = m_backend ? m_backend->RecentLog() : std::string();
    if (!live.empty())
        return live;
    std::lock_guard<std::mutex> lk(m_stateMutex);
    return m_lastLog;
}

bool CoreManager::CopyActiveTarget(const std::string& profileName, CoreTarget& target) const
{
    std::lock_guard<std::mutex> lk(m_stateMutex);
    if (!m_hasActiveTarget || m_activeProfileName != profileName) return false;
    target = m_activeTarget;
    return true;
}

bool CoreManager::TryGetActiveSubscriptionController(
    const std::string& expectedCachePathUtf8,
    uint16_t& outApiPort,
    std::string& outApiSecret) const
{
    outApiPort = 0;
    outApiSecret.clear();
    if (expectedCachePathUtf8.empty())
        return false;
    std::lock_guard<std::mutex> lk(m_stateMutex);
    if (m_state != CoreState::Ready || m_apiPort == 0 || m_apiSecret.empty() || !m_hasActiveTarget)
        return false;
    if (m_activeTarget.kind != CoreTarget::Kind::Subscription)
        return false;
    if (m_activeTarget.subscriptionCachePathUtf8 != expectedCachePathUtf8)
        return false;
    outApiPort = m_apiPort;
    outApiSecret = m_apiSecret;
    return true;
}

void CoreManager::NotifyProcessExitedForTest(uint64_t generation)
{
    {
        std::lock_guard<std::mutex> lk(m_queueMutex);
        if (m_stoppingThread)
            return;
        ControlTask task;
        task.kind = ControlTask::TASK_PROCESS_EXITED;
        task.exitedGeneration = generation;
        m_queue.push_back(std::move(task));
    }
    m_queueCv.notify_all();
}

uint64_t CoreManager::CurrentGenerationForTest() const
{
    std::lock_guard<std::mutex> lk(m_stateMutex);
    return m_generation;
}

VOID CALLBACK CoreManager::OnProcessWaitCallback(PVOID context, BOOLEAN /*timedOut*/)
{
    WaitContext* ctx = static_cast<WaitContext*>(context);
    if (!ctx || !ctx->manager)
        return;
    CoreManager* mgr = ctx->manager;
    const uint64_t gen = ctx->generation;
    {
        std::lock_guard<std::mutex> lk(mgr->m_queueMutex);
        if (mgr->m_stoppingThread)
            return;
        ControlTask task;
        task.kind = ControlTask::TASK_PROCESS_EXITED;
        task.exitedGeneration = gen;
        mgr->m_queue.push_back(std::move(task));
    }
    mgr->m_queueCv.notify_all();
}

void CoreManager::RegisterExitWaitLocked(HANDLE processHandle, uint64_t generation)
{
    UnregisterExitWait();
    if (!processHandle)
        return;

    m_waitContext.reset(new WaitContext{ this, generation });
    if (!RegisterWaitForSingleObject(
            &m_waitHandle,
            processHandle,
            &CoreManager::OnProcessWaitCallback,
            m_waitContext.get(),
            INFINITE,
            WT_EXECUTEONLYONCE))
    {
        m_waitHandle = NULL;
        m_waitContext.reset();
    }
}

void CoreManager::UnregisterExitWait()
{
    if (m_waitHandle)
    {
        UnregisterWaitEx(m_waitHandle, INVALID_HANDLE_VALUE);
        m_waitHandle = NULL;
    }
    m_waitContext.reset();
}

void CoreManager::ControlThreadLoop()
{
    for (;;)
    {
        ControlTask task;
        {
            std::unique_lock<std::mutex> lk(m_queueMutex);
            m_queueCv.wait(lk, [this]() { return !m_queue.empty(); });
            task = std::move(m_queue.front());
            m_queue.pop_front();
        }

        if (task.kind == ControlTask::TASK_START_OR_SWITCH)
        {
            m_cancelBackoff.store(false);
            OperationResult result = HandleStartOrSwitch(task.profileName, task.target);
            if (task.promise)
                task.promise->set_value(result);
            if (task.asyncCallback)
                task.asyncCallback(result);
        }
        else if (task.kind == ControlTask::TASK_STOP)
        {
            HandleStop(false);
            if (task.promise)
            {
                OperationResult r;
                r.ok = true;
                task.promise->set_value(r);
            }
        }
        else if (task.kind == ControlTask::TASK_SHUTDOWN)
        {
            HandleStop(true);
            if (task.promise)
            {
                OperationResult r;
                r.ok = true;
                task.promise->set_value(r);
            }
            return;
        }
        else if (task.kind == ControlTask::TASK_PROCESS_EXITED)
        {
            HandleUnexpectedExit(task.exitedGeneration);
        }
        else if (task.kind == ControlTask::TASK_RENAME_PROFILE)
        {
            {
                std::lock_guard<std::mutex> lock(m_stateMutex);
                if (m_activeProfileName != task.profileName) continue;
                m_activeProfileName = std::move(task.renamedProfile);
            }
            PersistSessionState();
        }
    }
}

bool CoreManager::ValidateTarget(const CoreTarget& target, ValidationError& error) const
{
    if (target.kind == CoreTarget::Kind::Vmess)
        return ValidateNode(target.vmessNode, error);
    if (target.kind == CoreTarget::Kind::Chain)
    {
        if (target.chain.size() >= 2 && !target.chainIdentity.empty())
            return true;
        error.code = "profile.chain_invalid_hop";
        return false;
    }

    if (target.subscriptionCachePathUtf8.empty())
    {
        error.field = "subscriptionCache";
        error.code = "sub.err_cache_missing";
        return false;
    }
    if (target.subscriptionNodeName.empty())
    {
        error.field = "subscriptionNode";
        error.code = "sub.err_no_node";
        return false;
    }
    return true;
}

bool CoreManager::BuildTargetConfig(
    const CoreTarget& target,
    const SessionEndpoint& endpoint,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error) const
{
    if (target.kind == CoreTarget::Kind::Vmess)
    {
        return BuildMihomoVmessConfig(
            target.vmessNode, endpoint.port, endpoint.user, endpoint.pass,
            apiPort, apiSecret, outConfig, error);
    }
    if (target.kind == CoreTarget::Kind::Chain)
        return BuildMihomoChainConfig(target.chain, endpoint.port, endpoint.user, endpoint.pass,
            apiPort, apiSecret, outConfig, error);
    return BuildMihomoSubscriptionConfig(
        target.subscriptionCachePathUtf8, endpoint.port, endpoint.user, endpoint.pass,
        apiPort, apiSecret, outConfig, error);
}

bool CoreManager::VerifyChain(uint16_t apiPort, const std::string& apiSecret, const CoreTarget& target)
{
    for (size_t i = 0; i < target.chain.size(); ++i)
        if (!m_backend->CheckSingleSelection(apiPort, apiSecret, ChainPolicyName(i), ChainMemberName(target.chain[i], i)))
            return false;
    return true;
}

void CoreManager::RestoreCoreAfterChainFailure(const CoreTarget& previous, const SessionEndpoint& endpoint,
    uint16_t apiPort, const std::string& apiSecret)
{
    // A timed-out PUT might still be running. Stop that instance before restoring.
    UnregisterExitWait();
    m_backend->Stop();
    std::string log, errorCode, errorDetail;
    if (!TryLaunchCore(previous, endpoint, apiPort, apiSecret, log, errorCode, errorDetail))
    {
        UpdateState(CoreState::Failed, errorCode, errorDetail);
        return;
    }
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(m_stateMutex);
        m_lastLog = log;
        generation = ++m_generation;
    }
    RegisterExitWaitLocked(m_backend->ProcessHandle(), generation);
}

void CoreManager::CleanupRuntimeArtifacts()
{
    if (m_options.runtimeDir.empty())
        return;
    RemoveFileIfExists(JoinPath(m_options.runtimeDir, L"bootstrap.yaml"));
}

bool CoreManager::TryLaunchCore(
    const CoreTarget& target,
    const SessionEndpoint& endpoint,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outCoreLog,
    std::string& outErrorCode,
    std::string& outErrorDetail)
{
    outCoreLog.clear();
    outErrorCode.clear();
    outErrorDetail.clear();

    std::string bootstrapConfig;
    ValidationError valErr;
    if (!BuildMihomoBootstrapConfig(
            endpoint.port, endpoint.user, endpoint.pass, apiPort, apiSecret, bootstrapConfig, valErr))
    {
        outErrorCode = valErr.code;
        outErrorDetail = valErr.field;
        return false;
    }

    std::string fullConfig;
    if (!BuildTargetConfig(target, endpoint, apiPort, apiSecret, fullConfig, valErr))
    {
        outErrorCode = valErr.code;
        outErrorDetail = valErr.field;
        return false;
    }

    if (!EnsureDirectoryTree(m_options.runtimeDir))
    {
        outErrorCode = "vmess.err_core_start";
        outErrorDetail = "Failed to create mihomo runtime directory.";
        return false;
    }

    const std::wstring bootstrapPath = JoinPath(m_options.runtimeDir, L"bootstrap.yaml");
    if (!WriteTextFileUtf8(bootstrapPath, bootstrapConfig))
    {
        outErrorCode = "vmess.err_core_start";
        outErrorDetail = "Failed to write mihomo bootstrap configuration.";
        return false;
    }

    if (!m_backend->Start(m_options.coreExePath, m_options.runtimeDir, bootstrapPath))
    {
        RemoveFileIfExists(bootstrapPath);
        outCoreLog = m_backend->RecentLog();
        outErrorCode = "vmess.err_core_start";
        outErrorDetail = "Failed to spawn mihomo.exe.";
        return false;
    }

    if (!m_backend->WaitReady(endpoint.port, apiPort, apiSecret, m_options.readyTimeoutMs))
    {
        outCoreLog = m_backend->RecentLog();
        m_backend->Stop();
        RemoveFileIfExists(bootstrapPath);
        outErrorCode = IsPortBindErrorLog(outCoreLog) ? "vmess.err_port_in_use" : "vmess.err_core_timeout";
        outErrorDetail = outCoreLog.empty() ? "Core did not become ready before timeout." : outCoreLog;
        return false;
    }

    std::string reloadErr;
    if (!m_backend->ReloadConfig(apiPort, apiSecret, fullConfig, reloadErr))
    {
        outCoreLog = m_backend->RecentLog();
        m_backend->Stop();
        RemoveFileIfExists(bootstrapPath);
        outErrorCode = "vmess.err_config_test";
        outErrorDetail = reloadErr.empty() ? "Failed to apply mihomo runtime configuration." : reloadErr;
        return false;
    }

    if (target.kind == CoreTarget::Kind::Subscription && !target.subscriptionNodeName.empty())
    {
        std::string selectErr;
        if (!m_backend->SelectProxy(apiPort, apiSecret, kSelectGroupName, target.subscriptionNodeName, selectErr))
        {
            outCoreLog = m_backend->RecentLog();
            m_backend->Stop();
            RemoveFileIfExists(bootstrapPath);
            outErrorCode = "sub.err_select_node";
            outErrorDetail = selectErr.empty() ? "Failed to select subscription node." : selectErr;
            return false;
        }
    }
    if (target.kind == CoreTarget::Kind::Chain && !VerifyChain(apiPort, apiSecret, target))
    {
        outCoreLog = m_backend->RecentLog();
        m_backend->Stop();
        RemoveFileIfExists(bootstrapPath);
        outErrorCode = "profile.chain_verify_failed";
        return false;
    }

    outCoreLog = m_backend->RecentLog();
    return true;
}

OperationResult CoreManager::HandleStartOrSwitch(const std::string& profileName, const CoreTarget& target)
{
    OperationResult result;

    // 1. Validate target fields before touching any running core.
    ValidationError valErr;
    if (!ValidateTarget(target, valErr))
    {
        result.ok = false;
        result.errorCode = valErr.code;
        result.errorDetail = valErr.field;
        return result;
    }

    // 2. Verify core binary exists & matches optional SHA-256.
    std::string verifyErr;
    if (!m_backend->VerifyBinary(m_options.coreExePath, m_options.expectedCoreSha256, verifyErr))
    {
        result.ok = false;
        result.errorCode = "vmess.err_core_missing";
        result.errorDetail = verifyErr;
        if (!m_backend->IsRunning())
            UpdateState(CoreState::Failed, result.errorCode, result.errorDetail);
        return result;
    }

    // 3. Determine session endpoint and whether core is currently alive.
    SessionEndpoint previousEndpoint;
    uint16_t existingApiPort = 0;
    std::string existingApiSecret;
    bool hadRunningCore = false;
    bool hasActiveTarget = false;
    std::string activeProfile;
    CoreTarget activeTarget;
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        previousEndpoint = m_endpoint;
        existingApiPort = m_apiPort;
        existingApiSecret = m_apiSecret;
        hasActiveTarget = m_hasActiveTarget;
        activeTarget = m_activeTarget;
        activeProfile = m_activeProfileName;
        hadRunningCore = (m_state == CoreState::Ready && m_backend->IsRunning() && existingApiPort != 0 && !existingApiSecret.empty());
    }

    // 4. Hot-switch while mihomo is already running (without restarting process or changing SOCKS5 endpoint!).
    if (hadRunningCore && previousEndpoint.IsValid())
    {
        const bool sameRecoveryTarget = target.recoverConnections && !target.forceReload && hasActiveTarget &&
            activeProfile == profileName && activeTarget.kind == target.kind &&
            (target.kind == CoreTarget::Kind::Subscription
                ? (activeTarget.subscriptionCachePathUtf8 == target.subscriptionCachePathUtf8 &&
                   activeTarget.subscriptionNodeName == target.subscriptionNodeName)
                : target.kind == CoreTarget::Kind::Chain
                    ? activeTarget.chainIdentity == target.chainIdentity
                    : SerializeNodeJson(activeTarget.vmessNode) == SerializeNodeJson(target.vmessNode));
        if (sameRecoveryTarget)
        {
            std::string error;
            if (m_backend->WaitReady(previousEndpoint.port, existingApiPort, existingApiSecret, m_options.readyTimeoutMs) &&
                (target.kind != CoreTarget::Kind::Chain || VerifyChain(existingApiPort, existingApiSecret, target)) &&
                (target.kind != CoreTarget::Kind::Subscription ||
                 m_backend->SelectProxy(existingApiPort, existingApiSecret, kSelectGroupName, target.subscriptionNodeName, error)) &&
                m_backend->CloseAllConnections(existingApiPort, existingApiSecret, error))
            {
                result.ok = true;
                result.endpoint = previousEndpoint;
                return result;
            }
            HandleStop(false);
            CoreTarget restart = target;
            restart.recoverConnections = false;
            return HandleStartOrSwitch(profileName, restart);
        }
        // 4a. Same subscription -> switch active proxy in PL-SELECT via PUT /proxies/PL-SELECT,
        //     and close existing connections on node change so persistent TCP/QUIC sessions switch immediately.
        if (hasActiveTarget &&
            !target.forceReload &&
            activeTarget.kind == CoreTarget::Kind::Subscription &&
            target.kind == CoreTarget::Kind::Subscription &&
            activeTarget.subscriptionCachePathUtf8 == target.subscriptionCachePathUtf8)
        {
            const bool nodeChanged = (activeTarget.subscriptionNodeName != target.subscriptionNodeName);
            std::string selectErr;
            if (!m_backend->SelectProxy(existingApiPort, existingApiSecret, kSelectGroupName, target.subscriptionNodeName, selectErr))
            {
                result.ok = false;
                result.errorCode = "sub.err_select_node";
                result.errorDetail = selectErr;
                return result;
            }
            if (nodeChanged)
            {
                std::string closeErr;
                m_backend->CloseAllConnections(existingApiPort, existingApiSecret, closeErr);
            }

            {
                std::lock_guard<std::mutex> lk(m_stateMutex);
                m_activeTarget = target;
                m_activeTarget.forceReload = false;
                m_activeTarget.recoverConnections = false;
                m_activeProfileName = profileName;
                m_wasCoreRunning = true;
                m_lastEndpointChanged = false;
                m_lastAffectedProcesses.clear();
                m_lastErrorCode.clear();
                m_lastErrorDetail.clear();
                m_lastLog = m_backend->RecentLog();
            }
            PersistSessionState();
            NotifyState();

            result.ok = true;
            result.endpointChanged = false;
            result.endpoint = previousEndpoint;
            result.coreLog = m_backend->RecentLog();
            return result;
        }

        // 4b. Different subscription or Sub <-> VMess or VMess -> VMess:
        // Pre-validate with `mihomo -t`, then reload via PUT /configs?force=true without restarting core.
        std::string fullConfig;
        if (!BuildTargetConfig(target, previousEndpoint, existingApiPort, existingApiSecret, fullConfig, valErr))
        {
            result.ok = false;
            result.errorCode = valErr.code;
            result.errorDetail = valErr.field;
            return result;
        }

        std::string testLog;
        if (!m_backend->TestConfig(m_options.coreExePath, m_options.runtimeDir, fullConfig, testLog))
        {
            result.ok = false;
            result.errorCode = "vmess.err_config_test";
            result.errorDetail = testLog.empty() ? "Core configuration test failed." : testLog;
            result.coreLog = testLog;
            {
                std::lock_guard<std::mutex> lk(m_stateMutex);
                m_lastErrorCode = result.errorCode;
                m_lastErrorDetail = result.errorDetail;
                if (!testLog.empty())
                    m_lastLog = testLog;
            }
            NotifyState();
            return result;
        }

        std::string reloadErr;
        const bool chainChange = hasActiveTarget && (target.kind == CoreTarget::Kind::Chain ||
            activeTarget.kind == CoreTarget::Kind::Chain);
        if (!m_backend->ReloadConfig(existingApiPort, existingApiSecret, fullConfig, reloadErr))
        {
            result.ok = false;
            result.errorCode = "vmess.err_config_test";
            result.errorDetail = reloadErr.empty() ? "Failed to hot-reload core configuration." : reloadErr;
            result.coreLog = m_backend->RecentLog();
            if (chainChange)
                RestoreCoreAfterChainFailure(activeTarget, previousEndpoint, existingApiPort, existingApiSecret);
            return result;
        }

        if (target.kind == CoreTarget::Kind::Subscription && !target.subscriptionNodeName.empty())
        {
            std::string selectErr;
            if (!m_backend->SelectProxy(existingApiPort, existingApiSecret, kSelectGroupName, target.subscriptionNodeName, selectErr))
            {
                result.ok = false;
                result.errorCode = "sub.err_select_node";
                result.errorDetail = selectErr;
                result.coreLog = m_backend->RecentLog();
                if (chainChange)
                    RestoreCoreAfterChainFailure(activeTarget, previousEndpoint, existingApiPort, existingApiSecret);
                return result;
            }
        }
        if (target.kind == CoreTarget::Kind::Chain && !VerifyChain(existingApiPort, existingApiSecret, target))
        {
            result.errorCode = "profile.chain_verify_failed";
            result.coreLog = m_backend->RecentLog();
            if (chainChange)
                RestoreCoreAfterChainFailure(activeTarget, previousEndpoint, existingApiPort, existingApiSecret);
            else
            {
                HandleStop(false);
                UpdateState(CoreState::Failed, result.errorCode, {});
            }
            return result;
        }

        {
            std::string closeErr;
            m_backend->CloseAllConnections(existingApiPort, existingApiSecret, closeErr);
        }

        {
            std::lock_guard<std::mutex> lk(m_stateMutex);
            m_hasActiveTarget = true;
            m_activeTarget = target;
            m_activeTarget.forceReload = false;
            m_activeTarget.recoverConnections = false;
            m_activeProfileName = profileName;
            m_wasCoreRunning = true;
            m_lastEndpointChanged = false;
            m_lastAffectedProcesses.clear();
            m_lastErrorCode.clear();
            m_lastErrorDetail.clear();
            m_lastLog = m_backend->RecentLog();
        }
        PersistSessionState();
        NotifyState();

        result.ok = true;
        result.endpointChanged = false;
        result.endpoint = previousEndpoint;
        result.coreLog = m_backend->RecentLog();
        return result;
    }

    // 5. Cold start: allocate SOCKS5 endpoint (prefer persisted endpoint) and fresh API controller port/secret.
    SessionEndpoint candidate = previousEndpoint;
    bool allocatedFreshInitially = false;
    if (!candidate.IsValid())
    {
        const uint16_t port = m_backend->AllocateFreePort();
        if (port == 0 || !SessionEndpointStore::GenerateFreshEndpoint(port, candidate))
        {
            result.ok = false;
            result.errorCode = "vmess.err_port_alloc";
            result.errorDetail = "Failed to allocate local loopback port or credentials.";
            UpdateState(CoreState::Failed, result.errorCode, result.errorDetail);
            return result;
        }
        allocatedFreshInitially = true;
    }

    uint16_t apiPort = m_backend->AllocateFreePort();
    std::string apiSecret;
    if (apiPort == 0 || apiPort == candidate.port || !GenerateRandomHex(16, apiSecret))
    {
        if (apiPort == candidate.port)
            apiPort = m_backend->AllocateFreePort();
        if (apiPort == 0 || apiPort == candidate.port || apiSecret.empty())
        {
            result.ok = false;
            result.errorCode = "vmess.err_port_alloc";
            result.errorDetail = "Failed to allocate local controller port or secret.";
            UpdateState(CoreState::Failed, result.errorCode, result.errorDetail);
            return result;
        }
    }

    UpdateState(CoreState::Starting);
    UnregisterExitWait();
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        ++m_generation;
    }
    m_backend->Stop();

    // 6. Launch with port-conflict fallback.
    bool launched = false;
    std::string coreLog, errCode, errDetail;
    bool endpointChanged = false;

    for (int attempt = 0; attempt < m_options.maxPortAllocAttempts; ++attempt)
    {
        if (TryLaunchCore(target, candidate, apiPort, apiSecret, coreLog, errCode, errDetail))
        {
            launched = true;
            break;
        }

        if (errCode != "vmess.err_port_in_use" || attempt + 1 >= m_options.maxPortAllocAttempts)
            break;

        const uint16_t newSocksPort = m_backend->AllocateFreePort();
        SessionEndpoint replacement;
        if (newSocksPort == 0 || !SessionEndpointStore::GenerateFreshEndpoint(newSocksPort, replacement))
            break;
        const uint16_t newApiPort = m_backend->AllocateFreePort();
        if (newApiPort == 0 || newApiPort == newSocksPort)
            break;

        candidate = replacement;
        apiPort = newApiPort;
        endpointChanged = previousEndpoint.IsValid() &&
                          (candidate.port != previousEndpoint.port ||
                           candidate.user != previousEndpoint.user ||
                           candidate.pass != previousEndpoint.pass);
    }

    if (!launched)
    {
        CleanupRuntimeArtifacts();
        {
            std::lock_guard<std::mutex> lk(m_stateMutex);
            m_lastLog = coreLog;
            m_wasCoreRunning = false;
            m_apiPort = 0;
            m_apiSecret.clear();
        }
        UpdateState(CoreState::Failed, errCode, errDetail);
        PersistSessionState();

        result.ok = false;
        result.errorCode = errCode;
        result.errorDetail = errDetail;
        result.coreLog = coreLog;
        return result;
    }

    // 7. Success: register process exit wait, detect affected processes if endpoint changed, persist.
    std::vector<TrackedProcess> affected;
    uint64_t newGen = 0;
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        if (!allocatedFreshInitially && endpointChanged)
        {
            PruneAliveProcesses(m_trackedProcesses);
            affected = m_trackedProcesses;
            m_trackedProcesses.clear();
        }
        m_endpoint = candidate;
        m_apiPort = apiPort;
        m_apiSecret = apiSecret;
        m_hasActiveTarget = true;
        m_activeTarget = target;
        m_activeTarget.forceReload = false;
        m_activeTarget.recoverConnections = false;
        m_activeProfileName = profileName;
        m_wasCoreRunning = true;
        m_lastEndpointChanged = endpointChanged;
        m_lastAffectedProcesses = affected;
        m_lastLog = coreLog;
        m_lastErrorCode.clear();
        m_lastErrorDetail.clear();
        m_state = CoreState::Ready;
        newGen = ++m_generation;
    }

    RegisterExitWaitLocked(m_backend->ProcessHandle(), newGen);
    PersistSessionState();
    NotifyState();

    result.ok = true;
    result.endpointChanged = endpointChanged;
    result.endpoint = candidate;
    result.coreLog = coreLog;
    result.affectedProcesses = affected;
    return result;
}

void CoreManager::HandleStop(bool preserveRunningFlag)
{
    UnregisterExitWait();
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        ++m_generation;
    }
    m_backend->Stop();
    CleanupRuntimeArtifacts();
    const std::string finalLog = m_backend->RecentLog();
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        if (!preserveRunningFlag)
            m_wasCoreRunning = false;
        if (m_activeTarget.kind == CoreTarget::Kind::Chain)
        {
            m_activeTarget = {};
            m_hasActiveTarget = false;
        }
        m_apiPort = 0;
        m_apiSecret.clear();
        if (!finalLog.empty())
            m_lastLog = finalLog;
        m_lastErrorCode.clear();
        m_lastErrorDetail.clear();
        m_state = CoreState::Stopped;
    }
    PersistSessionState();
    NotifyState();
}

void CoreManager::HandleUnexpectedExit(uint64_t generation)
{
    CoreTarget targetCopy;
    SessionEndpoint endpointCopy;
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        if (generation != m_generation || m_state != CoreState::Ready || !m_hasActiveTarget)
            return;
        targetCopy = m_activeTarget;
        endpointCopy = m_endpoint;
    }

    UnregisterExitWait();
    const std::string crashLog = m_backend->RecentLog();
    m_backend->Stop();
    CleanupRuntimeArtifacts();

    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        if (!crashLog.empty())
            m_lastLog = crashLog;
        m_apiPort = 0;
        m_apiSecret.clear();
    }
    UpdateState(CoreState::Restarting, "vmess.err_core_crashed", crashLog);

    std::string coreLog, errCode, errDetail;
    const size_t maxRetries = m_options.restartBackoffMs.empty() ? 3 : m_options.restartBackoffMs.size();

    for (size_t attempt = 0; attempt < maxRetries; ++attempt)
    {
        const DWORD delayMs = attempt < m_options.restartBackoffMs.size()
            ? m_options.restartBackoffMs[attempt] : 1000;

        if (delayMs > 0)
        {
            std::unique_lock<std::mutex> lk(m_queueMutex);
            m_queueCv.wait_for(lk, std::chrono::milliseconds(delayMs), [this]() {
                return m_stoppingThread || m_cancelBackoff.load();
            });
            if (m_stoppingThread || m_cancelBackoff.load())
                return;
        }

        const uint16_t apiPort = m_backend->AllocateFreePort();
        std::string apiSecret;
        if (apiPort == 0 || apiPort == endpointCopy.port || !GenerateRandomHex(16, apiSecret))
        {
            errCode = "vmess.err_port_alloc";
            errDetail = "Failed to allocate controller port during restart.";
            continue;
        }

        if (TryLaunchCore(targetCopy, endpointCopy, apiPort, apiSecret, coreLog, errCode, errDetail))
        {
            uint64_t newGen = 0;
            {
                std::lock_guard<std::mutex> lk(m_stateMutex);
                m_apiPort = apiPort;
                m_apiSecret = apiSecret;
                m_lastLog = coreLog;
                m_lastErrorCode.clear();
                m_lastErrorDetail.clear();
                m_state = CoreState::Ready;
                m_wasCoreRunning = true;
                newGen = ++m_generation;
            }
            RegisterExitWaitLocked(m_backend->ProcessHandle(), newGen);
            PersistSessionState();
            NotifyState();
            return;
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        if (!coreLog.empty())
            m_lastLog = coreLog;
    }
    UpdateState(CoreState::Failed, errCode.empty() ? "vmess.err_restart_exhausted" : errCode, errDetail);
}

void CoreManager::UpdateState(CoreState state, const std::string& errCode, const std::string& errDetail)
{
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        m_state = state;
        m_lastErrorCode = errCode;
        m_lastErrorDetail = errDetail;
    }
    NotifyState();
}

void CoreManager::PersistSessionState()
{
    std::lock_guard<std::mutex> writeLock(m_persistMutex);
    PersistedSessionState persisted;
    {
        std::lock_guard<std::mutex> lk(m_stateMutex);
        persisted.endpoint = m_endpoint;
        persisted.wasCoreRunning = m_wasCoreRunning;
        persisted.autoRecoverOnStartup = m_autoRecoverOnStartup;
        persisted.lastProfileName = m_activeProfileName;
        persisted.trackedProcesses = m_trackedProcesses;
    }
    m_store.Save(persisted);
}

void CoreManager::NotifyState()
{
    StateCallback cb;
    {
        std::lock_guard<std::mutex> lk(m_callbackMutex);
        cb = m_stateCallback;
    }
    if (cb)
        cb(GetSnapshot());
}

} // namespace Vmess
