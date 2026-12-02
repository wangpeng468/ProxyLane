#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

namespace Vmess
{

// Allocates a free ephemeral loopback TCP port on 127.0.0.1. Returns 0 on failure.
uint16_t GetFreeLocalPort();

// Polls 127.0.0.1:socksPort (and optional controller API port) for readiness while monitoring hProcess for early exit.
bool WaitCoreReady(
    uint16_t socksPort,
    HANDLE hProcess,
    DWORD timeoutMs = 3000,
    uint16_t apiPort = 0,
    const std::string& apiSecret = std::string());

// Checks whether a core log indicates a port bind / address-in-use failure.
bool IsPortBindErrorLog(const std::string& logText);

// Resolves "<executableDir>\core\mihomo.exe".
std::wstring ResolveDefaultCorePath();

// Returns true if candidatePath matches the resolved full path of core\mihomo.exe.
bool IsCoreExecutablePath(const std::wstring& candidatePath);

// Verifies exePath exists and matches expectedSha256Hex (or sibling mihomo.exe.sha256 if present).
bool VerifyCoreBinary(
    const std::wstring& exePath,
    const std::string& expectedSha256Hex,
    std::string& outError);

// Ensures directory and all parent directories exist.
bool EnsureDirectoryTree(const std::wstring& dirPath);

// Removes a file if it exists (ignores missing file).
void RemoveFileIfExists(const std::wstring& filePath);

class CoreSidecar
{
public:
    CoreSidecar() = default;
    ~CoreSidecar();

    CoreSidecar(const CoreSidecar&) = delete;
    CoreSidecar& operator=(const CoreSidecar&) = delete;

    // Starts "<exePath> -d <runtimeDir> -f <configFilePath>" silently under a kill-on-close Job Object.
    bool Start(
        const std::wstring& exePath,
        const std::wstring& runtimeDir,
        const std::wstring& configFilePath,
        const std::wstring& safePaths = {});

    // Starts an arbitrary command line (primarily for unit tests with stub processes).
    // When safePaths is non-empty, injects SAFE_PATHS=<safePaths> into the child environment.
    bool StartWithCommandLine(
        const std::wstring& exePath,
        const std::wstring& commandLine,
        const std::wstring& workDir,
        const std::string& stdinPayload,
        const std::wstring& safePaths = std::wstring());

    // Validates config by writing a temporary file in runtimeDir and executing
    // "<exePath> -t -d <runtimeDir> -f <tempFile>", then immediately deleting the temp file.
    static bool TestConfig(
        const std::wstring& exePath,
        const std::wstring& runtimeDir,
        const std::string& configText,
        std::string& outLog,
        DWORD timeoutMs = 5000);

    // Kills the Job Object, waits for process exit so the port is released, and joins the log reader.
    void Stop();

    bool IsRunning() const;
    HANDLE ProcessHandle() const { return m_hProcess; }
    DWORD LastExitCode() const;
    std::string RecentLog() const;

private:
    void ReadLoop();
    static bool WriteAllToPipe(HANDLE pipe, const std::string& payload);

    static const size_t kMaxLogBytes = 16 * 1024;

    HANDLE m_hJob = NULL;
    HANDLE m_hProcess = NULL;
    HANDLE m_hStdOut = NULL;
    std::thread m_reader;
    mutable std::mutex m_logMutex;
    std::string m_log;
};

} // namespace Vmess
