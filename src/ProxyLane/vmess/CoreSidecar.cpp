#include "CoreSidecar.h"
#include "CoreCrypto.h"
#include "MihomoApi.h"

#include <ws2tcpip.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <fstream>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace Vmess
{
namespace
{

// Vista+ ProcThreadAttribute declarations for v141_xp / 7.1A SDK compatibility.
#ifndef PROC_THREAD_ATTRIBUTE_HANDLE_LIST
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x00020002
#endif
#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif

struct StartupInfoExCompat
{
    STARTUPINFOW StartupInfo;
    void* lpAttributeList;
};

typedef BOOL (WINAPI* PFN_InitializeProcThreadAttributeList)(void*, DWORD, DWORD, PSIZE_T);
typedef BOOL (WINAPI* PFN_UpdateProcThreadAttribute)(void*, DWORD, DWORD_PTR, PVOID, SIZE_T, PVOID, PSIZE_T);
typedef VOID (WINAPI* PFN_DeleteProcThreadAttributeList)(void*);

struct ProcThreadAttrApi
{
    PFN_InitializeProcThreadAttributeList init = NULL;
    PFN_UpdateProcThreadAttribute update = NULL;
    PFN_DeleteProcThreadAttributeList destroy = NULL;

    bool Available() const { return init && update && destroy; }
};

ProcThreadAttrApi LoadProcThreadAttrApi()
{
    ProcThreadAttrApi api;
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!kernel32)
        return api;
    api.init = reinterpret_cast<PFN_InitializeProcThreadAttributeList>(
        GetProcAddress(kernel32, "InitializeProcThreadAttributeList"));
    api.update = reinterpret_cast<PFN_UpdateProcThreadAttribute>(
        GetProcAddress(kernel32, "UpdateProcThreadAttribute"));
    api.destroy = reinterpret_cast<PFN_DeleteProcThreadAttributeList>(
        GetProcAddress(kernel32, "DeleteProcThreadAttributeList"));
    return api;
}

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

std::string ToLowerAscii(std::string s)
{
    for (size_t i = 0; i < s.size(); ++i)
        s[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    return s;
}

std::wstring NormalizeFullPath(const std::wstring& path)
{
    if (path.empty())
        return std::wstring();
    DWORD needed = GetFullPathNameW(path.c_str(), 0, NULL, NULL);
    if (needed == 0)
        return path;
    std::vector<wchar_t> buf(needed + 1, L'\0');
    DWORD len = GetFullPathNameW(path.c_str(), static_cast<DWORD>(buf.size()), &buf[0], NULL);
    if (len == 0 || len >= buf.size())
        return path;
    return std::wstring(&buf[0], len);
}

bool ReadSiblingSha256File(const std::wstring& exePath, std::string& outHex)
{
    outHex.clear();
    const std::wstring shaPath = exePath + L".sha256";
    std::ifstream file(shaPath.c_str(), std::ios::in | std::ios::binary);
    if (!file.is_open())
        return false;
    std::string token;
    file >> token;
    token = ToLowerAscii(token);
    if (token.size() != 64)
        return false;
    for (size_t i = 0; i < token.size(); ++i)
    {
        const char c = token[i];
        const bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!isHex)
            return false;
    }
    outHex = token;
    return true;
}

bool ProbeLoopbackTcpPort(uint16_t port)
{
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return false;

    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);

    bool connected = false;
    const int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc == 0)
    {
        connected = true;
    }
    else if (WSAGetLastError() == WSAEWOULDBLOCK)
    {
        fd_set writeSet;
        fd_set exceptSet;
        FD_ZERO(&writeSet);
        FD_ZERO(&exceptSet);
        FD_SET(s, &writeSet);
        FD_SET(s, &exceptSet);

        timeval tv = {};
        tv.tv_sec = 0;
        tv.tv_usec = 50 * 1000;
        if (select(0, NULL, &writeSet, &exceptSet, &tv) > 0 && FD_ISSET(s, &writeSet))
        {
            int soError = 0;
            int soLen = sizeof(soError);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &soLen) == 0 &&
                soError == 0)
            {
                connected = true;
            }
        }
    }
    closesocket(s);
    return connected;
}

bool WriteUtf8File(const std::wstring& path, const std::string& content)
{
    HANDLE hFile = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    const char* ptr = content.data();
    size_t left = content.size();
    bool ok = true;
    while (left > 0)
    {
        DWORD written = 0;
        const DWORD chunk = left > 65536 ? 65536 : static_cast<DWORD>(left);
        if (!WriteFile(hFile, ptr, chunk, &written, NULL) || written != chunk)
        {
            ok = false;
            break;
        }
        ptr += written;
        left -= written;
    }
    CloseHandle(hFile);
    return ok;
}

std::atomic<unsigned long> g_tempCounter{ 0 };

std::wstring ResolveDefaultSafePaths(const std::wstring& runtimeDir)
{
    if (runtimeDir.empty())
        return std::wstring();
    std::wstring clean = NormalizeFullPath(runtimeDir);
    while (clean.size() > 3 && (clean.back() == L'\\' || clean.back() == L'/'))
        clean.pop_back();
    const size_t slash = clean.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash == 0)
        return std::wstring();
    std::wstring parent = clean.substr(0, slash);
    if (parent.size() == 2 && parent[1] == L':')
        parent.push_back(L'\\');
    if (parent.back() != L'\\' && parent.back() != L'/')
        parent.push_back(L'\\');
    return NormalizeFullPath(parent + L"subscriptions");
}

bool BuildEnvironmentBlockWithSafePaths(const std::wstring& safePaths, std::vector<wchar_t>& outBlock)
{
    outBlock.clear();
    if (safePaths.empty())
        return false;

    LPWCH rawEnv = GetEnvironmentStringsW();
    if (!rawEnv)
        return false;

    std::vector<std::wstring> entries;
    const wchar_t* cur = rawEnv;
    while (*cur)
    {
        const size_t len = wcslen(cur);
        std::wstring entry(cur, len);
        cur += len + 1;

        // Skip existing SAFE_PATHS (keep leading '=C:=' hidden drive entries intact).
        const size_t eq = entry.find(L'=', 1);
        if (eq != std::wstring::npos)
        {
            const std::wstring key = entry.substr(0, eq);
            if (_wcsicmp(key.c_str(), L"SAFE_PATHS") == 0)
                continue;
        }
        entries.push_back(std::move(entry));
    }
    FreeEnvironmentStringsW(rawEnv);

    entries.push_back(L"SAFE_PATHS=" + safePaths);
    std::sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });

    for (size_t i = 0; i < entries.size(); ++i)
    {
        outBlock.insert(outBlock.end(), entries[i].begin(), entries[i].end());
        outBlock.push_back(L'\0');
    }
    outBlock.push_back(L'\0');
    return true;
}

} // namespace

uint16_t GetFreeLocalPort()
{
    ScopedWsa wsa;
    if (!wsa.Ok())
        return 0;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
        return 0;

    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    uint16_t port = 0;
    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0)
    {
        int len = sizeof(addr);
        if (getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len) == 0)
            port = ntohs(addr.sin_port);
    }
    closesocket(sock);
    return port;
}

bool WaitCoreReady(
    uint16_t socksPort,
    HANDLE hProcess,
    DWORD timeoutMs,
    uint16_t apiPort,
    const std::string& apiSecret)
{
    if (socksPort == 0 || !hProcess)
        return false;

    ScopedWsa wsa;
    if (!wsa.Ok())
        return false;

    const DWORD startTick = GetTickCount();
    for (;;)
    {
        if (WaitForSingleObject(hProcess, 0) == WAIT_OBJECT_0)
            return false;

        if (ProbeLoopbackTcpPort(socksPort))
        {
            if (apiPort == 0 || MihomoApi::CheckVersion(apiPort, apiSecret, 400))
                return WaitForSingleObject(hProcess, 0) == WAIT_TIMEOUT;
        }

        if (WaitForSingleObject(hProcess, 0) == WAIT_OBJECT_0)
            return false;

        const DWORD elapsed = GetTickCount() - startTick;
        if (elapsed >= timeoutMs)
            return false;

        const DWORD remaining = timeoutMs - elapsed;
        Sleep(remaining < 50 ? remaining : 50);
    }
}

bool IsPortBindErrorLog(const std::string& logText)
{
    const std::string lower = ToLowerAscii(logText);
    return lower.find("address already in use") != std::string::npos ||
           lower.find("only one usage of each socket address") != std::string::npos ||
           lower.find("bind:") != std::string::npos ||
           lower.find("failed to listen") != std::string::npos ||
           lower.find("listen error") != std::string::npos;
}

std::wstring ResolveDefaultCorePath()
{
    wchar_t modulePath[32768] = {};
    const DWORD len = GetModuleFileNameW(NULL, modulePath, static_cast<DWORD>(_countof(modulePath)));
    if (len == 0 || len >= _countof(modulePath))
        return std::wstring();
    std::wstring path(modulePath, len);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos)
        return L"core\\mihomo.exe";
    return NormalizeFullPath(path.substr(0, slash + 1) + L"core\\mihomo.exe");
}

bool IsCoreExecutablePath(const std::wstring& candidatePath)
{
    if (candidatePath.empty())
        return false;
    const std::wstring corePath = ResolveDefaultCorePath();
    if (corePath.empty())
        return false;
    const std::wstring normalizedCandidate = NormalizeFullPath(candidatePath);
    return _wcsicmp(normalizedCandidate.c_str(), corePath.c_str()) == 0;
}

bool VerifyCoreBinary(
    const std::wstring& exePath,
    const std::string& expectedSha256Hex,
    std::string& outError)
{
    outError.clear();
    if (exePath.empty())
    {
        outError = "Proxy core path is empty.";
        return false;
    }

    const DWORD attrs = GetFileAttributesW(exePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
    {
        outError = "core/mihomo.exe was not found.";
        return false;
    }

    std::string targetSha = ToLowerAscii(expectedSha256Hex);
    if (targetSha.empty())
        ReadSiblingSha256File(exePath, targetSha);

    if (!targetSha.empty())
    {
        std::string actualSha;
        if (!ComputeFileSha256Hex(exePath, actualSha))
        {
            outError = "Failed to compute SHA-256 of core/mihomo.exe.";
            return false;
        }
        if (actualSha != targetSha)
        {
            outError = "SHA-256 verification failed for core/mihomo.exe.";
            return false;
        }
    }

    return true;
}

bool EnsureDirectoryTree(const std::wstring& dirPath)
{
    if (dirPath.empty())
        return false;
    std::wstring clean = dirPath;
    while (clean.size() > 3 && (clean.back() == L'\\' || clean.back() == L'/'))
        clean.pop_back();

    const DWORD attrs = GetFileAttributesW(clean.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES)
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

    const size_t slash = clean.find_last_of(L"\\/");
    if (slash != std::wstring::npos && slash > 0)
    {
        const std::wstring parent = clean.substr(0, slash);
        if (parent.size() > 2 || (parent.size() == 2 && parent[1] != L':'))
            EnsureDirectoryTree(parent);
    }

    if (CreateDirectoryW(clean.c_str(), NULL))
        return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

void RemoveFileIfExists(const std::wstring& filePath)
{
    if (!filePath.empty())
        DeleteFileW(filePath.c_str());
}

CoreSidecar::~CoreSidecar()
{
    Stop();
}

bool CoreSidecar::WriteAllToPipe(HANDLE pipe, const std::string& payload)
{
    const char* p = payload.data();
    size_t left = payload.size();
    while (left > 0)
    {
        DWORD written = 0;
        const DWORD chunk = left > 65536 ? 65536 : static_cast<DWORD>(left);
        if (!WriteFile(pipe, p, chunk, &written, NULL) || written == 0)
            return false;
        p += written;
        left -= written;
    }
    return true;
}

bool CoreSidecar::Start(
    const std::wstring& exePath,
    const std::wstring& runtimeDir,
    const std::wstring& configFilePath,
    const std::wstring& safePaths)
{
    std::wstring cmd = L"\"" + exePath + L"\"";
    if (!runtimeDir.empty())
        cmd += L" -d \"" + runtimeDir + L"\"";
    cmd += L" -f \"" + configFilePath + L"\"";
    return StartWithCommandLine(exePath, cmd, runtimeDir, std::string(),
        safePaths.empty() ? ResolveDefaultSafePaths(runtimeDir) : safePaths);
}

bool CoreSidecar::StartWithCommandLine(
    const std::wstring& exePath,
    const std::wstring& commandLine,
    const std::wstring& workDir,
    const std::string& stdinPayload,
    const std::wstring& safePaths)
{
    Stop();

    {
        std::lock_guard<std::mutex> lk(m_logMutex);
        m_log.clear();
    }

    // 1. Create a kill-on-close Job Object.
    m_hJob = CreateJobObjectW(NULL, NULL);
    if (!m_hJob)
        return false;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(m_hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)))
    {
        Stop();
        return false;
    }

    // 2. Create anonymous pipes for stdin and merged stdout/stderr.
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE inR = NULL, inW = NULL, outR = NULL, outW = NULL;
    if (!CreatePipe(&inR, &inW, &sa, 0))
    {
        Stop();
        return false;
    }
    if (!CreatePipe(&outR, &outW, &sa, 0))
    {
        CloseHandle(inR);
        CloseHandle(inW);
        Stop();
        return false;
    }
    SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);

    // 3. Restrict inherited handles to {inR, outW} when ProcThreadAttributeList is supported.
    const ProcThreadAttrApi attrApi = LoadProcThreadAttrApi();
    StartupInfoExCompat siEx = {};
    siEx.StartupInfo.cb = sizeof(STARTUPINFOW);
    siEx.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    siEx.StartupInfo.hStdInput = inR;
    siEx.StartupInfo.hStdOutput = outW;
    siEx.StartupInfo.hStdError = outW;

    std::vector<BYTE> attrBuf;
    bool usingAttrList = false;
    HANDLE inheritList[2] = { inR, outW };
    if (attrApi.Available())
    {
        SIZE_T attrSize = 0;
        attrApi.init(NULL, 1, 0, &attrSize);
        if (attrSize > 0)
        {
            attrBuf.resize(attrSize);
            void* attrList = &attrBuf[0];
            if (attrApi.init(attrList, 1, 0, &attrSize))
            {
                if (attrApi.update(attrList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        inheritList, sizeof(inheritList), NULL, NULL))
                {
                    siEx.StartupInfo.cb = sizeof(StartupInfoExCompat);
                    siEx.lpAttributeList = attrList;
                    usingAttrList = true;
                }
                else
                {
                    attrApi.destroy(attrList);
                }
            }
        }
    }

    // 4. Create the child process suspended and windowless.
    PROCESS_INFORMATION pi = {};
    std::vector<wchar_t> mutableCmd(commandLine.begin(), commandLine.end());
    mutableCmd.push_back(L'\0');

    std::vector<wchar_t> envBlock;
    LPVOID lpEnv = NULL;
    DWORD creationFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
    if (usingAttrList)
        creationFlags |= EXTENDED_STARTUPINFO_PRESENT;
    if (!safePaths.empty() && BuildEnvironmentBlockWithSafePaths(safePaths, envBlock))
    {
        lpEnv = &envBlock[0];
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    LPCWSTR appName = exePath.empty() ? NULL : exePath.c_str();
    LPCWSTR cwd = workDir.empty() ? NULL : workDir.c_str();

    const BOOL created = CreateProcessW(
        appName,
        &mutableCmd[0],
        NULL,
        NULL,
        TRUE,
        creationFlags,
        lpEnv,
        cwd,
        &siEx.StartupInfo,
        &pi);

    if (usingAttrList)
        attrApi.destroy(siEx.lpAttributeList);
    CloseHandle(inR);
    CloseHandle(outW);

    if (!created)
    {
        CloseHandle(inW);
        CloseHandle(outR);
        Stop();
        return false;
    }

    // 5. Assign to Job Object before resuming; terminate immediately on failure.
    if (!AssignProcessToJobObject(m_hJob, pi.hProcess))
    {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(inW);
        CloseHandle(outR);
        Stop();
        return false;
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    m_hProcess = pi.hProcess;

    // 6. Start the stdout/stderr reader thread BEFORE writing stdin to avoid pipe deadlock.
    m_hStdOut = outR;
    m_reader = std::thread([this]() { ReadLoop(); });

    // 7. Write stdin payload and close the write end to deliver EOF.
    const bool writeOk = stdinPayload.empty() ? true : WriteAllToPipe(inW, stdinPayload);
    CloseHandle(inW);

    if (!writeOk)
    {
        Stop();
        return false;
    }

    return true;
}

bool CoreSidecar::TestConfig(
    const std::wstring& exePath,
    const std::wstring& runtimeDir,
    const std::string& configText,
    std::string& outLog,
    DWORD timeoutMs)
{
    outLog.clear();

    std::wstring tempDir = runtimeDir;
    if (tempDir.empty())
    {
        wchar_t buf[MAX_PATH] = {};
        GetTempPathW(_countof(buf), buf);
        tempDir = buf;
    }
    if (!EnsureDirectoryTree(tempDir))
    {
        outLog = "Failed to prepare runtime directory for config test.";
        return false;
    }

    const unsigned long seq = g_tempCounter.fetch_add(1) + 1;
    wchar_t fileName[128] = {};
    swprintf_s(fileName, L"test_%lu_%lu_%lu.yaml", GetCurrentProcessId(), GetTickCount(), seq);
    std::wstring tempPath = tempDir;
    if (tempPath.back() != L'\\' && tempPath.back() != L'/')
        tempPath.push_back(L'\\');
    tempPath += fileName;

    if (!WriteUtf8File(tempPath, configText))
    {
        outLog = "Failed to write temporary config file for validation.";
        return false;
    }

    CoreSidecar probe;
    std::wstring cmd = L"\"" + exePath + L"\" -t";
    if (!runtimeDir.empty())
        cmd += L" -d \"" + runtimeDir + L"\"";
    cmd += L" -f \"" + tempPath + L"\"";

    const bool started = probe.StartWithCommandLine(
        exePath, cmd, tempDir, std::string(), ResolveDefaultSafePaths(runtimeDir));
    if (!started)
    {
        RemoveFileIfExists(tempPath);
        outLog = "Failed to start mihomo.exe for config test.";
        return false;
    }

    const DWORD wait = WaitForSingleObject(probe.ProcessHandle(), timeoutMs);
    DWORD exitCode = 1;
    bool passed = false;
    if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(probe.ProcessHandle(), &exitCode))
    {
        passed = (exitCode == 0);
    }

    probe.Stop();
    RemoveFileIfExists(tempPath);

    outLog = probe.RecentLog();
    if (wait == WAIT_TIMEOUT)
    {
        if (!outLog.empty())
            outLog += "\n";
        outLog += "Config test timed out.";
        return false;
    }
    return passed;
}

void CoreSidecar::Stop()
{
    if (m_hJob)
    {
        CloseHandle(m_hJob);
        m_hJob = NULL;
    }
    if (m_hProcess)
    {
        WaitForSingleObject(m_hProcess, 2000);
        CloseHandle(m_hProcess);
        m_hProcess = NULL;
    }
    if (m_reader.joinable())
        m_reader.join();
    if (m_hStdOut)
    {
        CloseHandle(m_hStdOut);
        m_hStdOut = NULL;
    }
}

bool CoreSidecar::IsRunning() const
{
    return m_hProcess && WaitForSingleObject(m_hProcess, 0) == WAIT_TIMEOUT;
}

DWORD CoreSidecar::LastExitCode() const
{
    if (!m_hProcess)
        return 0;
    DWORD code = 0;
    if (!GetExitCodeProcess(m_hProcess, &code))
        return 0;
    return code;
}

std::string CoreSidecar::RecentLog() const
{
    std::lock_guard<std::mutex> lk(m_logMutex);
    return m_log;
}

void CoreSidecar::ReadLoop()
{
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(m_hStdOut, buf, sizeof(buf), &n, NULL) && n > 0)
    {
        std::lock_guard<std::mutex> lk(m_logMutex);
        m_log.append(buf, n);
        if (m_log.size() > kMaxLogBytes)
            m_log.erase(0, m_log.size() - kMaxLogBytes);
    }
}

} // namespace Vmess
