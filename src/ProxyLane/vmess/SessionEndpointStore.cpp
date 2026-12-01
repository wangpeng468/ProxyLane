#include "SessionEndpointStore.h"
#include "CoreCrypto.h"

#include "../../../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace Vmess
{
namespace
{

using nlohmann::json;

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty())
        return std::string();
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), NULL, 0, NULL, NULL);
    if (len <= 0)
        return std::string();
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], len, NULL, NULL);
    return out;
}

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty())
        return std::wstring();
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), NULL, 0);
    if (len <= 0)
        return std::wstring();
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

HANDLE OpenProcessForQuery(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    return h;
}

ULONGLONG FileTimeToU64(const FILETIME& ft)
{
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart;
}

void EnsureParentDirectory(const std::wstring& filePath)
{
    const size_t slash = filePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos)
        return;
    const std::wstring dir = filePath.substr(0, slash);
    CreateDirectoryW(dir.c_str(), NULL);
}

} // namespace

bool QueryProcessCreateTime(DWORD pid, ULONGLONG& outCreateTime)
{
    outCreateTime = 0;
    if (pid == 0)
        return false;
    HANDLE h = OpenProcessForQuery(pid);
    if (!h)
        return false;
    FILETIME createFt = {}, exitFt = {}, kernelFt = {}, userFt = {};
    const BOOL ok = GetProcessTimes(h, &createFt, &exitFt, &kernelFt, &userFt);
    CloseHandle(h);
    if (!ok)
        return false;
    outCreateTime = FileTimeToU64(createFt);
    return outCreateTime != 0;
}

bool IsTrackedProcessAlive(const TrackedProcess& proc)
{
    if (proc.pid == 0 || proc.createTime == 0)
        return false;
    HANDLE h = OpenProcessForQuery(proc.pid);
    if (!h)
        return false;
    DWORD exitCode = 0;
    FILETIME createFt = {}, exitFt = {}, kernelFt = {}, userFt = {};
    const bool alive =
        GetExitCodeProcess(h, &exitCode) &&
        exitCode == STILL_ACTIVE &&
        GetProcessTimes(h, &createFt, &exitFt, &kernelFt, &userFt) &&
        FileTimeToU64(createFt) == proc.createTime;
    CloseHandle(h);
    return alive;
}

void PruneAliveProcesses(std::vector<TrackedProcess>& processes)
{
    processes.erase(
        std::remove_if(processes.begin(), processes.end(),
            [](const TrackedProcess& proc) { return !IsTrackedProcessAlive(proc); }),
        processes.end());
}

SessionEndpointStore::SessionEndpointStore(std::wstring filePath)
    : m_filePath(std::move(filePath))
{
}

bool SessionEndpointStore::GenerateFreshEndpoint(uint16_t port, SessionEndpoint& outEndpoint)
{
    if (port == 0)
        return false;
    std::string user, pass;
    if (!GenerateRandomHex(16, user) || !GenerateRandomHex(16, pass))
        return false;
    outEndpoint.port = port;
    outEndpoint.user = user;
    outEndpoint.pass = pass;
    return true;
}

bool SessionEndpointStore::Load(PersistedSessionState& outState) const
{
    outState = PersistedSessionState();
    if (m_filePath.empty())
        return false;

    std::ifstream file(m_filePath.c_str(), std::ios::in | std::ios::binary);
    if (!file.is_open())
        return false;

    std::ostringstream ss;
    ss << file.rdbuf();
    const std::string content = ss.str();
    if (content.empty())
        return false;

    json root;
    try
    {
        root = json::parse(content);
    }
    catch (...)
    {
        return false;
    }
    if (!root.is_object())
        return false;

    if (root.contains("port") && root["port"].is_number_unsigned())
    {
        const unsigned long long p = root["port"].get<unsigned long long>();
        if (p > 0 && p <= 65535)
            outState.endpoint.port = static_cast<uint16_t>(p);
    }

    if (root.contains("creds_dpapi") && root["creds_dpapi"].is_string())
    {
        std::string plainCreds;
        if (DpapiUnprotectBase64(root["creds_dpapi"].get<std::string>(), plainCreds))
        {
            try
            {
                json creds = json::parse(plainCreds);
                if (creds.is_object())
                {
                    if (creds.contains("user") && creds["user"].is_string())
                        outState.endpoint.user = creds["user"].get<std::string>();
                    if (creds.contains("pass") && creds["pass"].is_string())
                        outState.endpoint.pass = creds["pass"].get<std::string>();
                }
            }
            catch (...)
            {
            }
            if (!plainCreds.empty())
                SecureZeroMemory(&plainCreds[0], plainCreds.size());
        }
    }

    if (root.contains("was_core_running") && root["was_core_running"].is_boolean())
        outState.wasCoreRunning = root["was_core_running"].get<bool>();
    if (root.contains("auto_recover") && root["auto_recover"].is_boolean())
        outState.autoRecoverOnStartup = root["auto_recover"].get<bool>();
    if (root.contains("last_profile") && root["last_profile"].is_string())
        outState.lastProfileName = root["last_profile"].get<std::string>();

    if (root.contains("processes") && root["processes"].is_array())
    {
        const json& arr = root["processes"];
        for (size_t i = 0; i < arr.size(); ++i)
        {
            const json& entry = arr[i];
            if (!entry.is_object())
                continue;
            if (!entry.contains("pid") || !entry["pid"].is_number_unsigned() ||
                !entry.contains("create_time") || !entry["create_time"].is_number_unsigned())
                continue;
            TrackedProcess proc;
            proc.pid = static_cast<DWORD>(entry["pid"].get<unsigned long long>());
            proc.createTime = entry["create_time"].get<unsigned long long>();
            if (entry.contains("name") && entry["name"].is_string())
                proc.name = Utf8ToWide(entry["name"].get<std::string>());
            outState.trackedProcesses.push_back(proc);
        }
    }

    return true;
}

bool SessionEndpointStore::Save(const PersistedSessionState& state) const
{
    if (m_filePath.empty())
        return false;

    json root = {
        { "version", 1 },
        { "port", state.endpoint.port },
        { "was_core_running", state.wasCoreRunning },
        { "auto_recover", state.autoRecoverOnStartup },
        { "last_profile", state.lastProfileName }
    };

    if (state.endpoint.IsValid())
    {
        json creds = {
            { "user", state.endpoint.user },
            { "pass", state.endpoint.pass }
        };
        std::string plainCreds = creds.dump();
        std::string protectedCreds;
        const bool ok = DpapiProtectBase64(plainCreds, protectedCreds);
        if (!plainCreds.empty())
            SecureZeroMemory(&plainCreds[0], plainCreds.size());
        if (!ok)
            return false;
        root["creds_dpapi"] = protectedCreds;
    }

    json procs = json::array();
    for (size_t i = 0; i < state.trackedProcesses.size(); ++i)
    {
        const TrackedProcess& p = state.trackedProcesses[i];
        procs.push_back({
            { "pid", static_cast<unsigned long long>(p.pid) },
            { "create_time", static_cast<unsigned long long>(p.createTime) },
            { "name", WideToUtf8(p.name) }
        });
    }
    root["processes"] = procs;

    const std::string serialized = root.dump(2);
    EnsureParentDirectory(m_filePath);

    const std::wstring tempPath = m_filePath + L".tmp";
    HANDLE file = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return false;

    DWORD written = 0;
    const BOOL ok =
        WriteFile(file, serialized.data(), static_cast<DWORD>(serialized.size()), &written, NULL) &&
        written == serialized.size() &&
        FlushFileBuffers(file);
    CloseHandle(file);

    if (!ok)
    {
        DeleteFileW(tempPath.c_str());
        return false;
    }

    if (!MoveFileExW(tempPath.c_str(), m_filePath.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        DeleteFileW(tempPath.c_str());
        return false;
    }

    return true;
}

} // namespace Vmess
