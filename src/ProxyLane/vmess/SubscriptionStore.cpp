#include "SubscriptionStore.h"
#include "CoreCrypto.h"
#include "CoreSidecar.h"
#include "VmessConfig.h"

#include "../../../third_party/nlohmann/json.hpp"
#include "../../../third_party/libyaml/include/yaml.h"

#include <wininet.h>
#pragma comment(lib, "wininet.lib")

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace Vmess
{
namespace
{

using nlohmann::json;

const size_t kMaxSubscriptionBytes = 5u * 1024u * 1024u;
const DWORD kSubscriptionTimeoutMs = 20000;
std::atomic<unsigned long> g_subTempCounter{ 0 };

std::string ToLowerAscii(std::string s)
{
    for (size_t i = 0; i < s.size(); ++i)
        s[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    return s;
}

std::string TrimAscii(const std::string& s)
{
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
        ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1])))
        --end;
    return s.substr(start, end - start);
}

std::wstring Utf8ToWide(const std::string& utf8)
{
    if (utf8.empty())
        return std::wstring();
    const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), NULL, 0);
    if (len <= 0)
        return std::wstring();
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), &out[0], len);
    return out;
}

std::string WideToUtf8(const std::wstring& wide)
{
    if (wide.empty())
        return std::string();
    const int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), NULL, 0, NULL, NULL);
    if (len <= 0)
        return std::string();
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), &out[0], len, NULL, NULL);
    return out;
}

bool WriteBytesToFile(const std::wstring& path, const std::string& data)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    const char* p = data.data();
    size_t left = data.size();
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

bool ReadFileLimited(const std::wstring& path, size_t maxBytes, std::string& outBody)
{
    outBody.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER fileSize = {};
    if (!GetFileSizeEx(h, &fileSize) || fileSize.QuadPart < 0 || static_cast<uint64_t>(fileSize.QuadPart) > maxBytes)
    {
        CloseHandle(h);
        return false;
    }

    outBody.resize(static_cast<size_t>(fileSize.QuadPart));
    size_t offset = 0;
    while (offset < outBody.size())
    {
        DWORD n = 0;
        const DWORD chunk = (outBody.size() - offset) > 65536 ? 65536 : static_cast<DWORD>(outBody.size() - offset);
        if (!ReadFile(h, &outBody[offset], chunk, &n, NULL) || n == 0)
        {
            CloseHandle(h);
            outBody.clear();
            return false;
        }
        offset += n;
    }
    CloseHandle(h);
    return true;
}

std::string NodeScalarText(const yaml_node_t* node)
{
    if (!node || node->type != YAML_SCALAR_NODE || !node->data.scalar.value)
        return std::string();
    return std::string(
        reinterpret_cast<const char*>(node->data.scalar.value),
        node->data.scalar.length);
}

bool ParsePortScalar(const std::string& s, uint16_t& outPort)
{
    const std::string trimmed = TrimAscii(s);
    if (trimmed.empty())
        return false;
    char* endPtr = nullptr;
    const long val = std::strtol(trimmed.c_str(), &endPtr, 10);
    if (!endPtr || *endPtr != '\0' || val <= 0 || val > 65535)
        return false;
    outPort = static_cast<uint16_t>(val);
    return true;
}

struct InternetHandleGuard
{
    HINTERNET handle = NULL;
    explicit InternetHandleGuard(HINTERNET h) : handle(h) {}
    ~InternetHandleGuard()
    {
        if (handle)
            InternetCloseHandle(handle);
    }
};

} // namespace

bool IsValidSubscriptionId(const std::string& id)
{
    if (id.empty() || id.size() > 64)
        return false;
    for (size_t i = 0; i < id.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(id[i]);
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') ||
                        c == '-' || c == '_';
        if (!ok)
            return false;
    }
    return true;
}

std::wstring GetSubscriptionCachePath(const std::wstring& configDir, const std::string& id)
{
    if (configDir.empty() || !IsValidSubscriptionId(id))
        return std::wstring();
    std::wstring path = configDir;
    if (path.back() != L'\\' && path.back() != L'/')
        path.push_back(L'\\');
    path += L"subscriptions\\";
    path += Utf8ToWide(id);
    path += L".yaml";
    return path;
}

void DeleteSubscriptionCache(const std::wstring& configDir, const std::string& id)
{
    const std::wstring cachePath = GetSubscriptionCachePath(configDir, id);
    if (!cachePath.empty())
        DeleteFileW(cachePath.c_str());
}

std::string SerializeSubscriptionJson(const SubscriptionConfig& sub)
{
    json obj = {
        { "id", sub.id },
        { "url", sub.url },
        { "selectedNode", sub.selectedNode },
        { "lastUpdate", sub.lastUpdate },
        { "lastResult", sub.lastResult }
    };
    if (sub.refreshPending)
        obj["refreshPending"] = true;
    return obj.dump();
}

bool DeserializeSubscriptionJson(const std::string& jsonText, SubscriptionConfig& outSub)
{
    json obj;
    try
    {
        obj = json::parse(jsonText);
    }
    catch (...)
    {
        return false;
    }
    if (!obj.is_object())
        return false;

    SubscriptionConfig sub;
    if (obj.contains("id") && obj["id"].is_string())
        sub.id = obj["id"].get<std::string>();
    if (obj.contains("url") && obj["url"].is_string())
        sub.url = obj["url"].get<std::string>();
    if (obj.contains("selectedNode") && obj["selectedNode"].is_string())
        sub.selectedNode = obj["selectedNode"].get<std::string>();
    if (obj.contains("lastUpdate") && obj["lastUpdate"].is_string())
        sub.lastUpdate = obj["lastUpdate"].get<std::string>();
    if (obj.contains("lastResult") && obj["lastResult"].is_string())
        sub.lastResult = obj["lastResult"].get<std::string>();
    if (obj.contains("refreshPending") && obj["refreshPending"].is_boolean())
        sub.refreshPending = obj["refreshPending"].get<bool>();

    outSub = sub;
    return true;
}

bool ParseSubscriptionNodesYaml(
    const std::string& yamlContent,
    std::vector<SubscriptionNode>& outNodes,
    std::string& outError)
{
    outNodes.clear();
    outError.clear();

    if (yamlContent.empty())
    {
        outError = "Subscription YAML is empty.";
        return false;
    }
    if (yamlContent.size() > kMaxSubscriptionBytes)
    {
        outError = "Subscription YAML exceeds 5 MB limit.";
        return false;
    }

    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser))
    {
        outError = "Failed to initialize YAML parser.";
        return false;
    }

    yaml_parser_set_input_string(
        &parser,
        reinterpret_cast<const unsigned char*>(yamlContent.data()),
        yamlContent.size());

    yaml_document_t doc;
    if (!yaml_parser_load(&parser, &doc))
    {
        outError = parser.problem ? parser.problem : "Failed to parse subscription YAML.";
        yaml_parser_delete(&parser);
        return false;
    }

    yaml_node_t* root = yaml_document_get_root_node(&doc);
    if (!root || root->type != YAML_MAPPING_NODE)
    {
        yaml_document_delete(&doc);
        yaml_parser_delete(&parser);
        outError = "Subscription YAML root must be a mapping.";
        return false;
    }

    yaml_node_t* proxiesNode = nullptr;
    for (yaml_node_pair_t* pair = root->data.mapping.pairs.start;
         pair < root->data.mapping.pairs.top;
         ++pair)
    {
        yaml_node_t* key = yaml_document_get_node(&doc, pair->key);
        if (NodeScalarText(key) == "proxies")
        {
            proxiesNode = yaml_document_get_node(&doc, pair->value);
            break;
        }
    }

    if (!proxiesNode || proxiesNode->type != YAML_SEQUENCE_NODE)
    {
        yaml_document_delete(&doc);
        yaml_parser_delete(&parser);
        outError = "No 'proxies' list found in subscription.";
        return false;
    }

    for (yaml_node_item_t* item = proxiesNode->data.sequence.items.start;
         item < proxiesNode->data.sequence.items.top;
         ++item)
    {
        yaml_node_t* entry = yaml_document_get_node(&doc, *item);
        if (!entry || entry->type != YAML_MAPPING_NODE)
            continue;

        SubscriptionNode node;
        for (yaml_node_pair_t* pair = entry->data.mapping.pairs.start;
             pair < entry->data.mapping.pairs.top;
             ++pair)
        {
            yaml_node_t* k = yaml_document_get_node(&doc, pair->key);
            yaml_node_t* v = yaml_document_get_node(&doc, pair->value);
            const std::string keyName = NodeScalarText(k);
            const std::string valStr = NodeScalarText(v);
            if (keyName == "name")
            {
                if (!TrimAscii(valStr).empty())
                    node.name = valStr;
            }
            else if (keyName == "type")
                node.type = ToLowerAscii(TrimAscii(valStr));
            else if (keyName == "server")
                node.server = TrimAscii(valStr);
            else if (keyName == "port")
                ParsePortScalar(valStr, node.port);
        }

        if (!node.name.empty() && !node.type.empty())
            outNodes.push_back(std::move(node));
    }

    yaml_document_delete(&doc);
    yaml_parser_delete(&parser);

    if (outNodes.empty())
    {
        outError = "Subscription contains no valid proxy nodes.";
        return false;
    }
    return true;
}

bool LoadCachedSubscriptionNodes(
    const std::wstring& cachePath,
    std::vector<SubscriptionNode>& outNodes,
    std::string& outError)
{
    outNodes.clear();
    outError.clear();
    if (cachePath.empty())
    {
        outError = "Subscription cache path is empty.";
        return false;
    }

    std::string yamlContent;
    if (!ReadFileLimited(cachePath, kMaxSubscriptionBytes, yamlContent))
    {
        outError = "Subscription cache file could not be read.";
        return false;
    }
    return ParseSubscriptionNodesYaml(yamlContent, outNodes, outError);
}

ChainSubscriptionSnapshot::~ChainSubscriptionSnapshot()
{
    if (!file.empty())
        DeleteFileW(file.c_str());
}

std::shared_ptr<const ChainSubscriptionSnapshot> SnapshotChainSubscription(
    const std::wstring& cachePath, const std::wstring& runtimeDir,
    std::vector<SubscriptionNode>& nodes)
{
    std::string bytes, error;
    if (!ReadFileLimited(cachePath, kMaxSubscriptionBytes, bytes) ||
        !ParseSubscriptionNodesYaml(bytes, nodes, error) || !EnsureDirectoryTree(runtimeDir))
        return {};
    const auto snapshot = std::make_shared<ChainSubscriptionSnapshot>();
    if (!ComputeBufferSha256Hex(bytes.data(), bytes.size(), snapshot->digest))
        return {};
    wchar_t path[MAX_PATH] = {};
    if (!GetTempFileNameW(runtimeDir.c_str(), L"plc", 0, path))
        return {};
    snapshot->file = path;
    snapshot->path = WideToUtf8(snapshot->file);
    if (snapshot->path.empty() || !WriteBytesToFile(snapshot->file, bytes))
        return {};
    return snapshot;
}

bool FetchSubscriptionUrl(
    const std::string& urlUtf8,
    std::string& outBody,
    std::string& outErrorCode,
    std::string& outErrorDetail)
{
    outBody.clear();
    outErrorCode.clear();
    outErrorDetail.clear();

    const std::string trimmed = TrimAscii(urlUtf8);
    const std::string lower = ToLowerAscii(trimmed);
    if (lower.rfind("http://", 0) != 0 && lower.rfind("https://", 0) != 0)
    {
        outErrorCode = "sub.err_url_invalid";
        outErrorDetail = "URL must start with http:// or https://.";
        return false;
    }

    const std::wstring wideUrl = Utf8ToWide(trimmed);
    if (wideUrl.empty())
    {
        outErrorCode = "sub.err_url_invalid";
        outErrorDetail = "Invalid UTF-8 URL.";
        return false;
    }

    InternetHandleGuard session(InternetOpenW(
        L"clash-verge/v2",
        INTERNET_OPEN_TYPE_DIRECT,
        NULL,
        NULL,
        0));
    if (!session.handle)
    {
        outErrorCode = "sub.err_fetch_failed";
        outErrorDetail = "InternetOpenW failed.";
        return false;
    }

    DWORD timeout = kSubscriptionTimeoutMs;
    InternetSetOptionW(session.handle, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
    InternetSetOptionW(session.handle, INTERNET_OPTION_SEND_TIMEOUT, &timeout, sizeof(timeout));
    InternetSetOptionW(session.handle, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));

    const DWORD flags = INTERNET_FLAG_RELOAD |
                        INTERNET_FLAG_NO_CACHE_WRITE |
                        INTERNET_FLAG_NO_UI;
    InternetHandleGuard request(InternetOpenUrlW(
        session.handle,
        wideUrl.c_str(),
        L"Accept: */*\r\n",
        static_cast<DWORD>(-1),
        flags,
        0));
    if (!request.handle)
    {
        const DWORD err = GetLastError();
        outErrorCode = "sub.err_fetch_failed";
        outErrorDetail = "WinINet error " + std::to_string(err);
        return false;
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!HttpQueryInfoW(
            request.handle,
            HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
            &status,
            &statusSize,
            NULL) ||
        status < 200 || status >= 300)
    {
        outErrorCode = "sub.err_fetch_http";
        outErrorDetail = "HTTP " + std::to_string(status);
        return false;
    }

    char buffer[8192];
    for (;;)
    {
        DWORD bytesRead = 0;
        if (!InternetReadFile(request.handle, buffer, sizeof(buffer), &bytesRead))
        {
            const DWORD err = GetLastError();
            outBody.clear();
            outErrorCode = "sub.err_fetch_failed";
            outErrorDetail = "Read error " + std::to_string(err);
            return false;
        }
        if (bytesRead == 0)
            break;
        if (outBody.size() + bytesRead > kMaxSubscriptionBytes)
        {
            outBody.clear();
            outErrorCode = "sub.err_too_large";
            outErrorDetail = "Response exceeds 5 MB limit.";
            return false;
        }
        outBody.append(buffer, bytesRead);
    }

    if (outBody.empty())
    {
        outErrorCode = "sub.err_empty_nodes";
        outErrorDetail = "Empty subscription response.";
        return false;
    }
    return true;
}

std::string FormatCurrentTimestamp()
{
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    char buf[32] = {};
    sprintf_s(buf, "%04u-%02u-%02u %02u:%02u:%02u",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

SubscriptionRefreshResult RefreshSubscription(
    const std::string& profileNameUtf8,
    const std::string& subscriptionId,
    const std::string& urlUtf8,
    const std::wstring& configDir,
    const std::wstring& runtimeDir,
    const std::wstring& coreExePath,
    const ProviderValidateFn& customValidator)
{
    SubscriptionRefreshResult res;
    res.profileNameUtf8 = profileNameUtf8;
    res.subscriptionId = subscriptionId;
    res.urlUtf8 = urlUtf8;
    res.timestamp = FormatCurrentTimestamp();

    const std::wstring finalCachePath = GetSubscriptionCachePath(configDir, subscriptionId);
    if (finalCachePath.empty())
    {
        res.errorCode = "sub.err_cache_missing";
        res.errorDetail = "Invalid subscription storage path.";
        return res;
    }
    res.cachePathUtf8 = WideToUtf8(finalCachePath);

    std::string body;
    if (!FetchSubscriptionUrl(urlUtf8, body, res.errorCode, res.errorDetail))
        return res;

    std::string parseErr;
    if (!ParseSubscriptionNodesYaml(body, res.nodes, parseErr))
    {
        res.errorCode = "sub.err_parse_failed";
        res.errorDetail = parseErr;
        return res;
    }

    std::wstring tempDir = runtimeDir;
    if (tempDir.empty())
        tempDir = configDir + L"\\core-runtime";
    if (!EnsureDirectoryTree(tempDir))
    {
        res.errorCode = "sub.err_cache_write";
        res.errorDetail = "Failed to prepare runtime directory.";
        return res;
    }

    const unsigned long seq = g_subTempCounter.fetch_add(1) + 1;
    wchar_t tmpName[128] = {};
    swprintf_s(tmpName, L"sub_tmp_%lu_%lu_%lu.yaml", GetCurrentProcessId(), GetTickCount(), seq);
    std::wstring tempFilePath = tempDir;
    if (tempFilePath.back() != L'\\' && tempFilePath.back() != L'/')
        tempFilePath.push_back(L'\\');
    tempFilePath += tmpName;

    if (!WriteBytesToFile(tempFilePath, body))
    {
        RemoveFileIfExists(tempFilePath);
        res.errorCode = "sub.err_cache_write";
        res.errorDetail = "Failed to write temporary subscription file.";
        return res;
    }

    std::string validateLog;
    bool validWithCore = false;
    if (customValidator)
    {
        validWithCore = customValidator(tempFilePath, validateLog);
    }
    else
    {
        std::string testCfg;
        if (BuildMihomoProviderTestConfig(WideToUtf8(tempFilePath), testCfg))
            validWithCore = CoreSidecar::TestConfig(coreExePath, tempDir, testCfg, validateLog);
        else
            validateLog = "Failed to build provider validation config.";
    }

    if (!validWithCore)
    {
        RemoveFileIfExists(tempFilePath);
        res.errorCode = "sub.err_validate_failed";
        res.errorDetail = validateLog;
        return res;
    }

    const std::wstring subDir = configDir + L"\\subscriptions";
    if (!EnsureDirectoryTree(subDir))
    {
        RemoveFileIfExists(tempFilePath);
        res.errorCode = "sub.err_cache_write";
        res.errorDetail = "Failed to create subscriptions directory.";
        return res;
    }

    if (!MoveFileExW(tempFilePath.c_str(), finalCachePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        // Fallback across volumes if tempDir and configDir ever differ.
        const bool copied = CopyFileW(tempFilePath.c_str(), finalCachePath.c_str(), FALSE) != FALSE;
        RemoveFileIfExists(tempFilePath);
        if (!copied)
        {
            res.errorCode = "sub.err_cache_write";
            res.errorDetail = "Failed to replace subscription cache file.";
            return res;
        }
    }

    res.ok = true;
    return res;
}

} // namespace Vmess
