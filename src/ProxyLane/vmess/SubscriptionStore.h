#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace Vmess
{

struct ChainSubscriptionSnapshot;

struct SubscriptionNode
{
    std::string name;
    std::string type;
    std::string server;
    uint16_t port = 0;
};

struct SubscriptionConfig
{
    std::string id;
    std::string url;
    std::string selectedNode;
    std::string lastUpdate;
    std::string lastResult;
    bool refreshPending = false;
};

struct SubscriptionRefreshResult
{
    std::string profileNameUtf8;
    std::string subscriptionId;
    std::string urlUtf8;
    std::string cachePathUtf8;
    std::vector<SubscriptionNode> nodes;
    std::string timestamp;
    std::string errorCode;
    std::string errorDetail;
    bool ok = false;
};

// Validates that id is safe to use as a cache filename stem.
bool IsValidSubscriptionId(const std::string& id);

// Returns "<configDir>\subscriptions\<id>.yaml" (or empty if invalid).
std::wstring GetSubscriptionCachePath(const std::wstring& configDir, const std::string& id);

// Deletes "<configDir>\subscriptions\<id>.yaml" if it exists.
void DeleteSubscriptionCache(const std::wstring& configDir, const std::string& id);

// Serializes/deserializes SubscriptionConfig to/from JSON (for DPAPI protection in INI).
std::string SerializeSubscriptionJson(const SubscriptionConfig& sub);
bool DeserializeSubscriptionJson(const std::string& jsonText, SubscriptionConfig& outSub);

// Read-only YAML parser using libyaml: extracts proxies[].{name, type, server, port}.
bool ParseSubscriptionNodesYaml(
    const std::string& yamlContent,
    std::vector<SubscriptionNode>& outNodes,
    std::string& outError);

// Reads cachePath from disk (up to 5 MB) and parses its nodes.
bool LoadCachedSubscriptionNodes(
    const std::wstring& cachePath,
    std::vector<SubscriptionNode>& outNodes,
    std::string& outError);

std::shared_ptr<const ChainSubscriptionSnapshot> SnapshotChainSubscription(
    const std::wstring& cachePath, const std::wstring& runtimeDir,
    std::vector<SubscriptionNode>& nodes);

// Direct WinINet fetch (User-Agent: clash-verge/v2, 20s timeout, 5 MB limit).
bool FetchSubscriptionUrl(
    const std::string& urlUtf8,
    std::string& outBody,
    std::string& outErrorCode,
    std::string& outErrorDetail);

// Full refresh pipeline: fetch -> parse -> mihomo -t provider validate -> atomic cache replace.
// Preserves existing cache file on any failure.
using ProviderValidateFn = std::function<bool(const std::wstring& tempCachePath, std::string& outLog)>;

SubscriptionRefreshResult RefreshSubscription(
    const std::string& profileNameUtf8,
    const std::string& subscriptionId,
    const std::string& urlUtf8,
    const std::wstring& configDir,
    const std::wstring& runtimeDir,
    const std::wstring& coreExePath,
    const ProviderValidateFn& customValidator = nullptr);

// Formats current local timestamp as "YYYY-MM-DD HH:MM:SS".
std::string FormatCurrentTimestamp();

} // namespace Vmess
