#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace Vmess
{

struct VmessNode
{
    std::string remark;
    std::string address;
    uint16_t port = 443;
    std::string uuid;
    int alterId = 0;
    std::string security = "auto";
    std::string network = "tcp";       // tcp | ws | grpc
    std::string headerType = "none";   // none (tcp+http unsupported)
    std::string host;                  // ws host or grpc authority
    std::string path;                  // ws path or grpc serviceName
    bool tls = false;
    std::string sni;
    std::string alpn;                  // comma-separated
    std::string fingerprint;
    bool disableQuic = true;
};

struct ValidationError
{
    std::string field;
    std::string code;
};

// Base64 helpers supporting standard & URL-safe alphabets and optional padding.
bool DecodeBase64Flexible(const std::string& input, std::string& output);
std::string EncodeBase64Standard(const unsigned char* data, size_t size);

bool IsValidUuid(const std::string& uuid);
bool ValidateNode(const VmessNode& node, ValidationError& error);

// Parses a vmess:// share link (Base64-encoded JSON) and validates all fields.
bool ParseVmessUri(const std::string& uri, VmessNode& outNode, ValidationError& error);

// Builds minimal mihomo bootstrap config (only local SOCKS5 inbound + local controller API, no node credentials).
void SetMihomoOutboundInterfaceProvider(std::string (*provider)());

bool BuildMihomoBootstrapConfig(
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error);

// Builds full mihomo config for a manual VMess node (PL-SELECT select group + MATCH,PL-SELECT).
bool BuildMihomoVmessConfig(
    const VmessNode& node,
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error);

// Builds full mihomo config referencing a subscription cache file via file proxy-provider.
bool BuildMihomoSubscriptionConfig(
    const std::string& cacheFilePathUtf8,
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error);

// Builds a minimal mihomo config for `mihomo.exe -t` validation of a subscription file provider.
bool BuildMihomoProviderTestConfig(
    const std::string& cacheFilePathUtf8,
    std::string& outConfig);

// Builds a minimal mihomo config with only external-controller + file provider (no socks-port)
// for silent latency probing when the main core is not running that subscription.
bool BuildMihomoDelayProbeConfig(
    const std::string& cacheFilePathUtf8,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig);

struct CustomMihomoProbeEntry
{
    enum Type
    {
        SOCKS5 = 0,
        HTTP,
        VMESS,
        CHAIN
    };
    Type type = SOCKS5;
    std::string name;
    std::string host;
    uint16_t port = 0;
    std::string username;
    std::string password;
    VmessNode vmess;
    std::vector<CustomMihomoProbeEntry> chainHops;
};

struct ChainSubscriptionSnapshot
{
    std::wstring file;
    std::string path;
    std::string digest;
    ~ChainSubscriptionSnapshot();
};

struct MihomoChainHop
{
    CustomMihomoProbeEntry proxy;
    std::shared_ptr<const ChainSubscriptionSnapshot> subscription;
    std::string node;
};

bool BuildMihomoChainConfig(const std::vector<MihomoChainHop>& hops,
    uint16_t socksPort, const std::string& socksUser, const std::string& socksPass,
    uint16_t apiPort, const std::string& apiSecret, std::string& config, ValidationError& error,
    bool allowSingleProbe = false);
std::string ChainPolicyName(size_t index);
std::string ChainMemberName(const MihomoChainHop& hop, size_t index);
std::string ChainRouteIdentity(const std::vector<MihomoChainHop>& hops);

// Builds a minimal mihomo config (no socks-port) to URLTest custom VMESS / plain SOCKS5 / plain HTTP / plain CHAIN entries.
bool BuildMihomoCustomDelayProbeConfig(
    const std::vector<CustomMihomoProbeEntry>& entries,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig);

// Serialize/deserialize VmessNode to/from JSON (used with DPAPI protection for profile storage).
std::string SerializeNodeJson(const VmessNode& node);
bool DeserializeNodeJson(const std::string& jsonText, VmessNode& outNode);

} // namespace Vmess
