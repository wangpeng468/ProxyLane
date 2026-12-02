#include "VmessConfig.h"

#include "../../../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>

namespace Vmess
{
namespace
{

using nlohmann::json;

std::string (*s_outboundInterfaceProvider)() = nullptr;

std::string SerializeMihomoConfig(json& config)
{
    if (s_outboundInterfaceProvider)
    {
        const auto name = s_outboundInterfaceProvider();
        if (!name.empty()) config["interface-name"] = name;
    }
    return config.dump();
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

std::string ToLowerAscii(std::string s)
{
    for (size_t i = 0; i < s.size(); ++i)
        s[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    return s;
}

bool IsHexChar(char c)
{
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

bool HasControlChars(const std::string& s)
{
    for (size_t i = 0; i < s.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x20 || c == 0x7F)
            return true;
    }
    return false;
}

std::vector<std::string> SplitCsv(const std::string& csv)
{
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos <= csv.size())
    {
        size_t comma = csv.find(',', pos);
        if (comma == std::string::npos)
            comma = csv.size();
        std::string token = TrimAscii(csv.substr(pos, comma - pos));
        if (!token.empty())
            parts.push_back(token);
        if (comma == csv.size())
            break;
        pos = comma + 1;
    }
    return parts;
}

bool ExtractStringField(const json& obj, const char* key, std::string& out)
{
    auto it = obj.find(key);
    if (it == obj.end() || it->is_null())
        return false;
    if (it->is_string())
    {
        out = it->get<std::string>();
        return true;
    }
    if (it->is_number_integer())
    {
        out = std::to_string(it->get<long long>());
        return true;
    }
    if (it->is_number_unsigned())
    {
        out = std::to_string(it->get<unsigned long long>());
        return true;
    }
    if (it->is_boolean())
    {
        out = it->get<bool>() ? "true" : "false";
        return true;
    }
    return false;
}

bool ExtractIntField(const json& obj, const char* key, int defaultValue, int& out)
{
    auto it = obj.find(key);
    if (it == obj.end() || it->is_null())
    {
        out = defaultValue;
        return true;
    }
    if (it->is_number_integer())
    {
        long long v = it->get<long long>();
        if (v < -1000000 || v > 1000000)
            return false;
        out = static_cast<int>(v);
        return true;
    }
    if (it->is_number_unsigned())
    {
        unsigned long long v = it->get<unsigned long long>();
        if (v > 1000000ULL)
            return false;
        out = static_cast<int>(v);
        return true;
    }
    if (it->is_string())
    {
        std::string s = TrimAscii(it->get<std::string>());
        if (s.empty())
        {
            out = defaultValue;
            return true;
        }
        char* endPtr = nullptr;
        long v = std::strtol(s.c_str(), &endPtr, 10);
        if (!endPtr || *endPtr != '\0' || v < -1000000L || v > 1000000L)
            return false;
        out = static_cast<int>(v);
        return true;
    }
    return false;
}

bool IsSupportedSecurity(const std::string& scy)
{
    return scy == "auto" ||
           scy == "aes-128-gcm" ||
           scy == "chacha20-poly1305" ||
           scy == "none" ||
           scy == "zero";
}

bool BuildMihomoBaseObject(
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    json& outConfig,
    ValidationError& error)
{
    if (socksPort == 0 || socksUser.empty() || socksPass.empty() ||
        apiPort == 0 || apiSecret.empty() ||
        socksUser.find(':') != std::string::npos ||
        HasControlChars(socksUser) || HasControlChars(socksPass) || HasControlChars(apiSecret))
    {
        error.field = "endpoint";
        error.code = "vmess.err_endpoint";
        return false;
    }

    outConfig = {
        { "bind-address", "127.0.0.1" },
        { "allow-lan", false },
        { "socks-port", socksPort },
        { "authentication", json::array({ socksUser + ":" + socksPass }) },
        { "external-controller", "127.0.0.1:" + std::to_string(apiPort) },
        { "secret", apiSecret },
        { "mode", "rule" },
        { "log-level", "warning" },
        { "ipv6", true },
        { "find-process-mode", "off" },
        { "unified-delay", true },
        { "tcp-concurrent", true },
        { "profile", {
            { "store-selected", false },
            { "store-fake-ip", false }
        } }
    };
    return true;
}

} // namespace

bool DecodeBase64Flexible(const std::string& input, std::string& output)
{
    output.clear();
    std::string cleaned;
    cleaned.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(input[i]);
        if (std::isspace(c))
            continue;
        if (c == '-')
            cleaned.push_back('+');
        else if (c == '_')
            cleaned.push_back('/');
        else
            cleaned.push_back(static_cast<char>(c));
    }

    if (cleaned.empty())
        return false;

    const size_t mod = cleaned.size() % 4;
    if (mod == 1)
        return false;
    if (mod == 2)
        cleaned.append("==");
    else if (mod == 3)
        cleaned.push_back('=');

    static const int kDecodeTable[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };

    output.reserve((cleaned.size() / 4) * 3);
    for (size_t i = 0; i < cleaned.size(); i += 4)
    {
        const int a = kDecodeTable[static_cast<unsigned char>(cleaned[i])];
        const int b = kDecodeTable[static_cast<unsigned char>(cleaned[i + 1])];
        const int c = kDecodeTable[static_cast<unsigned char>(cleaned[i + 2])];
        const int d = kDecodeTable[static_cast<unsigned char>(cleaned[i + 3])];

        if (a < 0 || b < 0 || c == -1 || d == -1)
        {
            output.clear();
            return false;
        }
        if (c == -2 && d != -2)
        {
            output.clear();
            return false;
        }
        if ((c == -2 || d == -2) && i + 4 != cleaned.size())
        {
            output.clear();
            return false;
        }

        const uint32_t triple =
            (static_cast<uint32_t>(a) << 18) |
            (static_cast<uint32_t>(b) << 12) |
            (static_cast<uint32_t>(c == -2 ? 0 : c) << 6) |
            static_cast<uint32_t>(d == -2 ? 0 : d);

        output.push_back(static_cast<char>((triple >> 16) & 0xFF));
        if (c != -2)
            output.push_back(static_cast<char>((triple >> 8) & 0xFF));
        if (d != -2)
            output.push_back(static_cast<char>(triple & 0xFF));
    }

    return true;
}

std::string EncodeBase64Standard(const unsigned char* data, size_t size)
{
    static const char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!data || size == 0)
        return std::string();

    std::string out;
    out.reserve(((size + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= size)
    {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16) |
            (static_cast<uint32_t>(data[i + 1]) << 8) |
            static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back(kTable[(triple >> 6) & 0x3F]);
        out.push_back(kTable[triple & 0x3F]);
        i += 3;
    }

    const size_t rem = size - i;
    if (rem == 1)
    {
        const uint32_t triple = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (rem == 2)
    {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16) |
            (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back(kTable[(triple >> 6) & 0x3F]);
        out.push_back('=');
    }

    return out;
}

bool IsValidUuid(const std::string& uuid)
{
    if (uuid.size() != 36)
        return false;
    for (size_t i = 0; i < 36; ++i)
    {
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (uuid[i] != '-')
                return false;
        }
        else
        {
            if (!IsHexChar(uuid[i]))
                return false;
        }
    }
    return true;
}

bool ValidateNode(const VmessNode& node, ValidationError& error)
{
    error.field.clear();
    error.code.clear();

    const std::string address = TrimAscii(node.address);
    if (address.empty() || HasControlChars(address))
    {
        error.field = "address";
        error.code = "vmess.err_address";
        return false;
    }

    if (node.port == 0)
    {
        error.field = "port";
        error.code = "vmess.err_port";
        return false;
    }

    const std::string uuid = TrimAscii(node.uuid);
    if (!IsValidUuid(uuid))
    {
        error.field = "uuid";
        error.code = "vmess.err_uuid";
        return false;
    }

    if (node.alterId != 0)
    {
        error.field = "aid";
        error.code = "vmess.err_aid_unsupported";
        return false;
    }

    const std::string scy = node.security.empty() ? "auto" : ToLowerAscii(TrimAscii(node.security));
    if (!IsSupportedSecurity(scy))
    {
        error.field = "security";
        error.code = "vmess.err_security";
        return false;
    }

    const std::string net = node.network.empty() ? "tcp" : ToLowerAscii(TrimAscii(node.network));
    if (net != "tcp" && net != "ws" && net != "grpc")
    {
        error.field = "network";
        error.code = "vmess.err_network_unsupported";
        return false;
    }

    const std::string headerType = node.headerType.empty() ? "none" : ToLowerAscii(TrimAscii(node.headerType));
    if (net == "tcp" && headerType != "none" && !headerType.empty())
    {
        error.field = "type";
        error.code = "vmess.err_header_type_unsupported";
        return false;
    }

    if (HasControlChars(node.host) || HasControlChars(node.path) ||
        HasControlChars(node.sni) || HasControlChars(node.alpn) ||
        HasControlChars(node.fingerprint))
    {
        error.field = "streamSettings";
        error.code = "vmess.err_invalid_chars";
        return false;
    }

    return true;
}

bool ParseVmessUri(const std::string& uri, VmessNode& outNode, ValidationError& error)
{
    error.field.clear();
    error.code.clear();

    const std::string trimmed = TrimAscii(uri);
    const std::string prefix = "vmess://";
    if (trimmed.size() <= prefix.size() ||
        ToLowerAscii(trimmed.substr(0, prefix.size())) != prefix)
    {
        error.field = "uri";
        error.code = "vmess.err_uri_prefix";
        return false;
    }

    std::string payload = trimmed.substr(prefix.size());
    const size_t hashPos = payload.find('#');
    if (hashPos != std::string::npos)
        payload.resize(hashPos);

    std::string decoded;
    if (!DecodeBase64Flexible(payload, decoded))
    {
        error.field = "uri";
        error.code = "vmess.err_uri_base64";
        return false;
    }

    json obj;
    try
    {
        obj = json::parse(decoded);
    }
    catch (...)
    {
        error.field = "uri";
        error.code = "vmess.err_uri_json";
        return false;
    }

    if (!obj.is_object())
    {
        error.field = "uri";
        error.code = "vmess.err_uri_json";
        return false;
    }

    VmessNode node;
    ExtractStringField(obj, "ps", node.remark);
    node.remark = TrimAscii(node.remark);

    ExtractStringField(obj, "add", node.address);
    node.address = TrimAscii(node.address);

    int portInt = 0;
    if (!ExtractIntField(obj, "port", 0, portInt) || portInt <= 0 || portInt > 65535)
    {
        error.field = "port";
        error.code = "vmess.err_port";
        return false;
    }
    node.port = static_cast<uint16_t>(portInt);

    ExtractStringField(obj, "id", node.uuid);
    node.uuid = TrimAscii(node.uuid);

    int aidInt = 0;
    if (!ExtractIntField(obj, "aid", 0, aidInt))
    {
        error.field = "aid";
        error.code = "vmess.err_aid_unsupported";
        return false;
    }
    node.alterId = aidInt;

    std::string scy;
    if (ExtractStringField(obj, "scy", scy))
    {
        scy = ToLowerAscii(TrimAscii(scy));
        if (!scy.empty())
            node.security = scy;
    }

    std::string net;
    if (ExtractStringField(obj, "net", net))
    {
        net = ToLowerAscii(TrimAscii(net));
        if (!net.empty())
            node.network = net;
    }

    std::string headerType;
    if (ExtractStringField(obj, "type", headerType))
    {
        headerType = ToLowerAscii(TrimAscii(headerType));
        node.headerType = headerType.empty() ? "none" : headerType;
    }

    ExtractStringField(obj, "host", node.host);
    node.host = TrimAscii(node.host);

    ExtractStringField(obj, "path", node.path);
    node.path = TrimAscii(node.path);

    std::string tlsStr;
    if (ExtractStringField(obj, "tls", tlsStr))
    {
        const std::string lowerTls = ToLowerAscii(TrimAscii(tlsStr));
        node.tls = (lowerTls == "tls" || lowerTls == "true" || lowerTls == "1");
    }

    ExtractStringField(obj, "sni", node.sni);
    node.sni = TrimAscii(node.sni);

    ExtractStringField(obj, "alpn", node.alpn);
    node.alpn = TrimAscii(node.alpn);

    ExtractStringField(obj, "fp", node.fingerprint);
    node.fingerprint = TrimAscii(node.fingerprint);

    node.disableQuic = true;

    if (!ValidateNode(node, error))
        return false;

    outNode = node;
    return true;
}

void SetMihomoOutboundInterfaceProvider(std::string (*provider)())
{
    s_outboundInterfaceProvider = provider;
}

bool BuildMihomoBootstrapConfig(
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error)
{
    outConfig.clear();
    json config;
    if (!BuildMihomoBaseObject(socksPort, socksUser, socksPass, apiPort, apiSecret, config, error))
        return false;

    config["proxies"] = json::array();
    config["rules"] = json::array({ "MATCH,REJECT" });
    outConfig = SerializeMihomoConfig(config);
    return true;
}

static json BuildVmessProxyJson(const VmessNode& node, const std::string& proxyName)
{
    const std::string scy = node.security.empty() ? "auto" : ToLowerAscii(TrimAscii(node.security));
    const std::string net = node.network.empty() ? "tcp" : ToLowerAscii(TrimAscii(node.network));
    const std::string address = TrimAscii(node.address);
    const std::string uuid = TrimAscii(node.uuid);
    const std::string host = TrimAscii(node.host);
    const std::string path = TrimAscii(node.path);
    const std::string sni = TrimAscii(node.sni);
    const std::string fp = TrimAscii(node.fingerprint);

    json proxy = {
        { "name", proxyName },
        { "type", "vmess" },
        { "server", address },
        { "port", node.port },
        { "uuid", uuid },
        { "alterId", 0 },
        { "cipher", scy },
        { "udp", true },
        { "network", net }
    };

    if (net == "ws")
    {
        json wsOpts = json::object();
        if (!path.empty())
            wsOpts["path"] = path;
        if (!host.empty())
            wsOpts["headers"] = { { "Host", host } };
        if (!wsOpts.empty())
            proxy["ws-opts"] = wsOpts;
    }
    else if (net == "grpc")
    {
        json grpcOpts = json::object();
        if (!path.empty())
            grpcOpts["grpc-service-name"] = path;
        if (!grpcOpts.empty())
            proxy["grpc-opts"] = grpcOpts;
    }

    if (node.tls)
    {
        proxy["tls"] = true;
        const std::string effectiveSni = !sni.empty() ? sni : (!host.empty() ? host : address);
        if (!effectiveSni.empty())
            proxy["servername"] = effectiveSni;

        const std::vector<std::string> alpnList = SplitCsv(node.alpn);
        if (!alpnList.empty())
            proxy["alpn"] = alpnList;

        if (!fp.empty())
            proxy["client-fingerprint"] = fp;
    }
    return proxy;
}

bool BuildMihomoVmessConfig(
    const VmessNode& node,
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error)
{
    outConfig.clear();
    if (!ValidateNode(node, error))
        return false;

    json config;
    if (!BuildMihomoBaseObject(socksPort, socksUser, socksPass, apiPort, apiSecret, config, error))
        return false;

    json proxy = BuildVmessProxyJson(node, "VMESS");

    config["proxies"] = json::array({ proxy });
    config["proxy-groups"] = json::array({
        {
            { "name", "PL-SELECT" },
            { "type", "select" },
            { "proxies", json::array({ "VMESS" }) }
        }
    });

    json rules = json::array();
    if (node.disableQuic)
        rules.push_back("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    rules.push_back("MATCH,PL-SELECT");
    config["rules"] = rules;

    outConfig = SerializeMihomoConfig(config);
    return true;
}

bool BuildMihomoSubscriptionConfig(
    const std::string& cacheFilePathUtf8,
    uint16_t socksPort,
    const std::string& socksUser,
    const std::string& socksPass,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig,
    ValidationError& error)
{
    outConfig.clear();
    if (cacheFilePathUtf8.empty() || HasControlChars(cacheFilePathUtf8))
    {
        error.field = "subscriptionCachePath";
        error.code = "sub.err_cache_missing";
        return false;
    }

    json config;
    if (!BuildMihomoBaseObject(socksPort, socksUser, socksPass, apiPort, apiSecret, config, error))
        return false;

    config["proxy-providers"] = {
        { "sub", {
            { "type", "file" },
            { "path", cacheFilePathUtf8 },
            { "health-check", { { "enable", false } } }
        } }
    };
    config["proxy-groups"] = json::array({
        {
            { "name", "PL-SELECT" },
            { "type", "select" },
            { "use", json::array({ "sub" }) }
        }
    });
    config["rules"] = json::array({ "MATCH,PL-SELECT" });

    outConfig = SerializeMihomoConfig(config);
    return true;
}

bool BuildMihomoProviderTestConfig(
    const std::string& cacheFilePathUtf8,
    std::string& outConfig)
{
    outConfig.clear();
    if (cacheFilePathUtf8.empty() || HasControlChars(cacheFilePathUtf8))
        return false;

    json config = {
        { "mode", "rule" },
        { "log-level", "warning" },
        { "profile", {
            { "store-selected", false },
            { "store-fake-ip", false }
        } },
        { "proxy-providers", {
            { "sub", {
                { "type", "file" },
                { "path", cacheFilePathUtf8 },
                { "health-check", { { "enable", false } } }
            } }
        } },
        { "proxy-groups", json::array({
            {
                { "name", "PL-SELECT" },
                { "type", "select" },
                { "use", json::array({ "sub" }) }
            }
        }) },
        { "rules", json::array({ "MATCH,PL-SELECT" }) }
    };
    outConfig = SerializeMihomoConfig(config);
    return true;
}

bool BuildMihomoDelayProbeConfig(
    const std::string& cacheFilePathUtf8,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig)
{
    outConfig.clear();
    if (cacheFilePathUtf8.empty() || HasControlChars(cacheFilePathUtf8) ||
        apiPort == 0 || apiSecret.empty() || HasControlChars(apiSecret))
        return false;

    json config = {
        { "external-controller", "127.0.0.1:" + std::to_string(apiPort) },
        { "secret", apiSecret },
        { "mode", "rule" },
        { "log-level", "silent" },
        { "ipv6", true },
        { "find-process-mode", "off" },
        { "unified-delay", true },
        { "tcp-concurrent", true },
        { "profile", {
            { "store-selected", false },
            { "store-fake-ip", false }
        } },
        { "proxy-providers", {
            { "sub", {
                { "type", "file" },
                { "path", cacheFilePathUtf8 },
                { "health-check", { { "enable", false } } }
            } }
        } },
        { "proxy-groups", json::array({
            {
                { "name", "PL-SELECT" },
                { "type", "select" },
                { "use", json::array({ "sub" }) }
            }
        }) },
        { "rules", json::array({ "MATCH,PL-SELECT" }) }
    };
    outConfig = SerializeMihomoConfig(config);
    return true;
}

static bool BuildSingleCustomProxyJson(
    const CustomMihomoProbeEntry& entry,
    const std::string& proxyName,
    const std::string& dialerProxy,
    json& outProxy)
{
    if (proxyName.empty() || HasControlChars(proxyName))
        return false;

    if (entry.type == CustomMihomoProbeEntry::VMESS)
    {
        ValidationError err;
        if (!ValidateNode(entry.vmess, err))
            return false;
        outProxy = BuildVmessProxyJson(entry.vmess, proxyName);
    }
    else
    {
        const std::string host = TrimAscii(entry.host);
        if (host.empty() || entry.port == 0 || HasControlChars(host) ||
            HasControlChars(entry.username) || HasControlChars(entry.password))
        {
            return false;
        }
        outProxy = {
            { "name", proxyName },
            { "type", entry.type == CustomMihomoProbeEntry::SOCKS5 ? "socks5" : "http" },
            { "server", host },
            { "port", entry.port }
        };
        if (entry.type == CustomMihomoProbeEntry::SOCKS5)
            outProxy["udp"] = true;
        if (!entry.username.empty())
            outProxy["username"] = entry.username;
        if (!entry.password.empty())
            outProxy["password"] = entry.password;
    }

    if (!dialerProxy.empty())
        outProxy["dialer-proxy"] = dialerProxy;
    return true;
}

bool BuildMihomoCustomDelayProbeConfig(
    const std::vector<CustomMihomoProbeEntry>& entries,
    uint16_t apiPort,
    const std::string& apiSecret,
    std::string& outConfig)
{
    outConfig.clear();
    if (entries.empty() || apiPort == 0 || apiSecret.empty() || HasControlChars(apiSecret))
        return false;

    json proxies = json::array();
    json groupProxies = json::array();

    for (size_t i = 0; i < entries.size(); ++i)
    {
        const CustomMihomoProbeEntry& entry = entries[i];
        if (entry.name.empty() || HasControlChars(entry.name))
            continue;

        if (entry.type == CustomMihomoProbeEntry::CHAIN)
        {
            if (entry.chainHops.size() < 2)
                continue;
            std::vector<json> hopObjects;
            hopObjects.reserve(entry.chainHops.size());
            std::string prevHopName;
            bool chainValid = true;
            for (size_t h = 0; h < entry.chainHops.size(); ++h)
            {
                const bool isLast = (h + 1 == entry.chainHops.size());
                const std::string hopName = isLast
                    ? entry.name
                    : ("__pl_hop_" + std::to_string(i) + "_" + std::to_string(h));
                json hopJson;
                if (!BuildSingleCustomProxyJson(entry.chainHops[h], hopName, prevHopName, hopJson))
                {
                    chainValid = false;
                    break;
                }
                hopObjects.push_back(std::move(hopJson));
                prevHopName = hopName;
            }
            if (!chainValid)
                continue;
            for (size_t h = 0; h < hopObjects.size(); ++h)
                proxies.push_back(std::move(hopObjects[h]));
            groupProxies.push_back(entry.name);
        }
        else
        {
            json single;
            if (!BuildSingleCustomProxyJson(entry, entry.name, std::string(), single))
                continue;
            proxies.push_back(std::move(single));
            groupProxies.push_back(entry.name);
        }
    }

    if (groupProxies.empty())
        return false;

    json config = {
        { "external-controller", "127.0.0.1:" + std::to_string(apiPort) },
        { "secret", apiSecret },
        { "mode", "rule" },
        { "log-level", "silent" },
        { "ipv6", true },
        { "find-process-mode", "off" },
        { "unified-delay", true },
        { "tcp-concurrent", true },
        { "profile", {
            { "store-selected", false },
            { "store-fake-ip", false }
        } },
        { "proxies", proxies },
        { "proxy-groups", json::array({
            {
                { "name", "PL-CUSTOM" },
                { "type", "select" },
                { "proxies", groupProxies }
            }
        }) },
        { "rules", json::array({ "MATCH,PL-CUSTOM" }) }
    };
    outConfig = SerializeMihomoConfig(config);
    return true;
}

std::string ChainPolicyName(size_t index)
{
    return "PL-CHAIN-" + std::to_string(index + 1);
}

std::string ChainMemberName(const MihomoChainHop& hop, size_t index)
{
    return ChainPolicyName(index) + "-NODE-" + (hop.subscription ? hop.node : "");
}

static std::string ExactNodeFilter(const std::string& name)
{
    std::string filter = "\\A";
    for (const char ch : name)
    {
        if (ch == '`') // Mihomo splits filters on literal backticks.
            filter += "\\x60";
        else
        {
            if (strchr("\\.^$|?*+()[]{}", ch))
                filter += '\\';
            filter += ch;
        }
    }
    return filter + "\\z";
}

static bool BuildChainProxies(const std::vector<MihomoChainHop>& hops, json& config, ValidationError& error,
    bool allowSingleProbe = false)
{
    error.code = "profile.chain_invalid_hop";
    if (hops.empty() || (hops.size() == 1 && !allowSingleProbe)) return false;
    json proxies = json::array(), groups = json::array(), providers = json::object();
    for (size_t i = 0; i < hops.size(); ++i)
    {
        const auto& hop = hops[i];
        const std::string group = ChainPolicyName(i);
        const std::string member = ChainMemberName(hop, i);
        const std::string dialer = i ? ChainPolicyName(i - 1) : "";
        json selector = {{"name", group}, {"type", "select"}, {"empty-fallback", "REJECT"}};
        if (hop.subscription)
        {
            if (hop.node.empty() || HasControlChars(hop.node) ||
                hop.subscription->path.empty() || HasControlChars(hop.subscription->path))
                return false;
            const std::string provider = group + "-FILE";
            providers[provider] = {
                {"type", "file"}, {"path", hop.subscription->path},
                {"filter", ExactNodeFilter(hop.node)},
                {"health-check", {{"enable", false}}},
                {"override", {{"dialer-proxy", dialer}, {"additional-prefix", group + "-NODE-"}}}
            };
            selector["use"] = json::array({ provider });
        }
        else
        {
            json proxy;
            if (hop.proxy.type == CustomMihomoProbeEntry::CHAIN ||
                !BuildSingleCustomProxyJson(hop.proxy, member, dialer, proxy))
                return false;
            proxies.push_back(std::move(proxy));
            selector["proxies"] = json::array({ member });
        }
        groups.push_back(std::move(selector));
    }
    config["proxies"] = std::move(proxies);
    config["proxy-providers"] = std::move(providers);
    config["proxy-groups"] = std::move(groups);
    config["rules"] = json::array({ "NETWORK,UDP,REJECT", "MATCH," + ChainPolicyName(hops.size() - 1) });
    error = {};
    return true;
}

bool BuildMihomoChainConfig(const std::vector<MihomoChainHop>& hops,
    uint16_t socksPort, const std::string& socksUser, const std::string& socksPass,
    uint16_t apiPort, const std::string& apiSecret, std::string& config, ValidationError& error, bool allowSingleProbe)
{
    config.clear();
    json object;
    if (!BuildMihomoBaseObject(socksPort, socksUser, socksPass, apiPort, apiSecret, object, error) ||
        !BuildChainProxies(hops, object, error, allowSingleProbe))
        return false;
    config = SerializeMihomoConfig(object);
    return true;
}

std::string ChainRouteIdentity(const std::vector<MihomoChainHop>& hops)
{
    json identity;
    ValidationError error;
    if (!BuildChainProxies(hops, identity, error))
        return {};
    for (size_t i = 0; i < hops.size(); ++i)
        if (hops[i].subscription)
            identity["proxy-providers"][ChainPolicyName(i) + "-FILE"]["path"] = hops[i].subscription->digest;
    return identity.dump();
}

std::string SerializeNodeJson(const VmessNode& node)
{
    json obj = {
        { "remark", node.remark },
        { "address", node.address },
        { "port", node.port },
        { "uuid", node.uuid },
        { "alterId", node.alterId },
        { "security", node.security },
        { "network", node.network },
        { "headerType", node.headerType },
        { "host", node.host },
        { "path", node.path },
        { "tls", node.tls },
        { "sni", node.sni },
        { "alpn", node.alpn },
        { "fingerprint", node.fingerprint },
        { "disableQuic", node.disableQuic }
    };
    return obj.dump();
}

bool DeserializeNodeJson(const std::string& jsonText, VmessNode& outNode)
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

    VmessNode node;
    ExtractStringField(obj, "remark", node.remark);
    ExtractStringField(obj, "address", node.address);

    int portInt = 443;
    if (!ExtractIntField(obj, "port", 443, portInt) || portInt < 0 || portInt > 65535)
        return false;
    node.port = static_cast<uint16_t>(portInt);

    ExtractStringField(obj, "uuid", node.uuid);
    if (!ExtractIntField(obj, "alterId", 0, node.alterId))
        return false;

    std::string scy;
    if (ExtractStringField(obj, "security", scy) && !scy.empty())
        node.security = scy;
    std::string net;
    if (ExtractStringField(obj, "network", net) && !net.empty())
        node.network = net;
    std::string headerType;
    if (ExtractStringField(obj, "headerType", headerType) && !headerType.empty())
        node.headerType = headerType;

    ExtractStringField(obj, "host", node.host);
    ExtractStringField(obj, "path", node.path);
    if (obj.contains("tls") && obj["tls"].is_boolean())
        node.tls = obj["tls"].get<bool>();
    ExtractStringField(obj, "sni", node.sni);
    ExtractStringField(obj, "alpn", node.alpn);
    ExtractStringField(obj, "fingerprint", node.fingerprint);
    if (obj.contains("disableQuic") && obj["disableQuic"].is_boolean())
        node.disableQuic = obj["disableQuic"].get<bool>();

    outNode = node;
    return true;
}

} // namespace Vmess
