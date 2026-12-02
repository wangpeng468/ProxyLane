#include <winsock2.h>
#include <windows.h>

#include "vmess/VmessConfig.h"
#include "vmess/CoreCrypto.h"
#include "vmess/CoreSidecar.h"
#include "vmess/SessionEndpointStore.h"
#include "vmess/SubscriptionStore.h"
#include "vmess/CoreManager.h"
#include "vmess/LatencyProbe.h"
#include "vmess/MihomoApi.h"

#include "../third_party/nlohmann/json.hpp"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace
{

using nlohmann::json;

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << std::endl; \
        return 1; \
    } \
} while (0)

std::wstring MakeTempPath(const wchar_t* suffix)
{
    wchar_t tempDir[MAX_PATH] = {};
    GetTempPathW(_countof(tempDir), tempDir);
    wchar_t buf[MAX_PATH] = {};
    swprintf_s(buf, L"%sproxylane_vmess_test_%lu_%s", tempDir, GetCurrentProcessId(), suffix);
    return buf;
}

std::string EncodeUrlSafeNoPad(const std::string& raw)
{
    std::string b64 = Vmess::EncodeBase64Standard(
        reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
    for (size_t i = 0; i < b64.size(); ++i)
    {
        if (b64[i] == '+') b64[i] = '-';
        else if (b64[i] == '/') b64[i] = '_';
    }
    while (!b64.empty() && b64.back() == '=')
        b64.pop_back();
    return b64;
}

int TestVmessParserAndMihomoConfigGen()
{
    // 1. Standard WS + TLS link with string port, string aid=0, URL-safe base64 without padding.
    const std::string rawJson = R"({
        "v": "2",
        "ps": "HK-WS-Node",
        "add": "example.com",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ray?ed=2048\"quote\\slash",
        "tls": "tls",
        "sni": "",
        "alpn": "h2, http/1.1",
        "fp": "chrome"
    })";

    const std::string uri = "  vmess://" + EncodeUrlSafeNoPad(rawJson) + "  ";
    Vmess::VmessNode node;
    Vmess::ValidationError err;
    CHECK(Vmess::ParseVmessUri(uri, node, err));
    CHECK(node.remark == "HK-WS-Node");
    CHECK(node.address == "example.com");
    CHECK(node.port == 443);
    CHECK(node.uuid == "11111111-2222-3333-4444-555555555555");
    CHECK(node.alterId == 0);
    CHECK(node.security == "auto");
    CHECK(node.network == "ws");
    CHECK(node.host == "cdn.example.com");
    CHECK(node.path == "/ray?ed=2048\"quote\\slash");
    CHECK(node.tls == true);
    CHECK(node.alpn == "h2, http/1.1");
    CHECK(node.fingerprint == "chrome");

    // 2. Bootstrap config: no node credentials, loopback only, allow-lan=false, MATCH,REJECT.
    std::string bootStr;
    CHECK(Vmess::BuildMihomoBootstrapConfig(54321, "user123", "pass456", 54322, "sec789", bootStr, err));
    json boot = json::parse(bootStr);
    CHECK(boot["bind-address"] == "127.0.0.1");
    CHECK(boot["allow-lan"] == false);
    CHECK(boot["socks-port"] == 54321);
    CHECK(boot["authentication"][0] == "user123:pass456");
    CHECK(boot["external-controller"] == "127.0.0.1:54322");
    CHECK(boot["secret"] == "sec789");
    CHECK(boot["proxies"].is_array() && boot["proxies"].empty());
    CHECK(boot["rules"].size() == 1 && boot["rules"][0] == "MATCH,REJECT");
    CHECK(bootStr.find("11111111") == std::string::npos);

    // 3. Build mihomo VMess config: ws-opts.headers.Host, SNI fallback to host, QUIC block rule, PL-SELECT.
    std::string mihomoVmessStr;
    CHECK(Vmess::BuildMihomoVmessConfig(node, 54321, "user123", "pass456", 54322, "sec789", mihomoVmessStr, err));
    json cfg = json::parse(mihomoVmessStr);
    CHECK(cfg["bind-address"] == "127.0.0.1");
    CHECK(cfg["allow-lan"] == false);
    CHECK(cfg["socks-port"] == 54321);
    CHECK(cfg["authentication"][0] == "user123:pass456");
    CHECK(cfg["proxies"].size() == 1);
    const json& p = cfg["proxies"][0];
    CHECK(p["name"] == "VMESS");
    CHECK(p["type"] == "vmess");
    CHECK(p["server"] == "example.com");
    CHECK(p["port"] == 443);
    CHECK(p["uuid"] == "11111111-2222-3333-4444-555555555555");
    CHECK(p["alterId"] == 0);
    CHECK(p["cipher"] == "auto");
    CHECK(p["udp"] == true);
    CHECK(p["network"] == "ws");
    CHECK(p["ws-opts"]["path"] == "/ray?ed=2048\"quote\\slash");
    CHECK(p["ws-opts"]["headers"]["Host"] == "cdn.example.com");
    CHECK(p["tls"] == true);
    CHECK(p["servername"] == "cdn.example.com");
    CHECK(p["alpn"].size() == 2 && p["alpn"][0] == "h2" && p["alpn"][1] == "http/1.1");
    CHECK(p["client-fingerprint"] == "chrome");
    CHECK(cfg["proxy-groups"][0]["name"] == "PL-SELECT");
    CHECK(cfg["proxy-groups"][0]["type"] == "select");
    CHECK(cfg["proxy-groups"][0]["proxies"][0] == "VMESS");
    CHECK(cfg["unified-delay"] == true);
    CHECK(cfg["tcp-concurrent"] == true);
    CHECK(cfg["rules"].size() == 2);
    CHECK(cfg["rules"][0] == "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    CHECK(cfg["rules"][1] == "MATCH,PL-SELECT");

    // 4. gRPC mapping (disableQuic=false -> only MATCH,PL-SELECT).
    const std::string grpcRaw = R"({
        "add": "grpc.example.com",
        "port": 8443,
        "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "aid": 0,
        "net": "grpc",
        "host": "auth.example.com",
        "path": "myGrpcService",
        "tls": "tls"
    })";
    const std::string grpcUri = "vmess://" + Vmess::EncodeBase64Standard(
        reinterpret_cast<const unsigned char*>(grpcRaw.data()), grpcRaw.size());
    Vmess::VmessNode grpcNode;
    CHECK(Vmess::ParseVmessUri(grpcUri, grpcNode, err));
    grpcNode.disableQuic = false;
    std::string grpcCfgStr;
    CHECK(Vmess::BuildMihomoVmessConfig(grpcNode, 40000, "u", "p", 40001, "s", grpcCfgStr, err));
    json grpcCfg = json::parse(grpcCfgStr);
    CHECK(grpcCfg["proxies"][0]["network"] == "grpc");
    CHECK(grpcCfg["proxies"][0]["grpc-opts"]["grpc-service-name"] == "myGrpcService");
    CHECK(grpcCfg["rules"].size() == 1);
    CHECK(grpcCfg["rules"][0] == "MATCH,PL-SELECT");

    // 5. Subscription mihomo config.
    std::string subCfgStr;
    CHECK(Vmess::BuildMihomoSubscriptionConfig("C:\\cfg\\subscriptions\\abc.yaml", 45000, "su", "sp", 45001, "ss", subCfgStr, err));
    json subCfg = json::parse(subCfgStr);
    CHECK(subCfg["bind-address"] == "127.0.0.1");
    CHECK(subCfg["allow-lan"] == false);
    CHECK(subCfg["unified-delay"] == true);
    CHECK(subCfg["tcp-concurrent"] == true);
    CHECK(subCfg["proxy-providers"]["sub"]["type"] == "file");
    CHECK(subCfg["proxy-providers"]["sub"]["path"] == "C:\\cfg\\subscriptions\\abc.yaml");
    CHECK(subCfg["proxy-providers"]["sub"]["health-check"]["enable"] == false);
    CHECK(subCfg["proxy-groups"][0]["name"] == "PL-SELECT");
    CHECK(subCfg["proxy-groups"][0]["type"] == "select");
    CHECK(subCfg["proxy-groups"][0]["use"][0] == "sub");
    CHECK(subCfg["rules"].size() == 1 && subCfg["rules"][0] == "MATCH,PL-SELECT");

    // 6. Reject non-zero alterId, invalid UUID, unsupported network, tcp+http, invalid prefix.
    const std::string badAidRaw = R"({"add":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","aid":64,"net":"tcp"})";
    CHECK(!Vmess::ParseVmessUri("vmess://" + EncodeUrlSafeNoPad(badAidRaw), node, err));
    CHECK(err.field == "aid");

    const std::string badUuidRaw = R"({"add":"example.com","port":443,"id":"not-a-uuid","aid":0})";
    CHECK(!Vmess::ParseVmessUri("vmess://" + EncodeUrlSafeNoPad(badUuidRaw), node, err));
    CHECK(err.field == "uuid");

    const std::string badNetRaw = R"({"add":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"kcp"})";
    CHECK(!Vmess::ParseVmessUri("vmess://" + EncodeUrlSafeNoPad(badNetRaw), node, err));
    CHECK(err.field == "network");

    const std::string badTypeRaw = R"({"add":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"tcp","type":"http"})";
    CHECK(!Vmess::ParseVmessUri("vmess://" + EncodeUrlSafeNoPad(badTypeRaw), node, err));
    CHECK(err.field == "type");

    CHECK(!Vmess::ParseVmessUri("vless://abc", node, err));
    CHECK(err.code == "vmess.err_uri_prefix");

    // 7. Node JSON round-trip.
    Vmess::VmessNode roundTrip;
    CHECK(Vmess::DeserializeNodeJson(Vmess::SerializeNodeJson(grpcNode), roundTrip));
    CHECK(roundTrip.address == grpcNode.address);
    CHECK(roundTrip.port == grpcNode.port);
    CHECK(roundTrip.uuid == grpcNode.uuid);
    CHECK(roundTrip.network == "grpc");
    CHECK(roundTrip.disableQuic == false);

    return 0;
}

int TestSubscriptionYamlAndStorage()
{
    // 1. Parse block style, flow style, quotes, anchors/aliases, and UTF-8 Chinese names.
    const std::string sampleYaml =
        "port: 7890\n"
        "x-common-server: &srv \"edge.example.com\"\n"
        "proxies:\n"
        "  - name: \"\xE9\xA6\x99\xE6\xB8\xAF 01 | Trojan\"\n"
        "    type: trojan\n"
        "    server: *srv\n"
        "    port: 443\n"
        "    password: \"secret\"\n"
        "  - { name: 'US-Hy2 \"Fast\"', type: hysteria2, server: 198.51.100.2, port: \"8443\", password: p }\n"
        "  - name: JP-VMess\n"
        "    type: vmess\n"
        "    server: jp.example.com\n"
        "    port: 10086\n";

    std::vector<Vmess::SubscriptionNode> nodes;
    std::string err;
    CHECK(Vmess::ParseSubscriptionNodesYaml(sampleYaml, nodes, err));
    CHECK(nodes.size() == 3);
    CHECK(nodes[0].name == "\xE9\xA6\x99\xE6\xB8\xAF 01 | Trojan");
    CHECK(nodes[0].type == "trojan");
    CHECK(nodes[0].server == "edge.example.com");
    CHECK(nodes[0].port == 443);

    CHECK(nodes[1].name == "US-Hy2 \"Fast\"");
    CHECK(nodes[1].type == "hysteria2");
    CHECK(nodes[1].server == "198.51.100.2");
    CHECK(nodes[1].port == 8443);

    CHECK(nodes[2].name == "JP-VMess");
    CHECK(nodes[2].type == "vmess");
    CHECK(nodes[2].server == "jp.example.com");
    CHECK(nodes[2].port == 10086);

    // 2. Preserve trailing whitespace in node names (mihomo matches exact YAML name).
    const std::string spaceYaml =
        "proxies:\n"
        "  - name: \"Node With Space \"\n"
        "    type: trojan\n"
        "    server: s.example.com\n"
        "    port: 443\n";
    CHECK(Vmess::ParseSubscriptionNodesYaml(spaceYaml, nodes, err));
    CHECK(nodes.size() == 1);
    CHECK(nodes[0].name == "Node With Space ");

    // 3. Empty list, missing proxies, invalid YAML, oversized payload.
    CHECK(!Vmess::ParseSubscriptionNodesYaml("", nodes, err));
    CHECK(!Vmess::ParseSubscriptionNodesYaml("proxies: []\n", nodes, err));
    CHECK(!Vmess::ParseSubscriptionNodesYaml("proxies: [bad: :\n", nodes, err));
    std::string huge(5u * 1024u * 1024u + 16u, 'a');
    CHECK(!Vmess::ParseSubscriptionNodesYaml(huge, nodes, err));

    // 3. SubscriptionConfig DPAPI round-trip (URL must not appear in plaintext).
    Vmess::SubscriptionConfig sub;
    sub.id = "0123456789abcdef0123456789abcdef";
    sub.url = "https://sub.example.com/api/v1/client/subscribe?token=my_secret_token_999";
    sub.selectedNode = "HK-01";
    sub.lastUpdate = "2026-11-28 02:15:00";
    sub.lastResult = "OK (3)";

    const std::string jsonPlain = Vmess::SerializeSubscriptionJson(sub);
    std::string protectedB64;
    CHECK(Vmess::DpapiProtectBase64(jsonPlain, protectedB64));
    CHECK(protectedB64.find("my_secret_token_999") == std::string::npos);

    std::string recoveredJson;
    CHECK(Vmess::DpapiUnprotectBase64(protectedB64, recoveredJson));
    Vmess::SubscriptionConfig recoveredSub;
    CHECK(Vmess::DeserializeSubscriptionJson(recoveredJson, recoveredSub));
    CHECK(recoveredSub.id == sub.id);
    CHECK(recoveredSub.url == sub.url);
    CHECK(recoveredSub.selectedNode == sub.selectedNode);
    CHECK(recoveredSub.lastUpdate == sub.lastUpdate);
    CHECK(recoveredSub.lastResult == sub.lastResult);
    CHECK(!recoveredSub.refreshPending);
    sub.refreshPending = true;
    CHECK(Vmess::DeserializeSubscriptionJson(Vmess::SerializeSubscriptionJson(sub), recoveredSub));
    CHECK(recoveredSub.refreshPending);

    // 4. Subscription cache path safety.
    CHECK(!Vmess::IsValidSubscriptionId("../evil"));
    CHECK(Vmess::GetSubscriptionCachePath(L"C:\\cfg", "../evil").empty());
    CHECK(Vmess::GetSubscriptionCachePath(L"C:\\cfg", sub.id) ==
          L"C:\\cfg\\subscriptions\\0123456789abcdef0123456789abcdef.yaml");

    return 0;
}

int TestCryptoAndSessionStore()
{
    // 1. Random hex.
    std::string r1, r2;
    CHECK(Vmess::GenerateRandomHex(16, r1));
    CHECK(Vmess::GenerateRandomHex(16, r2));
    CHECK(r1.size() == 32);
    CHECK(r2.size() == 32);
    CHECK(r1 != r2);

    // 2. DPAPI round-trip.
    const std::string secret = "uuid=11111111-2222-3333-4444-555555555555&host=secret.example.com";
    std::string protectedB64, recovered;
    CHECK(Vmess::DpapiProtectBase64(secret, protectedB64));
    CHECK(protectedB64.find("11111111") == std::string::npos);
    CHECK(Vmess::DpapiUnprotectBase64(protectedB64, recovered));
    CHECK(recovered == secret);

    // 3. SHA-256 known vector ("abc").
    std::string sha;
    CHECK(Vmess::ComputeBufferSha256Hex("abc", 3, sha));
    CHECK(sha == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 4. File SHA-256 + VerifyCoreBinary.
    const std::wstring tmpFile = MakeTempPath(L"sha.bin");
    {
        std::ofstream f(tmpFile.c_str(), std::ios::out | std::ios::binary);
        f.write("abc", 3);
    }
    std::string fileSha, verifyErr;
    CHECK(Vmess::ComputeFileSha256Hex(tmpFile, fileSha));
    CHECK(fileSha == sha);
    CHECK(Vmess::VerifyCoreBinary(tmpFile, sha, verifyErr));
    CHECK(!Vmess::VerifyCoreBinary(tmpFile, "0000000000000000000000000000000000000000000000000000000000000000", verifyErr));
    DeleteFileW(tmpFile.c_str());

    // 5. SessionEndpointStore save/load (verify credentials are encrypted on disk, not plaintext).
    const std::wstring sessionFile = MakeTempPath(L"session.json");
    DeleteFileW(sessionFile.c_str());
    Vmess::SessionEndpointStore store(sessionFile);

    Vmess::PersistedSessionState state;
    CHECK(Vmess::SessionEndpointStore::GenerateFreshEndpoint(54321, state.endpoint));
    state.wasCoreRunning = true;
    state.autoRecoverOnStartup = true;
    state.lastProfileName = "MyVmessNode";

    ULONGLONG selfCreate = 0;
    CHECK(Vmess::QueryProcessCreateTime(GetCurrentProcessId(), selfCreate));
    Vmess::TrackedProcess selfProc;
    selfProc.pid = GetCurrentProcessId();
    selfProc.createTime = selfCreate;
    selfProc.name = L"ProxyLaneTests.exe";
    Vmess::TrackedProcess staleProc;
    staleProc.pid = GetCurrentProcessId();
    staleProc.createTime = selfCreate + 12345;
    staleProc.name = L"StaleApp.exe";
    state.trackedProcesses.push_back(selfProc);
    state.trackedProcesses.push_back(staleProc);

    CHECK(store.Save(state));

    {
        std::ifstream f(sessionFile.c_str(), std::ios::in | std::ios::binary);
        std::string raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        CHECK(raw.find(state.endpoint.user) == std::string::npos);
        CHECK(raw.find(state.endpoint.pass) == std::string::npos);
    }

    Vmess::PersistedSessionState loaded;
    CHECK(store.Load(loaded));
    CHECK(loaded.endpoint.port == 54321);
    CHECK(loaded.endpoint.user == state.endpoint.user);
    CHECK(loaded.endpoint.pass == state.endpoint.pass);
    CHECK(loaded.wasCoreRunning == true);
    CHECK(loaded.lastProfileName == "MyVmessNode");
    Vmess::PruneAliveProcesses(loaded.trackedProcesses);
    CHECK(loaded.trackedProcesses.size() == 1);
    CHECK(loaded.trackedProcesses[0].pid == GetCurrentProcessId());

    DeleteFileW(sessionFile.c_str());
    return 0;
}

int TestCoreSidecarRealProcess()
{
    const uint16_t port = Vmess::GetFreeLocalPort();
    CHECK(port != 0);

    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, _countof(sysDir));
    const std::wstring cmdExe = std::wstring(sysDir) + L"\\cmd.exe";

    Vmess::CoreSidecar sidecar;
    const std::wstring cmdLine = L"\"" + cmdExe + L"\" /C more";
    CHECK(sidecar.StartWithCommandLine(cmdExe, cmdLine, L"", "hello-sidecar-stdin\r\n"));
    CHECK(WaitForSingleObject(sidecar.ProcessHandle(), 5000) == WAIT_OBJECT_0);
    sidecar.Stop();
    CHECK(sidecar.RecentLog().find("hello-sidecar-stdin") != std::string::npos);

    Vmess::CoreSidecar fastExit;
    const std::wstring exitCmd = L"\"" + cmdExe + L"\" /C exit 1";
    CHECK(fastExit.StartWithCommandLine(cmdExe, exitCmd, L"", ""));
    const DWORD t0 = GetTickCount();
    const bool ready = Vmess::WaitCoreReady(port, fastExit.ProcessHandle(), 5000);
    const DWORD elapsed = GetTickCount() - t0;
    fastExit.Stop();
    CHECK(!ready);
    CHECK(elapsed < 2000);

    // Verify SAFE_PATHS environment variable propagation to child process.
    Vmess::CoreSidecar envProbe;
    const std::wstring echoCmd = L"\"" + cmdExe + L"\" /C echo %SAFE_PATHS%";
    CHECK(envProbe.StartWithCommandLine(cmdExe, echoCmd, L"", "", L"C:\\ProxyLaneTest\\subscriptions"));
    CHECK(WaitForSingleObject(envProbe.ProcessHandle(), 5000) == WAIT_OBJECT_0);
    envProbe.Stop();
    CHECK(envProbe.RecentLog().find("C:\\ProxyLaneTest\\subscriptions") != std::string::npos);

    return 0;
}

class FakeCoreBackend : public Vmess::ICoreBackend
{
public:
    bool binaryOk = true;
    bool testConfigOk = true;
    std::string testConfigLog;
    int failPortBindCount = 0;
    int failStartCount = 0;
    int failCloseConnections = 0;
    int failSelections = 0;
    int reloadTimeouts = 0;
    uint16_t nextPort = 41000;

    int startCalls = 0;
    int stopCalls = 0;
    int testCalls = 0;
    int reloadCalls = 0;
    int selectCalls = 0;
    int closeConnectionsCalls = 0;
    std::wstring lastBootstrapPath;
    std::string lastBootstrapContent;
    std::string lastReloadPayload;
    std::string lastSelectedGroup;
    std::string lastSelectedProxy;
    bool running = false;
    std::string logText;
    HANDLE fakeEvent = NULL;

    FakeCoreBackend()
    {
        fakeEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    }
    ~FakeCoreBackend() override
    {
        if (fakeEvent)
            CloseHandle(fakeEvent);
    }

    bool VerifyBinary(const std::wstring&, const std::string&, std::string& outError) override
    {
        if (!binaryOk) { outError = "missing mihomo.exe"; return false; }
        return true;
    }

    uint16_t AllocateFreePort() override
    {
        return nextPort++;
    }

    bool TestConfig(const std::wstring&, const std::wstring&, const std::string&, std::string& outLog) override
    {
        ++testCalls;
        outLog = testConfigLog;
        return testConfigOk;
    }

    bool Start(const std::wstring&, const std::wstring&, const std::wstring& configFilePath) override
    {
        ++startCalls;
        lastBootstrapPath = configFilePath;
        {
            std::ifstream f(configFilePath.c_str(), std::ios::in | std::ios::binary);
            lastBootstrapContent.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        }
        ResetEvent(fakeEvent);
        if (failStartCount > 0)
        {
            --failStartCount;
            logText = "fatal start failure";
            running = false;
            return false;
        }
        running = true;
        logText = "mihomo started";
        return true;
    }

    bool WaitReady(uint16_t, uint16_t, const std::string&, DWORD) override
    {
        if (failPortBindCount > 0)
        {
            --failPortBindCount;
            logText = "failed to listen TCP: bind: address already in use";
            running = false;
            return false;
        }
        return running;
    }

    bool ReloadConfig(uint16_t, const std::string&, const std::string& configPayload, std::string& error) override
    {
        ++reloadCalls;
        lastReloadPayload = configPayload;
        if (reloadTimeouts > 0)
        {
            --reloadTimeouts;
            error = "simulated controller receive timeout after applying payload";
            return false;
        }
        return true;
    }

    bool SelectProxy(uint16_t, const std::string&, const std::string& groupName, const std::string& proxyName, std::string&) override
    {
        ++selectCalls;
        lastSelectedGroup = groupName;
        lastSelectedProxy = proxyName;
        return true;
    }

    bool CheckSingleSelection(uint16_t, const std::string&, const std::string&, const std::string&) override
    {
        if (failSelections == 0) return true;
        --failSelections;
        return false;
    }

    bool CloseAllConnections(uint16_t, const std::string&, std::string&) override
    {
        ++closeConnectionsCalls;
        if (failCloseConnections) { --failCloseConnections; return false; }
        return true;
    }

    void Stop() override
    {
        ++stopCalls;
        running = false;
        ResetEvent(fakeEvent);
    }

    bool IsRunning() const override { return running; }
    HANDLE ProcessHandle() const override { return running ? fakeEvent : NULL; }
    std::string RecentLog() const override { return logText; }

    void SimulateCrash()
    {
        running = false;
        logText = "panic: unexpected exit";
        SetEvent(fakeEvent);
    }
};

Vmess::VmessNode MakeValidNode(const std::string& host)
{
    Vmess::VmessNode n;
    n.remark = "Test";
    n.address = host;
    n.port = 443;
    n.uuid = "11111111-2222-3333-4444-555555555555";
    n.network = "ws";
    n.path = "/ws";
    n.tls = true;
    return n;
}

int TestCoreManagerLifecycle()
{
    const std::wstring sessionFile = MakeTempPath(L"mgr_session.json");
    const std::wstring runtimeDir = MakeTempPath(L"mgr_runtime");
    DeleteFileW(sessionFile.c_str());

    FakeCoreBackend* rawBackend = new FakeCoreBackend();
    Vmess::CoreManagerOptions opts;
    opts.coreExePath = L"C:\\fake\\core\\mihomo.exe";
    opts.runtimeDir = runtimeDir;
    opts.sessionStorePath = sessionFile;
    opts.restartBackoffMs = { 20, 20, 20 };

    Vmess::CoreManager mgr(opts, std::unique_ptr<Vmess::ICoreBackend>(rawBackend));

    // 1. Initial start launches bootstrap.yaml (without node uuid) and reloads full VMess config.
    Vmess::VmessNode nodeA = MakeValidNode("a.example.com");
    Vmess::OperationResult r1 = mgr.StartOrSwitch("ProfileA", nodeA);
    CHECK(r1.ok);
    CHECK(r1.endpoint.port == 41000);
    CHECK(mgr.IsReady());
    CHECK(rawBackend->startCalls == 1);
    CHECK(rawBackend->reloadCalls == 1);
    CHECK(rawBackend->lastBootstrapContent.find("11111111") == std::string::npos);
    CHECK(rawBackend->lastReloadPayload.find("a.example.com") != std::string::npos);
    const Vmess::SessionEndpoint ep1 = r1.endpoint;

    // 2. Record current process as a launched target.
    mgr.RecordLaunchedProcess(GetCurrentProcessId(), 0, L"TargetApp.exe");

    // 3. Hot switch to an INVALID config (fails `mihomo -t`): old core stays Ready on same endpoint without restart!
    rawBackend->testConfigOk = false;
    rawBackend->testConfigLog = "invalid outbound config";
    Vmess::VmessNode nodeBad = MakeValidNode("bad.example.com");
    Vmess::OperationResult rBad = mgr.StartOrSwitch("ProfileBad", nodeBad);
    CHECK(!rBad.ok);
    CHECK(rBad.errorCode == "vmess.err_config_test");
    CHECK(rawBackend->testCalls == 1);
    CHECK(rawBackend->startCalls == 1);
    CHECK(mgr.IsReady());
    CHECK(mgr.GetSnapshot().activeProfileName == "ProfileA");
    CHECK(mgr.GetSnapshot().endpoint.port == ep1.port);

    // 4. Hot switch to valid nodeB: pre-validates + reloads via API without restarting core!
    rawBackend->testConfigOk = true;
    rawBackend->testConfigLog.clear();
    Vmess::VmessNode nodeB = MakeValidNode("b.example.com");
    Vmess::OperationResult r2 = mgr.StartOrSwitch("ProfileB", nodeB);
    CHECK(r2.ok);
    CHECK(!r2.endpointChanged);
    CHECK(r2.endpoint.port == ep1.port);
    CHECK(r2.endpoint.user == ep1.user);
    CHECK(r2.endpoint.pass == ep1.pass);
    CHECK(rawBackend->startCalls == 1); // no process restart!
    CHECK(rawBackend->reloadCalls == 2);
    CHECK(mgr.GetSnapshot().activeProfileName == "ProfileB");

    // 5. Hot switch to Subscription A (node 1) -> reloads without restart and calls SelectProxy.
    Vmess::OperationResult rSub1 = mgr.StartOrSwitch(
        "SubA", Vmess::CoreTarget::FromSubscription("C:\\cfg\\subscriptions\\subA.yaml", "HK-01"));
    CHECK(rSub1.ok);
    CHECK(rawBackend->startCalls == 1);
    CHECK(rawBackend->reloadCalls == 3);
    CHECK(rawBackend->selectCalls == 1);
    CHECK(rawBackend->lastSelectedGroup == "PL-SELECT");
    CHECK(rawBackend->lastSelectedProxy == "HK-01");

    // 6. Hot switch within same Subscription A (node 2) -> calls SelectProxy AND closes existing connections
    //    (so persistent browser TCP/QUIC sessions switch immediately), without TestConfig/ReloadConfig/Restart.
    const int reloadsBeforeSameSub = rawBackend->reloadCalls;
    const int testsBeforeSameSub = rawBackend->testCalls;
    const int closesBeforeSameSub = rawBackend->closeConnectionsCalls;
    Vmess::OperationResult rSub2 = mgr.StartOrSwitch(
        "SubA", Vmess::CoreTarget::FromSubscription("C:\\cfg\\subscriptions\\subA.yaml", "JP-02"));
    CHECK(rSub2.ok);
    CHECK(rawBackend->startCalls == 1);
    CHECK(rawBackend->reloadCalls == reloadsBeforeSameSub);
    CHECK(rawBackend->testCalls == testsBeforeSameSub);
    CHECK(rawBackend->selectCalls == 2);
    CHECK(rawBackend->closeConnectionsCalls == closesBeforeSameSub + 1);
    CHECK(rawBackend->lastSelectedProxy == "JP-02");

    // 6b. Re-selecting the SAME active node (e.g. Test Proxy) does NOT tear down active connections.
    const int closesBeforeNoop = rawBackend->closeConnectionsCalls;
    Vmess::OperationResult rSubSame = mgr.StartOrSwitch(
        "SubA", Vmess::CoreTarget::FromSubscription("C:\\cfg\\subscriptions\\subA.yaml", "JP-02"));
    CHECK(rSubSame.ok);
    CHECK(rawBackend->selectCalls == 3);
    CHECK(rawBackend->closeConnectionsCalls == closesBeforeNoop);

    // 6c. Subscription refresh on the same cache path (forceReload=true) reloads config, selects proxy, and closes connections.
    const int reloadsBeforeRefresh = rawBackend->reloadCalls;
    const int closesBeforeRefresh = rawBackend->closeConnectionsCalls;
    Vmess::OperationResult rSubRefresh = mgr.StartOrSwitch(
        "SubA", Vmess::CoreTarget::FromSubscription("C:\\cfg\\subscriptions\\subA.yaml", "JP-02", true));
    CHECK(rSubRefresh.ok);
    CHECK(rawBackend->startCalls == 1);
    CHECK(rawBackend->reloadCalls == reloadsBeforeRefresh + 1);
    CHECK(rawBackend->selectCalls == 4);
    CHECK(rawBackend->closeConnectionsCalls == closesBeforeRefresh + 1);

    // 7. Unexpected crash triggers automatic backoff restart on the SAME session endpoint.
    const int startsBeforeCrash = rawBackend->startCalls;
    rawBackend->SimulateCrash();
    bool recovered = false;
    for (int i = 0; i < 100; ++i)
    {
        if (mgr.IsReady() && rawBackend->startCalls > startsBeforeCrash)
        {
            recovered = true;
            break;
        }
        Sleep(20);
    }
    CHECK(recovered);
    CHECK(mgr.GetSnapshot().endpoint.port == ep1.port);
    CHECK(mgr.GetSnapshot().endpoint.user == ep1.user);
    CHECK(rawBackend->lastSelectedProxy == "JP-02");

    // 8. ShutdownForHostExit preserves wasCoreRunning so next manager instance auto-recovers.
    mgr.ShutdownForHostExit();

    // 9. New CoreManager instance loads persisted session endpoint & reports ShouldAutoRecover=true;
    //    if the persisted port is occupied, it reallocates and reports the affected live process!
    FakeCoreBackend* rawBackend2 = new FakeCoreBackend();
    rawBackend2->failPortBindCount = 1;
    rawBackend2->nextPort = 42000;
    Vmess::CoreManager mgr2(opts, std::unique_ptr<Vmess::ICoreBackend>(rawBackend2));

    std::string recoverProfile;
    CHECK(mgr2.ShouldAutoRecover(recoverProfile));
    CHECK(recoverProfile == "SubA");

    Vmess::OperationResult r3 = mgr2.StartOrSwitch("ProfileB", nodeB);
    CHECK(r3.ok);
    CHECK(r3.endpointChanged);
    CHECK(r3.endpoint.port == 42001);
    CHECK(r3.affectedProcesses.size() == 1);
    CHECK(r3.affectedProcesses[0].pid == GetCurrentProcessId());

    // 10. Explicit Stop clears wasCoreRunning and cleans up bootstrap.yaml.
    mgr2.Stop();
    CHECK(!mgr2.IsReady());
    CHECK(!mgr2.ShouldAutoRecover(recoverProfile));
    CHECK(GetFileAttributesW((runtimeDir + L"\\bootstrap.yaml").c_str()) == INVALID_FILE_ATTRIBUTES);

    DeleteFileW(sessionFile.c_str());
    RemoveDirectoryW(runtimeDir.c_str());
    return 0;
}

int TestTunCoreRecovery()
{
    const auto runtimeDir = MakeTempPath(L"tun_core_runtime");
    const auto sessionFile = MakeTempPath(L"tun_core_session.json");
    DeleteFileW(sessionFile.c_str());
    auto backend = new FakeCoreBackend();
    Vmess::CoreManagerOptions options;
    options.coreExePath = L"C:\\fixture\\mihomo.exe";
    options.runtimeDir = runtimeDir;
    options.sessionStorePath = sessionFile;
    Vmess::CoreManager core(options, std::unique_ptr<Vmess::ICoreBackend>(backend));
    const auto target = Vmess::CoreTarget::FromSubscription("C:\\fixture\\nodes.yaml", "JP-02");
    const auto initial = core.StartOrSwitch("Fixture", target);
    CHECK(initial.ok);
    Vmess::CoreTarget recovery;
    CHECK(!core.CopyActiveTarget("Other profile", recovery));
    CHECK(core.CopyActiveTarget("Fixture", recovery));
    recovery.recoverConnections = true;
    const int closesBefore = backend->closeConnectionsCalls;
    const auto healthy = core.StartOrSwitch("Fixture", recovery);
    CHECK(healthy.ok && backend->startCalls == 1);
    CHECK(healthy.endpoint.port == initial.endpoint.port);
    CHECK(backend->closeConnectionsCalls == closesBefore + 1);
    CHECK(backend->lastSelectedProxy == "JP-02");
    const int reloadsBefore = backend->reloadCalls;
    recovery.forceReload = true;
    CHECK(core.StartOrSwitch("Fixture", recovery).ok && backend->reloadCalls == reloadsBefore + 1);
    CHECK(backend->startCalls == 1 && backend->lastSelectedProxy == "JP-02");
    recovery.forceReload = false;
    backend->failCloseConnections = 1;
    const auto restarted = core.StartOrSwitch("Fixture", recovery);
    CHECK(restarted.ok && backend->startCalls == 2);
    CHECK(restarted.endpoint.port == initial.endpoint.port);
    CHECK(restarted.endpoint.user == initial.endpoint.user);
    CHECK(restarted.endpoint.pass == initial.endpoint.pass);
    CHECK(backend->lastSelectedProxy == "JP-02");
    CHECK(core.CopyActiveTarget("Fixture", recovery) && !recovery.recoverConnections);
    core.Stop();
    DeleteFileW(sessionFile.c_str());
    RemoveDirectoryW(runtimeDir.c_str());
    return 0;
}

int TestManagedChain()
{
    using nlohmann::json;
    auto provider = std::make_shared<Vmess::ChainSubscriptionSnapshot>();
    provider->path = "C:\\fixture\\nodes.yaml";
    provider->digest = "fake-revision";
    Vmess::MihomoChainHop entry;
    entry.subscription = provider;
    entry.node = "Exact [node]+`";
    Vmess::MihomoChainHop exit;
    exit.proxy.type = Vmess::CustomMihomoProbeEntry::HTTP;
    exit.proxy.host = "exit.example.com";
    exit.proxy.port = 8080;
    Vmess::CoreTarget chain;
    chain.kind = Vmess::CoreTarget::Kind::Chain;
    chain.chain = {entry, exit};
    chain.chainIdentity = "chain-fixture";
    std::string output;
    Vmess::ValidationError error;
    CHECK(Vmess::BuildMihomoChainConfig(chain.chain, 42001, "u", "p", 42002, "secret", output, error));
    const auto config = json::parse(output);
    CHECK(config["rules"] == json::array({"NETWORK,UDP,REJECT", "MATCH,PL-CHAIN-2"}));
    CHECK(config["proxy-groups"][0]["empty-fallback"] == "REJECT");
    CHECK(config["proxy-providers"]["PL-CHAIN-1-FILE"]["filter"] == "\\AExact \\[node\\]\\+\\x60\\z");
    CHECK(config["proxy-providers"]["PL-CHAIN-1-FILE"]["override"]["dialer-proxy"] == "");
    CHECK(config["proxies"][0]["dialer-proxy"] == "PL-CHAIN-1");
    CHECK(Vmess::ChainRouteIdentity(chain.chain).find(provider->digest) != std::string::npos);

    const auto runtimeDir = MakeTempPath(L"managed_chain_core");
    auto backend = new FakeCoreBackend();
    Vmess::CoreManagerOptions options;
    options.coreExePath = L"C:\\fixture\\mihomo.exe";
    options.runtimeDir = runtimeDir;
    Vmess::CoreManager core(options, std::unique_ptr<Vmess::ICoreBackend>(backend));
    const auto started = core.StartOrSwitch("Previous", chain);
    CHECK(started.ok && backend->startCalls == 1);
    chain.chain[1].proxy.host = "other.example.com";
    chain.chainIdentity = "new-chain";
    backend->failSelections = 1;
    CHECK(!core.StartOrSwitch("Candidate", chain).ok);
    const auto restored = core.GetSnapshot();
    CHECK(restored.state == Vmess::CoreState::Ready && restored.activeProfileName == "Previous");
    CHECK(restored.endpoint.port == started.endpoint.port && backend->startCalls == 2);
    CHECK(backend->lastReloadPayload.find("exit.example.com") != std::string::npos);
    backend->reloadTimeouts = 1;
    CHECK(!core.StartOrSwitch("Timed out", chain).ok);
    CHECK(core.GetSnapshot().activeProfileName == "Previous" && core.IsReady());
    CHECK(core.GetSnapshot().endpoint.port == started.endpoint.port && backend->startCalls == 3);
    CHECK(backend->lastReloadPayload.find("exit.example.com") != std::string::npos);
    backend->failSelections = 2;
    CHECK(!core.StartOrSwitch("Candidate", chain).ok);
    CHECK(core.GetSnapshot().state == Vmess::CoreState::Failed && !backend->running);
    core.Stop();
    RemoveDirectoryW(runtimeDir.c_str());
    return 0;
}

int TestLatencyProbe()
{
    // 1. Verify BuildMihomoDelayProbeConfig omits socks-port and binds ephemeral external-controller.
    std::string probeCfg;
    CHECK(Vmess::BuildMihomoDelayProbeConfig("C:\\cfg\\subscriptions\\sub1.yaml", 49123, "sec_abc", probeCfg));
    json cfg = json::parse(probeCfg);
    CHECK(cfg.find("socks-port") == cfg.end());
    CHECK(cfg["external-controller"] == "127.0.0.1:49123");
    CHECK(cfg["secret"] == "sec_abc");
    CHECK(cfg["unified-delay"] == true);
    CHECK(cfg["tcp-concurrent"] == true);
    CHECK(cfg["proxy-providers"]["sub"]["type"] == "file");
    CHECK(cfg["proxy-providers"]["sub"]["path"] == "C:\\cfg\\subscriptions\\sub1.yaml");
    CHECK(cfg["proxy-groups"][0]["name"] == "PL-SELECT");
    CHECK(!cfg.contains("interface-name"));

    Vmess::SetMihomoOutboundInterfaceProvider([] { return std::string("Wired test"); });
    std::string liveConfig;
    Vmess::ValidationError error;
    const bool builtProbe = Vmess::BuildMihomoDelayProbeConfig("C:\\sub.yaml", 49123, "secret", probeCfg);
    const bool builtLive = Vmess::BuildMihomoSubscriptionConfig("C:\\sub.yaml", 49124, "user", "pass",
        49125, "secret", liveConfig, error);
    Vmess::SetMihomoOutboundInterfaceProvider(nullptr);
    CHECK(builtProbe && builtLive);
    CHECK(json::parse(probeCfg)["interface-name"] == "Wired test");
    CHECK(json::parse(liveConfig)["interface-name"] == "Wired test");

    CHECK(!Vmess::BuildMihomoDelayProbeConfig("", 49123, "sec_abc", probeCfg));
    CHECK(!Vmess::BuildMihomoDelayProbeConfig("C:\\sub.yaml", 0, "sec_abc", probeCfg));
    CHECK(!Vmess::BuildMihomoDelayProbeConfig("C:\\sub.yaml", 49123, "", probeCfg));

    // 1b. Verify BuildMihomoCustomDelayProbeConfig handles VMESS, SOCKS5, HTTP, and multi-hop CHAIN.
    std::vector<Vmess::CustomMihomoProbeEntry> customEntries;
    {
        Vmess::CustomMihomoProbeEntry s5;
        s5.type = Vmess::CustomMihomoProbeEntry::SOCKS5;
        s5.name = "MySocks";
        s5.host = "1.2.3.4";
        s5.port = 1080;
        s5.username = "u1";
        s5.password = "p1";
        customEntries.push_back(s5);

        Vmess::CustomMihomoProbeEntry hp;
        hp.type = Vmess::CustomMihomoProbeEntry::HTTP;
        hp.name = "MyHttp";
        hp.host = "5.6.7.8";
        hp.port = 8080;
        customEntries.push_back(hp);

        Vmess::CustomMihomoProbeEntry vm;
        vm.type = Vmess::CustomMihomoProbeEntry::VMESS;
        vm.name = "MyVmess";
        vm.vmess = MakeValidNode("v.example.com");
        customEntries.push_back(vm);

        Vmess::CustomMihomoProbeEntry ch;
        ch.type = Vmess::CustomMihomoProbeEntry::CHAIN;
        ch.name = "MyChain";
        ch.chainHops.push_back(s5);
        ch.chainHops.push_back(hp);
        customEntries.push_back(ch);
    }
    std::string customProbeCfg;
    CHECK(Vmess::BuildMihomoCustomDelayProbeConfig(customEntries, 49124, "sec_custom", customProbeCfg));
    json ccfg = json::parse(customProbeCfg);
    CHECK(ccfg.find("socks-port") == ccfg.end());
    CHECK(ccfg["external-controller"] == "127.0.0.1:49124");
    CHECK(ccfg["unified-delay"] == true);
    CHECK(ccfg["tcp-concurrent"] == true);
    CHECK(ccfg["proxy-groups"][0]["name"] == "PL-CUSTOM");
    CHECK(ccfg["proxy-groups"][0]["proxies"].size() == 4);
    bool foundChainExit = false;
    for (size_t i = 0; i < ccfg["proxies"].size(); ++i)
    {
        if (ccfg["proxies"][i]["name"] == "MyChain")
        {
            foundChainExit = (ccfg["proxies"][i].contains("dialer-proxy") &&
                              ccfg["proxies"][i]["dialer-proxy"] == "__pl_hop_3_0");
        }
    }
    CHECK(foundChainExit);

    // 2. MeasureTcpConnectDelayMs & MeasureCustomProfilesLatency on loopback socket + unreachable port.
    WSADATA wsa = {};
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(listenSock != INVALID_SOCKET);
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(listen(listenSock, 4) == 0);

    int addrLen = sizeof(addr);
    CHECK(getsockname(listenSock, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0);
    const uint16_t livePort = ntohs(addr.sin_port);
    CHECK(livePort != 0);

    const uint16_t closedPort = Vmess::GetFreeLocalPort();
    CHECK(closedPort != 0 && closedPort != livePort);

    std::vector<Vmess::CustomProbeTarget> targets;
    targets.push_back({ "LiveLoopback", "127.0.0.1", livePort });
    targets.push_back({ "ClosedLoopback", "127.0.0.1", closedPort });
    targets.push_back({ "EmptyHost", "", livePort });

    std::map<std::string, int> delays;
    Vmess::MeasureCustomProfilesLatency(targets, 1500, delays);
    CHECK(delays.size() == 3);
    CHECK(delays["LiveLoopback"] >= 1);
    CHECK(delays["ClosedLoopback"] == -1);
    CHECK(delays["EmptyHost"] == -1);

    auto testDelayResponse = [&](int status, const std::string& body, int expectedDelay,
        bool expectedSuccess = true, const std::string& providerName = std::string()) {
        SOCKET server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (server == INVALID_SOCKET) return false;
        sockaddr_in local = {};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(server, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0 || listen(server, 1) != 0)
        {
            closesocket(server);
            return false;
        }
        int localLen = sizeof(local);
        if (getsockname(server, reinterpret_cast<sockaddr*>(&local), &localLen) != 0)
        {
            closesocket(server);
            return false;
        }
        std::atomic<bool> requestMatched{ false };
        const std::string expectedPath = providerName.empty()
            ? "GET /proxies/Probe%20node/delay?timeout=1000&url=https%3A%2F%2Fconnectivitycheck.gstatic.com%2Fgenerate_204 HTTP/1.1"
            : "GET /providers/proxies/sub%20test/Probe%20node/healthcheck?url=https%3A%2F%2Fconnectivitycheck.gstatic.com%2Fgenerate_204&timeout=1000 HTTP/1.1";
        std::thread responder([server, status, body, expectedPath, &requestMatched]() {
            SOCKET client = accept(server, NULL, NULL);
            if (client != INVALID_SOCKET)
            {
                char request[2048] = {};
                const int requestLength = recv(client, request, sizeof(request) - 1, 0);
                requestMatched.store(requestLength > 0 && std::string(request, requestLength).find(expectedPath) != std::string::npos);
                const std::string response = "HTTP/1.1 " + std::to_string(status) + " Test\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                send(client, response.data(), static_cast<int>(response.size()), 0);
                closesocket(client);
            }
            closesocket(server);
        });

        int actualDelay = -1;
        std::string error;
        const bool measured = providerName.empty()
            ? Vmess::MihomoApi::MeasureProxyDelay(
                ntohs(local.sin_port), std::string(), "Probe node", "https://connectivitycheck.gstatic.com/generate_204",
                1000, actualDelay, error)
            : Vmess::MihomoApi::MeasureProviderProxyDelay(
                ntohs(local.sin_port), std::string(), providerName, "Probe node",
                "https://connectivitycheck.gstatic.com/generate_204", 1000, actualDelay, error);
        responder.join();
        return measured == expectedSuccess && (!measured || actualDelay == expectedDelay) && requestMatched.load();
    };
    CHECK(testDelayResponse(504, "", 0));
    CHECK(testDelayResponse(200, "{\"delay\":143}", 143));
    CHECK(testDelayResponse(404, "{\"message\":\"not found\"}", -1, false));
    CHECK(testDelayResponse(200, "{\"delay\":143}", 143, true, "sub test"));

    closesocket(listenSock);
    WSACleanup();
    return 0;
}

} // namespace

int VmessCoreTestsMain()
{
    if (TestVmessParserAndMihomoConfigGen() != 0) return 1;
    if (TestSubscriptionYamlAndStorage() != 0) return 1;
    if (TestCryptoAndSessionStore() != 0) return 1;
    if (TestCoreSidecarRealProcess() != 0) return 1;
    if (TestCoreManagerLifecycle() != 0) return 1;
    if (TestTunCoreRecovery() != 0) return 1;
    if (TestManagedChain() != 0) return 1;
    if (TestLatencyProbe() != 0) return 1;
    std::cout << "Mihomo config, subscription YAML, crypto, sidecar, CoreManager and latency probe tests passed" << std::endl;
    return 0;
}
