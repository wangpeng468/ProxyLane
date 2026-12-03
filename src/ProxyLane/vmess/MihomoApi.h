#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <map>
#include <string>

namespace Vmess
{
namespace MihomoApi
{

// Verifies mihomo external-controller is reachable on 127.0.0.1:apiPort via GET /version.
bool CheckVersion(uint16_t apiPort, const std::string& secret, DWORD timeoutMs = 1000);
bool CheckSingleSelection(uint16_t apiPort, const std::string& secret,
    const std::string& group, const std::string& expected, DWORD timeoutMs = 1000);

// Hot-reloads mihomo runtime configuration via PUT /configs?force=true {"payload": "..."}.
bool ReloadConfigPayload(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& configPayload,
    std::string& outError,
    DWORD timeoutMs = 5000);

// Selects a proxy inside a select group via PUT /proxies/<groupName> {"name": "..."}.
bool SelectProxy(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& groupName,
    const std::string& proxyName,
    std::string& outError,
    DWORD timeoutMs = 3000);

// Closes all active TCP/UDP connections via DELETE /connections so hot-switched nodes take effect immediately.
bool CloseAllConnections(
    uint16_t apiPort,
    const std::string& secret,
    std::string& outError,
    DWORD timeoutMs = 3000);

// Measures latency (ms) of all proxies in a proxy group via GET /group/<groupName>/delay.
// On HTTP 200, outDelays receives reachable nodes; on HTTP 504 (all timed out), returns true with empty outDelays.
bool MeasureGroupDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& groupName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    std::map<std::string, int>& outDelays,
    std::string& outError);

// Measures latency (ms) of a single proxy via GET /proxies/<proxyName>/delay.
// Returns true with outDelayMs = 0 when the proxy times out.
bool MeasureProxyDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& proxyName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    int& outDelayMs,
    std::string& outError,
    HANDLE cancelEvent = NULL);

// Measures latency (ms) of a proxy-provider node via its provider health-check API.
// Returns true with outDelayMs = 0 when the node times out.
bool MeasureProviderProxyDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& providerName,
    const std::string& proxyName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    int& outDelayMs,
    std::string& outError,
    HANDLE cancelEvent = NULL);

} // namespace MihomoApi
} // namespace Vmess
