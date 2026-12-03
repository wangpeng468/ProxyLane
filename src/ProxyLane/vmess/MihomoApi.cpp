#include "MihomoApi.h"

#include "../../../third_party/nlohmann/json.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <string>

#pragma comment(lib, "ws2_32.lib")

namespace Vmess
{
namespace MihomoApi
{
namespace
{

using nlohmann::json;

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

struct RequestSocket
{
    SOCKET socket;
    WSAEVENT readyEvent = WSA_INVALID_EVENT;

    ~RequestSocket()
    {
        closesocket(socket);
        if (readyEvent != WSA_INVALID_EVENT)
            WSACloseEvent(readyEvent);
    }

    bool WaitForIo(HANDLE cancelEvent, DWORD timeoutMs) const
    {
        if (readyEvent == WSA_INVALID_EVENT || WSAGetLastError() != WSAEWOULDBLOCK)
            return false;
        const HANDLE events[] = { cancelEvent, readyEvent };
        if (WaitForMultipleObjects(_countof(events), events, FALSE, timeoutMs) != WAIT_OBJECT_0 + 1)
            return false;
        WSANETWORKEVENTS networkEvents = {};
        return WSAEnumNetworkEvents(socket, readyEvent, &networkEvents) == 0;
    }
};

std::string UrlEncodePathSegment(const std::string& s)
{
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3);
    for (size_t i = 0; i < s.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~')
        {
            out.push_back(static_cast<char>(c));
        }
        else
        {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

bool SendAll(const RequestSocket& connection, const char* data, size_t len,
    HANDLE cancelEvent, DWORD timeoutMs)
{
    size_t sent = 0;
    while (sent < len)
    {
        const int chunk = static_cast<int>((len - sent) > 65536 ? 65536 : (len - sent));
        const int rc = send(connection.socket, data + sent, chunk, 0);
        if (rc <= 0)
        {
            if (rc == SOCKET_ERROR && connection.WaitForIo(cancelEvent, timeoutMs))
                continue;
            return false;
        }
        sent += static_cast<size_t>(rc);
    }
    return true;
}

bool HttpRequestLoopback(
    uint16_t port,
    const std::string& method,
    const std::string& path,
    const std::string& secret,
    const std::string& body,
    int& outStatusCode,
    std::string& outResponseBody,
    std::string& outError,
    DWORD timeoutMs,
    HANDLE cancelEvent = NULL)
{
    outStatusCode = 0;
    outResponseBody.clear();
    outError.clear();

    if (port == 0)
    {
        outError = "API port is 0.";
        return false;
    }

    ScopedWsa wsa;
    if (!wsa.Ok())
    {
        outError = "WSAStartup failed.";
        return false;
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
    {
        outError = "Failed to create loopback socket.";
        return false;
    }
    RequestSocket connection{ s };

    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    // Non-blocking connect with timeout.
    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);
    bool connected = false;
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0)
    {
        connected = true;
    }
    else if (WSAGetLastError() == WSAEWOULDBLOCK)
    {
        fd_set writeSet, exceptSet;
        FD_ZERO(&writeSet);
        FD_ZERO(&exceptSet);
        FD_SET(s, &writeSet);
        FD_SET(s, &exceptSet);
        const DWORD connTimeout = timeoutMs < 1500 ? timeoutMs : 1500;
        timeval tv = {};
        tv.tv_sec = static_cast<long>(connTimeout / 1000);
        tv.tv_usec = static_cast<long>((connTimeout % 1000) * 1000);
        if (select(0, NULL, &writeSet, &exceptSet, &tv) > 0 && FD_ISSET(s, &writeSet))
        {
            int soErr = 0;
            int soLen = sizeof(soErr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0)
                connected = true;
        }
    }

    if (!connected)
    {
        outError = "Failed to connect to mihomo controller API.";
        return false;
    }
    const DWORD rwTimeout = timeoutMs > 0 ? timeoutMs : 3000;
    if (cancelEvent)
    {
        if (WaitForSingleObject(cancelEvent, 0) == WAIT_OBJECT_0)
        {
            outError = "Mihomo delay request cancelled.";
            return false;
        }
        // A blocking recv can outlive shutdown on Windows.
        connection.readyEvent = WSACreateEvent();
        if (connection.readyEvent == WSA_INVALID_EVENT ||
            WSAEventSelect(s, connection.readyEvent, FD_READ | FD_WRITE | FD_CLOSE) == SOCKET_ERROR)
        {
            outError = "Failed to watch the mihomo controller socket.";
            return false;
        }
    }
    else
    {
        nonBlocking = 0;
        ioctlsocket(s, FIONBIO, &nonBlocking);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rwTimeout), sizeof(rwTimeout));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&rwTimeout), sizeof(rwTimeout));
    }

    std::string req;
    req.reserve(256 + body.size());
    req += method + " " + path + " HTTP/1.1\r\n";
    req += "Host: 127.0.0.1:" + std::to_string(port) + "\r\n";
    if (!secret.empty())
        req += "Authorization: Bearer " + secret + "\r\n";
    if (!body.empty())
    {
        req += "Content-Type: application/json\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    else if (method == "PUT" || method == "POST")
    {
        req += "Content-Length: 0\r\n";
    }
    req += "Connection: close\r\n\r\n";
    if (!body.empty())
        req += body;

    if (!SendAll(connection, req.data(), req.size(), cancelEvent, rwTimeout))
    {
        outError = "Failed to send request to mihomo controller API.";
        return false;
    }

    std::string rawResp;
    char buf[4096];
    for (;;)
    {
        const int n = recv(s, buf, sizeof(buf), 0);
        if (n > 0)
        {
            rawResp.append(buf, static_cast<size_t>(n));
            if (rawResp.size() > 1024 * 1024)
                break;
        }
        else if (n == 0)
        {
            break;
        }
        else
        {
            if (connection.WaitForIo(cancelEvent, rwTimeout))
                continue;
            outError = "Timed out or failed reading mihomo controller API response.";
            return false;
        }
    }
    const size_t headerEnd = rawResp.find("\r\n\r\n");
    if (headerEnd == std::string::npos)
    {
        outError = "Malformed HTTP response from mihomo controller API.";
        return false;
    }

    const size_t lineEnd = rawResp.find("\r\n");
    const std::string statusLine = rawResp.substr(0, lineEnd);
    const size_t sp = statusLine.find(' ');
    if (sp == std::string::npos)
    {
        outError = "Invalid HTTP status line from mihomo controller API.";
        return false;
    }
    outStatusCode = std::atoi(statusLine.c_str() + sp + 1);
    const std::string headers = rawResp.substr(0, headerEnd);
    std::string headersLower = headers;
    for (size_t i = 0; i < headersLower.size(); ++i)
        headersLower[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(headersLower[i])));

    const std::string rawBody = rawResp.substr(headerEnd + 4);
    const size_t tePos = headersLower.find("transfer-encoding:");
    if (tePos != std::string::npos)
    {
        const size_t teLineEnd = headersLower.find("\r\n", tePos);
        const std::string teValue = headersLower.substr(
            tePos, teLineEnd == std::string::npos ? std::string::npos : teLineEnd - tePos);
        if (teValue.find("chunked") != std::string::npos)
        {
            std::string decoded;
            size_t pos = 0;
            while (pos < rawBody.size())
            {
                const size_t crlf = rawBody.find("\r\n", pos);
                if (crlf == std::string::npos)
                    break;
                std::string sizeStr = rawBody.substr(pos, crlf - pos);
                const size_t semi = sizeStr.find(';');
                if (semi != std::string::npos)
                    sizeStr.resize(semi);
                char* endPtr = NULL;
                const unsigned long chunkSize = std::strtoul(sizeStr.c_str(), &endPtr, 16);
                if (endPtr == sizeStr.c_str())
                    break;
                pos = crlf + 2;
                if (chunkSize == 0)
                    break;
                if (pos + chunkSize > rawBody.size())
                {
                    decoded.append(rawBody, pos, rawBody.size() - pos);
                    break;
                }
                decoded.append(rawBody, pos, chunkSize);
                pos += chunkSize;
                if (pos + 2 <= rawBody.size() && rawBody[pos] == '\r' && rawBody[pos + 1] == '\n')
                    pos += 2;
            }
            outResponseBody = decoded;
            return true;
        }
    }

    outResponseBody = rawBody;
    return true;
}

bool MeasureDelayAtPath(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& path,
    DWORD delayTimeoutMs,
    int& outDelayMs,
    std::string& outError,
    HANDLE cancelEvent)
{
    outDelayMs = -1;
    outError.clear();

    int status = 0;
    std::string respBody;
    const DWORD httpTimeout = delayTimeoutMs + 3000;
    if (!HttpRequestLoopback(apiPort, "GET", path, secret, std::string(), status, respBody, outError,
        httpTimeout, cancelEvent))
        return false;

    if (status == 408 || status == 504)
    {
        outDelayMs = 0;
        return true;
    }
    if (status != 200)
    {
        outError = respBody.empty()
            ? ("GET " + path + " returned HTTP " + std::to_string(status))
            : respBody;
        return false;
    }

    try
    {
        const json parsed = json::parse(respBody);
        if (parsed.is_object() && parsed.contains("delay") && parsed["delay"].is_number())
        {
            const int ms = parsed["delay"].get<int>();
            if (ms >= 0)
            {
                outDelayMs = ms;
                return true;
            }
        }
        outError = "Missing positive delay in mihomo response.";
        return false;
    }
    catch (const std::exception& ex)
    {
        outError = ex.what();
        return false;
    }
}

} // namespace

bool CheckVersion(uint16_t apiPort, const std::string& secret, DWORD timeoutMs)
{
    int status = 0;
    std::string body, err;
    if (!HttpRequestLoopback(apiPort, "GET", "/version", secret, std::string(), status, body, err, timeoutMs))
        return false;
    return status == 200;
}

bool CheckSingleSelection(uint16_t apiPort, const std::string& secret,
    const std::string& group, const std::string& expected, DWORD timeoutMs)
{
    int status = 0;
    std::string body, error;
    if (!HttpRequestLoopback(apiPort, "GET", "/proxies/" + UrlEncodePathSegment(group),
            secret, std::string(), status, body, error, timeoutMs) || status != 200)
        return false;
    const json state = json::parse(body, nullptr, false);
    return state.is_object() && state.contains("now") && state["now"] == expected &&
        state.contains("all") && state["all"] == json::array({expected});
}

bool ReloadConfigPayload(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& configPayload,
    std::string& outError,
    DWORD timeoutMs)
{
    outError.clear();
    const std::string reqBody = json({ { "payload", configPayload } }).dump();
    int status = 0;
    std::string respBody;
    if (!HttpRequestLoopback(apiPort, "PUT", "/configs?force=true", secret, reqBody, status, respBody, outError, timeoutMs))
        return false;
    if (status == 200 || status == 204)
        return true;
    outError = respBody.empty()
        ? ("PUT /configs returned HTTP " + std::to_string(status))
        : respBody;
    return false;
}

bool SelectProxy(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& groupName,
    const std::string& proxyName,
    std::string& outError,
    DWORD timeoutMs)
{
    outError.clear();
    const std::string path = "/proxies/" + UrlEncodePathSegment(groupName);
    const std::string reqBody = json({ { "name", proxyName } }).dump();
    int status = 0;
    std::string respBody;
    if (!HttpRequestLoopback(apiPort, "PUT", path, secret, reqBody, status, respBody, outError, timeoutMs))
        return false;
    if (status == 200 || status == 204)
        return true;
    outError = respBody.empty()
        ? ("PUT " + path + " returned HTTP " + std::to_string(status))
        : respBody;
    return false;
}

bool CloseAllConnections(
    uint16_t apiPort,
    const std::string& secret,
    std::string& outError,
    DWORD timeoutMs)
{
    outError.clear();
    int status = 0;
    std::string respBody;
    if (!HttpRequestLoopback(apiPort, "DELETE", "/connections", secret, std::string(), status, respBody, outError, timeoutMs))
        return false;
    if (status == 200 || status == 204)
        return true;
    outError = respBody.empty()
        ? ("DELETE /connections returned HTTP " + std::to_string(status))
        : respBody;
    return false;
}

bool MeasureGroupDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& groupName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    std::map<std::string, int>& outDelays,
    std::string& outError)
{
    outDelays.clear();
    outError.clear();

    const DWORD effectiveDelayTimeout = delayTimeoutMs > 0 ? delayTimeoutMs : 10000;
    const std::string effectiveUrl = testUrl.empty() ? "https://connectivitycheck.gstatic.com/generate_204" : testUrl;
    const std::string path =
        "/group/" + UrlEncodePathSegment(groupName) +
        "/delay?timeout=" + std::to_string(effectiveDelayTimeout) +
        "&url=" + UrlEncodePathSegment(effectiveUrl);

    int status = 0;
    std::string respBody;
    const DWORD httpTimeout = effectiveDelayTimeout + 6000;
    if (!HttpRequestLoopback(apiPort, "GET", path, secret, std::string(), status, respBody, outError, httpTimeout))
        return false;

    // Mihomo returns 504 when every node in the group timed out or errored.
    if (status == 504)
        return true;

    if (status != 200)
    {
        outError = respBody.empty()
            ? ("GET " + path + " returned HTTP " + std::to_string(status))
            : respBody;
        return false;
    }

    try
    {
        const json parsed = json::parse(respBody);
        if (!parsed.is_object())
        {
            outError = "Unexpected non-object JSON from group delay API.";
            return false;
        }
        for (json::const_iterator it = parsed.begin(); it != parsed.end(); ++it)
        {
            if (it.value().is_number())
            {
                const int ms = it.value().get<int>();
                if (ms > 0)
                    outDelays[it.key()] = ms;
            }
        }
        return true;
    }
    catch (const std::exception& ex)
    {
        outError = ex.what();
        return false;
    }
}

bool MeasureProxyDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& proxyName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    int& outDelayMs,
    std::string& outError,
    HANDLE cancelEvent)
{
    if (proxyName.empty())
    {
        outDelayMs = -1;
        outError.clear();
        outError = "Proxy name is empty.";
        return false;
    }

    const DWORD effectiveDelayTimeout = delayTimeoutMs > 0 ? delayTimeoutMs : 10000;
    const std::string effectiveUrl = testUrl.empty() ? "https://connectivitycheck.gstatic.com/generate_204" : testUrl;
    const std::string path =
        "/proxies/" + UrlEncodePathSegment(proxyName) + "/delay" +
        "?timeout=" + std::to_string(effectiveDelayTimeout) +
        "&url=" + UrlEncodePathSegment(effectiveUrl);
    return MeasureDelayAtPath(apiPort, secret, path, effectiveDelayTimeout, outDelayMs, outError, cancelEvent);
}

bool MeasureProviderProxyDelay(
    uint16_t apiPort,
    const std::string& secret,
    const std::string& providerName,
    const std::string& proxyName,
    const std::string& testUrl,
    DWORD delayTimeoutMs,
    int& outDelayMs,
    std::string& outError,
    HANDLE cancelEvent)
{
    if (providerName.empty() || proxyName.empty())
    {
        outDelayMs = -1;
        outError.clear();
        outError = providerName.empty() ? "Proxy provider name is empty." : "Proxy name is empty.";
        return false;
    }

    const DWORD effectiveDelayTimeout = delayTimeoutMs > 0 ? delayTimeoutMs : 10000;
    const std::string effectiveUrl = testUrl.empty() ? "https://connectivitycheck.gstatic.com/generate_204" : testUrl;
    const std::string path =
        "/providers/proxies/" + UrlEncodePathSegment(providerName) + "/" +
        UrlEncodePathSegment(proxyName) + "/healthcheck?url=" + UrlEncodePathSegment(effectiveUrl) +
        "&timeout=" + std::to_string(effectiveDelayTimeout);
    return MeasureDelayAtPath(apiPort, secret, path, effectiveDelayTimeout, outDelayMs, outError, cancelEvent);
}

} // namespace MihomoApi
} // namespace Vmess
