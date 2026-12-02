#include "stdafx.h"
#include "ProxyChainLayers.h"
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <string>
#pragma comment(lib, "secur32.lib")

namespace
{
    // Used only on the probe worker. Socket events, including SSH channel
    // notifications, are dispatched on the same thread that owns the layers.
    class Tunnel : public CAsyncSocketEx
    {
    public:
        CProxyChainLayers layers;
        DWORD deadline;
        HANDLE cancel;
        bool connected = false, closed = false, failed = false;
        explicit Tunnel(DWORD limit, HANDLE cancelled = NULL) : deadline(limit), cancel(cancelled) {}
        bool Cancelled() const { return cancel && WaitForSingleObject(cancel, 0) == WAIT_OBJECT_0; }
        bool TimedOut() const { return static_cast<LONG>(deadline - GetTickCount()) <= 0; }
        ~Tunnel()
        {
            Close();
            if (layers.HasSsh()) SshSessionManager::ShutdownCurrentThread();
            layers.Free();
        }

        void OnConnect(int error) override { connected = !error; failed = error != 0; }
        void OnClose(int error) override { closed = true; if (error) failed = true; }
        int OnLayerCallback(const CAsyncSocketExLayer*, int type, int code, WPARAM, LPARAM) override
        {
            if (type == LAYERCALLBACK_LAYERSPECIFIC && code && code != PROXYSTATUS_LISTENSOCKETCREATED)
                failed = true;
            return 1;
        }
        bool Dispatch()
        {
            LONG left = static_cast<LONG>(deadline - GetTickCount());
            const DWORD count = cancel ? 1 : 0;
            if (failed || closed || left <= 0 ||
                MsgWaitForMultipleObjects(count, cancel ? &cancel : NULL, FALSE, left, QS_ALLINPUT) != WAIT_OBJECT_0 + count)
                return false;
            MSG msg;
            while (PeekMessage(&msg, NULL, 0, 0, PM_REMOVE))
            {
                DispatchMessage(&msg);
                if (TimedOut() || Cancelled()) return false;
            }
            return !failed;
        }
        bool Open(const ProxyInfo* route, int count, const char* host)
        {
            if (Cancelled() || !layers.Add(*this, route, count, SshSessionUse::Test) ||
                !Create(0, SOCK_STREAM, FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE))
                return false;
            if (!Connect(host, 443) && WSAGetLastError() != WSAEWOULDBLOCK) return false;
            while (!connected) if (!Dispatch()) return false;
            return true;
        }
        bool Write(const char* data, size_t size)
        {
            while (size)
            {
                int n = Send(data, static_cast<int>(size));
                if (n > 0) { data += n; size -= n; }
                else if (n == 0 || WSAGetLastError() != WSAEWOULDBLOCK || !Dispatch()) return false;
            }
            return true;
        }
        bool Read(std::vector<char>& buffered)
        {
            char data[16384];
            while (buffered.size() < 128 * 1024 && !TimedOut() && !Cancelled())
            {
                int n = Receive(data, sizeof(data));
                if (n > 0) { buffered.insert(buffered.end(), data, data + n); return true; }
                if (n == 0 || WSAGetLastError() != WSAEWOULDBLOCK || !Dispatch()) break;
            }
            return false;
        }
    };

    class TlsClient
    {
        CredHandle credentials;
        CtxtHandle context;
        Tunnel& tunnel;
        std::vector<char> buffered;
        void KeepExtra(ULONG count) { buffered.erase(buffered.begin(), buffered.end() - count); }
    public:
        explicit TlsClient(Tunnel& socket) : tunnel(socket)
        {
            SecInvalidateHandle(&credentials);
            SecInvalidateHandle(&context);
        }
        ~TlsClient()
        {
            if (SecIsValidHandle(&context)) DeleteSecurityContext(&context);
            if (SecIsValidHandle(&credentials)) FreeCredentialsHandle(&credentials);
        }
        bool Connect(const char* host)
        {
            SCHANNEL_CRED cred = {};
            cred.dwVersion = SCHANNEL_CRED_VERSION;
            cred.dwFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
            if (AcquireCredentialsHandleA(NULL, const_cast<char*>(UNISP_NAME_A), SECPKG_CRED_OUTBOUND,
                NULL, &cred, NULL, NULL, &credentials, NULL) != SEC_E_OK) return false;
            const ULONG flags = ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_ALLOCATE_MEMORY |
                ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT;
            bool first = true;
            for (;;)
            {
                SecBuffer in[2] = {{static_cast<ULONG>(buffered.size()), SECBUFFER_TOKEN, buffered.data()}, {}};
                SecBuffer out = {0, SECBUFFER_TOKEN, NULL};
                SecBufferDesc input = {SECBUFFER_VERSION, 2, in}, output = {SECBUFFER_VERSION, 1, &out};
                ULONG attributes = 0;
                SECURITY_STATUS status = InitializeSecurityContextA(&credentials, first ? NULL : &context,
                    const_cast<char*>(host), flags, 0, SECURITY_NATIVE_DREP, first ? NULL : &input, 0,
                    &context, &output, &attributes, NULL);
                first = false;
                bool sent = !out.cbBuffer || tunnel.Write(static_cast<const char*>(out.pvBuffer), out.cbBuffer);
                if (out.pvBuffer) FreeContextBuffer(out.pvBuffer);
                if (!sent) return false;
                if (status != SEC_E_INCOMPLETE_MESSAGE)
                {
                    if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_OK) return false;
                    KeepExtra(in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0);
                    if (status == SEC_E_OK) return true;
                    if (!buffered.empty()) continue;
                }
                if (!tunnel.Read(buffered)) return false;
            }
        }
        bool SendGet(const char* host, const char* path, const char* accept = "application/json")
        {
            SecPkgContext_StreamSizes sizes;
            if (QueryContextAttributes(&context, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK) return false;
            std::string request = std::string("GET ") + path + " HTTP/1.1\r\nHost: " + host +
                "\r\nConnection: close\r\nAccept: " + accept + "\r\nAccept-Encoding: identity\r\n\r\n";
            if (request.size() > sizes.cbMaximumMessage) return false;
            std::vector<char> frame(sizes.cbHeader + request.size() + sizes.cbTrailer);
            char* body = frame.data() + sizes.cbHeader;
            memcpy(body, request.data(), request.size());
            SecBuffer parts[4] = {{sizes.cbHeader, SECBUFFER_STREAM_HEADER, frame.data()},
                {static_cast<ULONG>(request.size()), SECBUFFER_DATA, body},
                {sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, body + request.size()}, {}};
            SecBufferDesc message = {SECBUFFER_VERSION, 4, parts};
            if (EncryptMessage(&context, 0, &message, 0) != SEC_E_OK) return false;
            for (int i = 0; i < 3; ++i)
                if (!tunnel.Write(static_cast<const char*>(parts[i].pvBuffer), parts[i].cbBuffer)) return false;
            return true;
        }
        // Read a single authenticated TLS record. An empty record with eof set
        // denotes close_notify, which is required for a close-delimited body.
        bool ReadRecord(std::string& response, bool& eof)
        {
            for (;;)
            {
                if (buffered.empty() && !tunnel.Read(buffered)) return false;
                SecBuffer parts[4] = {{static_cast<ULONG>(buffered.size()), SECBUFFER_DATA, buffered.data()}, {}, {}, {}};
                SecBufferDesc message = {SECBUFFER_VERSION, 4, parts};
                SECURITY_STATUS result = DecryptMessage(&context, &message, 0, NULL);
                if (result == SEC_E_INCOMPLETE_MESSAGE) { if (!tunnel.Read(buffered)) return false; continue; }
                if (result == SEC_I_CONTEXT_EXPIRED) { eof = true; return true; }
                if (result != SEC_E_OK) return false;
                ULONG extra = 0;
                for (const SecBuffer& part : parts)
                {
                    if (part.BufferType == SECBUFFER_DATA)
                        response.append(static_cast<const char*>(part.pvBuffer), part.cbBuffer);
                    if (part.BufferType == SECBUFFER_EXTRA) extra = part.cbBuffer;
                }
                KeepExtra(extra);
                return true;
            }
        }
    };

    enum ChunkResult { NeedMore, InvalidChunk, CompleteBody };

    ChunkResult ReadChunks(const std::string& response, size_t& cursor, std::string& decoded, size_t limit)
    {
        while (cursor < response.size())
        {
            const size_t line = response.find("\r\n", cursor);
            if (line == std::string::npos)
                return response.size() - cursor > 1024 ? InvalidChunk : NeedMore;
            if (line - cursor > 1024) return InvalidChunk;
            std::string sizeText = response.substr(cursor, line - cursor);
            const size_t extension = sizeText.find(';');
            if (extension != std::string::npos) sizeText.resize(extension);
            if (sizeText.empty() || sizeText.size() > 8 ||
                sizeText.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                return InvalidChunk;
            const size_t count = strtoul(sizeText.c_str(), NULL, 16);
            if (count > limit - decoded.size()) return InvalidChunk;
            const size_t data = line + 2;
            if (!count)
            {
                if (response.compare(data, 2, "\r\n") == 0)
                    return response.size() == data + 2 ? CompleteBody : InvalidChunk;
                const size_t trailers = response.find("\r\n\r\n", data);
                if (trailers == std::string::npos) return NeedMore;
                return trailers + 4 == response.size() ? CompleteBody : InvalidChunk;
            }
            if (response.size() - data < count + 2) return NeedMore;
            if (response.compare(data + count, 2, "\r\n")) return InvalidChunk;
            decoded.append(response, data, count);
            cursor = data + count + 2;
        }
        return NeedMore;
    }
}

// Reject conflicting framing, incomplete responses and oversized JSON.
BOOL WINAPI QueryTimezoneHttps(const ProxyInfo* route, int count, DWORD source,
    DWORD timeout, char* body, DWORD capacity, DWORD* length)
{
    const char* hosts[] = {"ipwho.is", "ipinfo.io"};
    const char* paths[] = {"/?fields=success,ip,timezone,country_code", "/json"};
    if (!route || count < 1 || source >= _countof(hosts) || !body || !length || !timeout) return FALSE;
    *length = 0;
    Tunnel tunnel(GetTickCount() + min(timeout, 4000UL));
    TlsClient tls(tunnel);
    const char* host = hosts[source];
    if (!tunnel.Open(route, count, host) || !tls.Connect(host) || !tls.SendGet(host, paths[source])) return FALSE;
    std::string response;
    size_t start = 0, cursor = 0, expected = std::string::npos;
    const DWORD limit = min(capacity, 16384UL);
    bool eof = false, chunked = false;
    std::string decoded;
    while (!eof && static_cast<LONG>(tunnel.deadline - GetTickCount()) > 0)
    {
        if (!tls.ReadRecord(response, eof) || response.size() > 65536) return FALSE;
        if (!start)
        {
            size_t end = response.find("\r\n\r\n");
            if (end == std::string::npos) { if (response.size() > 16384) return FALSE; continue; }
            if (end > 16384 || (response.compare(0, 13, "HTTP/1.0 200 ") && response.compare(0, 13, "HTTP/1.1 200 "))) return FALSE;
            start = end + 4;
            cursor = start;
            size_t pos = response.find("\r\n") + 2;
            while (pos < end)
            {
                size_t next = response.find("\r\n", pos);
                std::string field = response.substr(pos, next - pos);
                pos = next + 2;
                if (!_strnicmp(field.c_str(), "Transfer-Encoding:", 18))
                {
                    const size_t value = field.find_first_not_of(" \t", 18);
                    if (chunked || value == std::string::npos || _stricmp(field.c_str() + value, "chunked")) return FALSE;
                    chunked = true;
                    continue;
                }
                if (_strnicmp(field.c_str(), "Content-Length:", 15)) continue;
                size_t digit = field.find_first_not_of(" \t", 15);
                if (expected != std::string::npos || digit == std::string::npos ||
                    field.find_first_not_of("0123456789", digit) != std::string::npos) return FALSE;
                expected = strtoul(field.c_str() + digit, NULL, 10);
                if (expected > limit) return FALSE;
            }
            if (chunked && expected != std::string::npos) return FALSE;
        }
        if (chunked)
        {
            const ChunkResult result = ReadChunks(response, cursor, decoded, limit);
            if (result == InvalidChunk) return FALSE;
            if (result == NeedMore) continue;
            if (decoded.empty()) return FALSE;
            memcpy(body, decoded.data(), decoded.size());
            *length = static_cast<DWORD>(decoded.size());
            return TRUE;
        }
        size_t size = response.size() - start;
        if (size > limit || size > expected) return FALSE;
        if (size && (size == expected || (eof && expected == std::string::npos)))
        {
            memcpy(body, response.data() + start, size);
            *length = static_cast<DWORD>(size);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL WINAPI MeasureProxyChainHttps(const ProxyInfo* route, int count, BOOL download, HANDLE cancel,
    DWORD* elapsed, DWORD* bytes, BOOL* limited)
{
    if (!route || count < 1 || !elapsed || !bytes || !limited) return FALSE;
    *elapsed = *bytes = 0;
    *limited = FALSE;
    const DWORD started = GetTickCount();
    Tunnel tunnel(started + 10000, cancel);
    TlsClient tls(tunnel);
    const char* host = download ? "speed.cloudflare.com" : "connectivitycheck.gstatic.com";
    const char* path = download ? "/__down?bytes=8388608" : "/generate_204";
    if (!tunnel.Open(route, count, host) || !tls.Connect(host) || !tls.SendGet(host, path, "*/*"))
        return FALSE;

    std::string buffer;
    bool eof = false;
    size_t headerEnd;
    while ((headerEnd = buffer.find("\r\n\r\n")) == std::string::npos)
        if (buffer.size() > 16384 || eof || !tls.ReadRecord(buffer, eof))
            return FALSE;
    if (headerEnd > 16384 || buffer.size() < 13 ||
        (buffer.compare(0, 9, "HTTP/1.1 ") && buffer.compare(0, 9, "HTTP/1.0 ")) ||
        buffer.compare(9, 4, download ? "200 " : "204 ") || tunnel.Cancelled())
        return FALSE;
    if (!download)
    {
        *elapsed = max(1UL, GetTickCount() - started);
        return TRUE;
    }

    const size_t unknown = std::string::npos;
    size_t remaining = unknown;
    bool chunked = false;
    for (size_t pos = buffer.find("\r\n") + 2; pos < headerEnd;)
    {
        const size_t next = buffer.find("\r\n", pos);
        const auto line = buffer.substr(pos, next - pos);
        pos = next + 2;
        if (!_strnicmp(line.c_str(), "Transfer-Encoding:", 18))
        {
            const size_t value = line.find_first_not_of(" \t", 18);
            if (chunked || value == unknown || _stricmp(line.c_str() + value, "chunked")) return FALSE;
            chunked = true;
        }
        else if (!_strnicmp(line.c_str(), "Content-Length:", 15))
        {
            const size_t value = line.find_first_not_of(" \t", 15);
            if (remaining != unknown || value == unknown || line.size() - value > 10 ||
                line.find_first_not_of("0123456789", value) != unknown) return FALSE;
            const ULONGLONG length = _strtoui64(line.c_str() + value, NULL, 10);
            remaining = length > 8388609 ? 8388609 : static_cast<size_t>(length);
        }
    }
    if (chunked && remaining != unknown) return FALSE;
    buffer.erase(0, headerEnd + 4);
    const DWORD limit = 8 * 1024 * 1024;
    DWORD received = 0, bodyStarted = 0;
    bool chunkEnd = false, complete = false;
    while (!tunnel.Cancelled())
    {
        if (chunked)
        {
            if (chunkEnd && buffer.size() >= 2)
            {
                if (buffer.compare(0, 2, "\r\n")) return FALSE;
                buffer.erase(0, 2);
                chunkEnd = false;
                remaining = unknown;
            }
            if (remaining == unknown && !chunkEnd)
            {
                const size_t end = buffer.find("\r\n");
                if (end != unknown)
                {
                    const auto line = buffer.substr(0, end);
                    const auto ext = line.find(';');
                    const auto digits = line.substr(0, ext);
                    if (end > 1024 || digits.empty() || digits.size() > 8 ||
                        digits.find_first_not_of("0123456789abcdefABCDEF") != unknown) return FALSE;
                    remaining = strtoul(digits.c_str(), NULL, 16);
                    buffer.erase(0, end + 2);
                    if (remaining == 0) { complete = true; break; }
                }
                else if (buffer.size() > 1024) return FALSE;
            }
        }
        if (!chunked || (remaining != unknown && !chunkEnd))
        {
            const size_t length = min(buffer.size(), min(remaining, (size_t)(limit - received)));
            if (length)
            {
                if (!received) bodyStarted = GetTickCount();
                received += static_cast<DWORD>(length);
                buffer.erase(0, length);
                if (remaining != unknown) remaining -= length;
            }
            if (received == limit || (!chunked && remaining == 0)) { complete = true; break; }
            if (chunked && remaining == 0)
            {
                chunkEnd = true;
                if (buffer.size() >= 2) continue;
            }
        }
        if (eof)
        {
            complete = !chunked && remaining == unknown;
            break;
        }
        if (!tls.ReadRecord(buffer, eof)) break;
    }
    const DWORD duration = received ? GetTickCount() - bodyStarted : 0;
    if (tunnel.Cancelled() || !received ||
        (!complete && (!tunnel.TimedOut() || received < 65536 || duration < 1000))) return FALSE;
    *elapsed = max(1UL, duration);
    *bytes = received;
    *limited = !complete;
    return TRUE;
}
