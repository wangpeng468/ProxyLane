#include "CoreCrypto.h"
#include "VmessConfig.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>

#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

namespace Vmess
{
namespace
{

std::string BytesToLowerHex(const unsigned char* bytes, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        out.push_back(kHex[(bytes[i] >> 4) & 0x0F]);
        out.push_back(kHex[bytes[i] & 0x0F]);
    }
    return out;
}

bool TryBCryptRandom(unsigned char* buffer, size_t size)
{
    typedef LONG (WINAPI* PFN_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);
    const ULONG kUseSystemPreferredRng = 0x00000002UL;
    HMODULE mod = LoadLibraryW(L"bcrypt.dll");
    if (!mod)
        return false;
    PFN_BCryptGenRandom fn = reinterpret_cast<PFN_BCryptGenRandom>(
        GetProcAddress(mod, "BCryptGenRandom"));
    bool ok = false;
    if (fn)
        ok = (fn(NULL, buffer, static_cast<ULONG>(size), kUseSystemPreferredRng) >= 0);
    FreeLibrary(mod);
    return ok;
}

bool FillRandomBytes(unsigned char* buffer, size_t size)
{
    if (!buffer || size == 0)
        return false;
    if (TryBCryptRandom(buffer, size))
        return true;

    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_FULL,
            CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
    {
        return false;
    }
    const BOOL ok = CryptGenRandom(provider, static_cast<DWORD>(size), buffer);
    CryptReleaseContext(provider, 0);
    return ok != FALSE;
}

// Windows 7.1A SDK headers define CALG_SHA_256 = 0x0000800c and PROV_RSA_AES = 24.
#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800c
#endif

} // namespace

bool GenerateRandomHex(size_t byteCount, std::string& outHex)
{
    outHex.clear();
    if (byteCount == 0 || byteCount > 1024)
        return false;

    std::vector<unsigned char> buf(byteCount);
    if (!FillRandomBytes(&buf[0], buf.size()))
        return false;

    outHex = BytesToLowerHex(&buf[0], buf.size());
    SecureZeroMemory(&buf[0], buf.size());
    return true;
}

bool DpapiProtectBase64(const std::string& plaintext, std::string& outBase64)
{
    outBase64.clear();
    DATA_BLOB inBlob = {};
    inBlob.pbData = plaintext.empty()
        ? reinterpret_cast<BYTE*>(const_cast<char*>(""))
        : reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data()));
    inBlob.cbData = static_cast<DWORD>(plaintext.size());

    DATA_BLOB outBlob = {};
    if (!CryptProtectData(&inBlob, L"ProxyLaneVmess", NULL, NULL, NULL,
            CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
    {
        return false;
    }

    outBase64 = EncodeBase64Standard(outBlob.pbData, outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return !outBase64.empty();
}

bool DpapiUnprotectBase64(const std::string& base64, std::string& outPlaintext)
{
    outPlaintext.clear();
    std::string cipher;
    if (!DecodeBase64Flexible(base64, cipher) || cipher.empty())
        return false;

    DATA_BLOB inBlob = {};
    inBlob.pbData = reinterpret_cast<BYTE*>(&cipher[0]);
    inBlob.cbData = static_cast<DWORD>(cipher.size());

    DATA_BLOB outBlob = {};
    if (!CryptUnprotectData(&inBlob, NULL, NULL, NULL, NULL,
            CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
    {
        return false;
    }

    outPlaintext.assign(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return true;
}

bool ComputeBufferSha256Hex(const void* data, size_t size, std::string& outHex)
{
    outHex.clear();
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
    {
        return false;
    }

    HCRYPTHASH hash = 0;
    bool ok = false;
    if (CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash))
    {
        const BYTE* ptr = static_cast<const BYTE*>(data);
        size_t remaining = size;
        ok = true;
        while (remaining > 0)
        {
            const DWORD chunk = remaining > 0x10000000U
                ? 0x10000000U : static_cast<DWORD>(remaining);
            if (!CryptHashData(hash, ptr, chunk, 0))
            {
                ok = false;
                break;
            }
            ptr += chunk;
            remaining -= chunk;
        }
        if (ok)
        {
            BYTE digest[32] = {};
            DWORD digestLen = sizeof(digest);
            if (CryptGetHashParam(hash, HP_HASHVAL, digest, &digestLen, 0) && digestLen == 32)
            {
                outHex = BytesToLowerHex(digest, sizeof(digest));
            }
            else
            {
                ok = false;
            }
        }
        CryptDestroyHash(hash);
    }
    CryptReleaseContext(provider, 0);
    return ok;
}

bool ComputeFileSha256Hex(const std::wstring& filePath, std::string& outHex)
{
    outHex.clear();
    HANDLE file = CreateFileW(filePath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return false;

    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
    {
        CloseHandle(file);
        return false;
    }

    HCRYPTHASH hash = 0;
    bool ok = false;
    if (CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash))
    {
        std::vector<BYTE> buffer(64 * 1024);
        DWORD readBytes = 0;
        ok = true;
        while (ReadFile(file, &buffer[0], static_cast<DWORD>(buffer.size()), &readBytes, NULL))
        {
            if (readBytes == 0)
                break;
            if (!CryptHashData(hash, &buffer[0], readBytes, 0))
            {
                ok = false;
                break;
            }
        }
        if (ok && GetLastError() != ERROR_SUCCESS && readBytes != 0)
            ok = false;

        if (ok)
        {
            BYTE digest[32] = {};
            DWORD digestLen = sizeof(digest);
            if (CryptGetHashParam(hash, HP_HASHVAL, digest, &digestLen, 0) && digestLen == 32)
                outHex = BytesToLowerHex(digest, sizeof(digest));
            else
                ok = false;
        }
        CryptDestroyHash(hash);
    }

    CryptReleaseContext(provider, 0);
    CloseHandle(file);
    return ok;
}

} // namespace Vmess
