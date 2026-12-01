#pragma once

#include <cstddef>
#include <string>

namespace Vmess
{

// Generates cryptographically strong random bytes encoded as lowercase hex.
// Uses BCryptGenRandom dynamically when available, falling back to CryptGenRandom.
bool GenerateRandomHex(size_t byteCount, std::string& outHex);

// Encrypts plaintext using Windows DPAPI (current user scope) and encodes as Base64.
bool DpapiProtectBase64(const std::string& plaintext, std::string& outBase64);

// Decodes Base64 and decrypts using Windows DPAPI (current user scope).
bool DpapiUnprotectBase64(const std::string& base64, std::string& outPlaintext);

// Computes lowercase hex SHA-256 digest of a file on disk.
bool ComputeFileSha256Hex(const std::wstring& filePath, std::string& outHex);

// Computes lowercase hex SHA-256 digest of an in-memory buffer.
bool ComputeBufferSha256Hex(const void* data, size_t size, std::string& outHex);

} // namespace Vmess
