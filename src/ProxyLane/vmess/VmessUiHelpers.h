#pragma once

#include <afxwin.h>
#include "../Localization.h"
#include "../ModernUI.h"
#include "CoreManager.h"
#include "VmessConfig.h"

#include <string>
#include <vector>

namespace VmessUi
{

inline std::string ToUtf8(const CString& text)
{
    if (text.IsEmpty())
        return std::string();
    const int len = WideCharToMultiByte(CP_UTF8, 0, text, text.GetLength(), NULL, 0, NULL, NULL);
    if (len <= 0)
        return std::string();
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, text.GetLength(), &out[0], len, NULL, NULL);
    return out;
}

inline CString FromUtf8(const std::string& utf8)
{
    if (utf8.empty())
        return CString();
    const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), NULL, 0);
    if (len <= 0)
        return CString();
    CString out;
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.GetBuffer(len), len);
    out.ReleaseBuffer(len);
    return out;
}

inline bool ReadClipboardUnicodeText(HWND owner, CString& outText)
{
    outText.Empty();
    if (!::OpenClipboard(owner))
        return false;
    bool ok = false;
    HANDLE data = ::GetClipboardData(CF_UNICODETEXT);
    if (data)
    {
        const SIZE_T bytes = ::GlobalSize(data);
        if (bytes > 0 && bytes <= 128 * 1024)
        {
            const wchar_t* chars = static_cast<const wchar_t*>(::GlobalLock(data));
            if (chars)
            {
                const size_t maxChars = bytes / sizeof(wchar_t);
                size_t len = 0;
                while (len < maxChars && chars[len])
                    ++len;
                outText.SetString(chars, static_cast<int>(len));
                ::GlobalUnlock(data);
                ok = !outText.IsEmpty();
            }
        }
    }
    ::CloseClipboard();
    return ok;
}

inline bool CopyUnicodeTextToClipboard(HWND owner, const CString& text)
{
    if (!::OpenClipboard(owner))
        return false;
    ::EmptyClipboard();
    const SIZE_T bytes = static_cast<SIZE_T>(text.GetLength() + 1) * sizeof(wchar_t);
    HGLOBAL mem = ::GlobalAlloc(GMEM_MOVEABLE, bytes);
    bool ok = false;
    if (mem)
    {
        void* dst = ::GlobalLock(mem);
        if (dst)
        {
            memcpy(dst, static_cast<LPCWSTR>(text), bytes);
            ::GlobalUnlock(mem);
            ok = (::SetClipboardData(CF_UNICODETEXT, mem) != NULL);
        }
        if (!ok)
            ::GlobalFree(mem);
    }
    ::CloseClipboard();
    return ok;
}

inline CString FormatValidationError(const Vmess::ValidationError& err)
{
    if (!err.code.empty())
        return Localization::Get(FromUtf8(err.code));
    return Localization::Get(L"vmess.err_invalid_config");
}

inline CString FormatCoreStateLabel(const Vmess::CoreStatusSnapshot& snap, CStatusLabel::Tone& tone)
{
    switch (snap.state)
    {
    case Vmess::CoreState::Starting:
        tone = CStatusLabel::TONE_INFO;
        return Localization::Get(L"vmess.state_starting");
    case Vmess::CoreState::Ready:
        tone = CStatusLabel::TONE_SUCCESS;
        return Localization::Format(L"vmess.state_ready", static_cast<unsigned>(snap.endpoint.port));
    case Vmess::CoreState::Restarting:
        tone = CStatusLabel::TONE_WARNING;
        return Localization::Get(L"vmess.state_restarting");
    case Vmess::CoreState::Failed:
        tone = CStatusLabel::TONE_DANGER;
        return Localization::Get(L"vmess.state_failed");
    case Vmess::CoreState::Stopped:
    default:
        tone = CStatusLabel::TONE_NEUTRAL;
        return Localization::Get(L"vmess.state_stopped");
    }
}

inline CString FormatAffectedProcessesMessage(const std::vector<Vmess::TrackedProcess>& affected)
{
    CString list;
    for (size_t i = 0; i < affected.size(); ++i)
    {
        CString line;
        CString name = affected[i].name.empty() ? L"Process" : CString(affected[i].name.c_str());
        line.Format(L"\r\n%s (PID %lu)", static_cast<LPCTSTR>(name), affected[i].pid);
        list += line;
    }
    return Localization::Format(L"vmess.port_reallocated_prompt", static_cast<LPCTSTR>(list));
}

} // namespace VmessUi
