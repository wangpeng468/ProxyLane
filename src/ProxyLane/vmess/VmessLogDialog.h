#pragma once

#include <afxwin.h>
#include "../Localization.h"
#include "../ModernUI.h"
#include "VmessUiHelpers.h"

#include <vector>

class CVmessLogDialog : public CDialog
{
public:
    CVmessLogDialog(const CString& summary, const CString& logText, CWnd* parent = NULL)
        : m_summary(summary)
        , m_logText(logText)
    {
        // Build a minimal in-memory dialog template so ProxyLane.rc stays untouched.
        struct TemplateData
        {
            DLGTEMPLATE dlg;
            WORD menu;
            WORD wndClass;
            WORD title;
        };
        static TemplateData tmpl = {};
        tmpl.dlg.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
        tmpl.dlg.cx = 360;
        tmpl.dlg.cy = 230;
        InitModalIndirect(&tmpl.dlg, parent);
    }

protected:
    enum
    {
        SummaryId = 0x2490,
        LogEditId = 0x2491,
        CopyBtnId = 0x2492,
        CloseBtnId = IDOK
    };

    BOOL OnInitDialog() override
    {
        CDialog::OnInitDialog();
        SetWindowText(Localization::Get(L"vmess.log_dialog_title"));

        UiTheme::CreateUiFont(m_uiFont, m_hWnd, 9, FW_NORMAL);
        UiTheme::CreateUiFont(m_monoFont, m_hWnd, 9, FW_NORMAL, L"Consolas");
        m_bgBrush.CreateSolidBrush(UiTheme::PageBackground());

        const int w = UiTheme::ScaleForWindow(m_hWnd, 620);
        const int h = UiTheme::ScaleForWindow(m_hWnd, 420);
        SetWindowPos(NULL, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
        CenterWindow(GetParent());

        CRect rc;
        GetClientRect(&rc);
        const int pad = UiTheme::ScaleForWindow(m_hWnd, 14);
        const int btnW = UiTheme::ScaleForWindow(m_hWnd, 96);
        const int btnH = UiTheme::ScaleForWindow(m_hWnd, 30);
        const int sumH = UiTheme::ScaleForWindow(m_hWnd, 22);

        m_summaryLabel.Create(m_summary, WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
            CRect(pad, pad, rc.Width() - pad, pad + sumH), this, SummaryId);
        m_summaryLabel.SetFont(&m_uiFont);

        const int editTop = pad + sumH + UiTheme::ScaleForWindow(m_hWnd, 8);
        const int editBottom = rc.Height() - pad - btnH - UiTheme::ScaleForWindow(m_hWnd, 10);
        m_logEdit.Create(
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_HSCROLL |
            ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
            CRect(pad, editTop, rc.Width() - pad, editBottom), this, LogEditId);
        m_logEdit.SetFont(&m_monoFont);

        CString normalized = m_logText;
        normalized.Replace(L"\r\n", L"\n");
        normalized.Replace(L"\n", L"\r\n");
        if (normalized.IsEmpty())
            normalized = Localization::Get(L"vmess.log_empty");
        m_logEdit.SetWindowText(normalized);

        const int btnY = rc.Height() - pad - btnH;
        m_btnCopy.Create(Localization::Get(L"vmess.copy_log"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            CRect(pad, btnY, pad + btnW, btnY + btnH), this, CopyBtnId);
        m_btnCopy.SetFont(&m_uiFont);
        m_btnCopy.SetVisualStyle(CModernButton::STYLE_SECONDARY);
        m_btnCopy.SetBackdropColor(UiTheme::PageBackground());

        m_btnClose.Create(Localization::Get(L"common.close"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            CRect(rc.Width() - pad - btnW, btnY, rc.Width() - pad, btnY + btnH), this, CloseBtnId);
        m_btnClose.SetFont(&m_uiFont);
        m_btnClose.SetVisualStyle(CModernButton::STYLE_PRIMARY);
        m_btnClose.SetBackdropColor(UiTheme::PageBackground());

        return TRUE;
    }

    afx_msg HBRUSH OnCtlColor(CDC* dc, CWnd* wnd, UINT ctlColor)
    {
        if (ctlColor == CTLCOLOR_DLG || ctlColor == CTLCOLOR_STATIC)
        {
            if (wnd && wnd->GetDlgCtrlID() == LogEditId)
                return CDialog::OnCtlColor(dc, wnd, ctlColor);
            dc->SetBkColor(UiTheme::PageBackground());
            dc->SetTextColor(UiTheme::TextPrimary());
            return static_cast<HBRUSH>(m_bgBrush.GetSafeHandle());
        }
        return CDialog::OnCtlColor(dc, wnd, ctlColor);
    }

    afx_msg void OnCopyLog()
    {
        CString text;
        m_logEdit.GetWindowText(text);
        if (VmessUi::CopyUnicodeTextToClipboard(m_hWnd, text))
            m_btnCopy.SetWindowText(Localization::Get(L"vmess.log_copied"));
    }

    afx_msg void OnDestroy()
    {
        UiTheme::ForgetUiFonts(m_hWnd);
        CDialog::OnDestroy();
    }

    DECLARE_MESSAGE_MAP()

private:
    CString m_summary;
    CString m_logText;
    CFont m_uiFont;
    CFont m_monoFont;
    CBrush m_bgBrush;
    CStatic m_summaryLabel;
    CEdit m_logEdit;
    CModernButton m_btnCopy;
    CModernButton m_btnClose;
};

BEGIN_MESSAGE_MAP(CVmessLogDialog, CDialog)
    ON_WM_CTLCOLOR()
    ON_WM_DESTROY()
    ON_BN_CLICKED(CopyBtnId, &CVmessLogDialog::OnCopyLog)
END_MESSAGE_MAP()
