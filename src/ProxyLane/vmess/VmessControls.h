#pragma once

#include <afxwin.h>
#include "../Localization.h"
#include "../ModernUI.h"
#include "VmessConfig.h"
#include "VmessUiHelpers.h"

// Dynamically created VMess configuration and sidecar status controls for CPage1.
// Follows the same zero-RC-modification pattern as CSshAuthControls.
class CVmessControls
{
public:
    enum
    {
        ImportUriId = 0x2430,
        StatusLabelId,
        ViewLogId,
        StopCoreId,
        UuidLabelId,
        UuidEditId,
        SecurityLabelId,
        SecurityComboId,
        NetworkLabelId,
        NetworkComboId,
        TlsCheckId,
        DisableQuicCheckId,
        HostLabelId,
        HostEditId,
        PathLabelId,
        PathEditId,
        SniLabelId,
        SniEditId,
        AlpnLabelId,
        AlpnEditId,
        FpLabelId,
        FpComboId,
        LastId = FpComboId
    };

    static bool IsSecondaryLabelId(UINT id)
    {
        return id == UuidLabelId || id == SecurityLabelId || id == NetworkLabelId ||
               id == HostLabelId || id == PathLabelId || id == SniLabelId ||
               id == AlpnLabelId || id == FpLabelId;
    }

    void Create(CWnd* parent, CFont* font)
    {
        m_parent = parent;

        m_btnImport.Create(Localization::Get(L"vmess.import_uri"),
            WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), parent, ImportUriId);
        m_btnImport.SetVisualStyle(CModernButton::STYLE_SECONDARY);
        m_btnImport.SetBackdropColor(UiTheme::Surface());

        m_status.Create(Localization::Get(L"vmess.state_stopped"),
            WS_CHILD | SS_NOPREFIX, CRect(), parent, StatusLabelId);
        m_status.SetInlineStyle(TRUE);

        m_btnViewLog.Create(Localization::Get(L"vmess.view_log"),
            WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), parent, ViewLogId);
        m_btnViewLog.SetVisualStyle(CModernButton::STYLE_GHOST);
        m_btnViewLog.SetBackdropColor(UiTheme::Surface());

        m_btnStopCore.Create(Localization::Get(L"vmess.stop_core"),
            WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), parent, StopCoreId);
        m_btnStopCore.SetVisualStyle(CModernButton::STYLE_DANGER);
        m_btnStopCore.SetBackdropColor(UiTheme::Surface());

        m_lblUuid.Create(Localization::Get(L"vmess.uuid"), WS_CHILD | SS_NOPREFIX, CRect(), parent, UuidLabelId);
        m_editUuid.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, CRect(), parent, UuidEditId);
        m_editUuid.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)L"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");

        m_lblSecurity.Create(Localization::Get(L"vmess.security"), WS_CHILD | SS_NOPREFIX, CRect(), parent, SecurityLabelId);
        m_cbSecurity.Create(WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, CRect(), parent, SecurityComboId);
        m_cbSecurity.AddString(L"auto");
        m_cbSecurity.AddString(L"aes-128-gcm");
        m_cbSecurity.AddString(L"chacha20-poly1305");
        m_cbSecurity.AddString(L"none");
        m_cbSecurity.AddString(L"zero");
        m_cbSecurity.SetCurSel(0);

        m_lblNetwork.Create(Localization::Get(L"vmess.network"), WS_CHILD | SS_NOPREFIX, CRect(), parent, NetworkLabelId);
        m_cbNetwork.Create(WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, CRect(), parent, NetworkComboId);
        m_cbNetwork.AddString(L"tcp");
        m_cbNetwork.AddString(L"ws");
        m_cbNetwork.AddString(L"grpc");
        m_cbNetwork.SetCurSel(0);

        m_chkTls.Create(Localization::Get(L"vmess.tls"),
            WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), parent, TlsCheckId);
        m_chkDisableQuic.Create(Localization::Get(L"vmess.disable_quic"),
            WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), parent, DisableQuicCheckId);
        m_chkDisableQuic.SetCheck(BST_CHECKED);

        m_lblHost.Create(Localization::Get(L"vmess.host"), WS_CHILD | SS_NOPREFIX, CRect(), parent, HostLabelId);
        m_editHost.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, CRect(), parent, HostEditId);

        m_lblPath.Create(Localization::Get(L"vmess.path"), WS_CHILD | SS_NOPREFIX, CRect(), parent, PathLabelId);
        m_editPath.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, CRect(), parent, PathEditId);

        m_lblSni.Create(Localization::Get(L"vmess.sni"), WS_CHILD | SS_NOPREFIX, CRect(), parent, SniLabelId);
        m_editSni.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, CRect(), parent, SniEditId);

        m_lblAlpn.Create(Localization::Get(L"vmess.alpn"), WS_CHILD | SS_NOPREFIX, CRect(), parent, AlpnLabelId);
        m_editAlpn.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, CRect(), parent, AlpnEditId);
        m_editAlpn.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)L"h2, http/1.1");

        m_lblFp.Create(Localization::Get(L"vmess.fingerprint"), WS_CHILD | SS_NOPREFIX, CRect(), parent, FpLabelId);
        m_cbFp.Create(WS_CHILD | WS_TABSTOP | CBS_DROPDOWN | WS_VSCROLL, CRect(), parent, FpComboId);
        m_cbFp.AddString(L"");
        m_cbFp.AddString(L"chrome");
        m_cbFp.AddString(L"firefox");
        m_cbFp.AddString(L"safari");
        m_cbFp.AddString(L"edge");
        m_cbFp.AddString(L"randomized");
        m_cbFp.SetCurSel(0);

        CWnd* all[] = {
            &m_btnImport, &m_status, &m_btnViewLog, &m_btnStopCore,
            &m_lblUuid, &m_editUuid, &m_lblSecurity, &m_cbSecurity,
            &m_lblNetwork, &m_cbNetwork, &m_chkTls, &m_chkDisableQuic,
            &m_lblHost, &m_editHost, &m_lblPath, &m_editPath,
            &m_lblSni, &m_editSni, &m_lblAlpn, &m_editAlpn, &m_lblFp, &m_cbFp
        };
        for (size_t i = 0; i < _countof(all); ++i)
            all[i]->SetFont(font);
    }

    void OrderAfter(CWnd* previous)
    {
        CWnd* ordered[] = {
            &m_btnImport, &m_btnViewLog, &m_btnStopCore,
            &m_editUuid, &m_cbSecurity, &m_cbNetwork, &m_chkTls, &m_chkDisableQuic,
            &m_editHost, &m_editPath, &m_editSni, &m_editAlpn, &m_cbFp
        };
        for (size_t i = 0; i < _countof(ordered); ++i)
        {
            ordered[i]->SetWindowPos(previous, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            previous = ordered[i];
        }
    }

    void Load(const Vmess::VmessNode* node)
    {
        if (!m_editUuid.GetSafeHwnd())
            return;
        Vmess::VmessNode defaults;
        const Vmess::VmessNode& n = node ? *node : defaults;
        m_remark = VmessUi::FromUtf8(n.remark);
        m_editUuid.SetWindowText(VmessUi::FromUtf8(n.uuid));
        SelectComboText(m_cbSecurity, VmessUi::FromUtf8(n.security.empty() ? "auto" : n.security), 0);
        SelectComboText(m_cbNetwork, VmessUi::FromUtf8(n.network.empty() ? "tcp" : n.network), 0);
        m_chkTls.SetCheck(n.tls ? BST_CHECKED : BST_UNCHECKED);
        m_chkDisableQuic.SetCheck(n.disableQuic ? BST_CHECKED : BST_UNCHECKED);
        m_editHost.SetWindowText(VmessUi::FromUtf8(n.host));
        m_editPath.SetWindowText(VmessUi::FromUtf8(n.path));
        m_editSni.SetWindowText(VmessUi::FromUtf8(n.sni));
        m_editAlpn.SetWindowText(VmessUi::FromUtf8(n.alpn));
        m_cbFp.SetWindowText(VmessUi::FromUtf8(n.fingerprint));
        UpdateDynamicLabels();
    }

    void Read(const CString& hostAddr, const CString& portText, Vmess::VmessNode& outNode) const
    {
        outNode = Vmess::VmessNode();
        outNode.remark = VmessUi::ToUtf8(m_remark);
        CString addr = hostAddr;
        addr.Trim();
        outNode.address = VmessUi::ToUtf8(addr);
        const int portVal = _ttoi(portText);
        outNode.port = (portVal > 0 && portVal <= 65535) ? static_cast<uint16_t>(portVal) : 0;

        CString s;
        m_editUuid.GetWindowText(s); s.Trim();
        outNode.uuid = VmessUi::ToUtf8(s);

        m_cbSecurity.GetWindowText(s); s.Trim();
        outNode.security = s.IsEmpty() ? "auto" : VmessUi::ToUtf8(s);

        m_cbNetwork.GetWindowText(s); s.Trim();
        outNode.network = s.IsEmpty() ? "tcp" : VmessUi::ToUtf8(s);

        outNode.tls = (m_chkTls.GetCheck() == BST_CHECKED);
        outNode.disableQuic = (m_chkDisableQuic.GetCheck() == BST_CHECKED);

        m_editHost.GetWindowText(s); s.Trim();
        outNode.host = VmessUi::ToUtf8(s);

        m_editPath.GetWindowText(s); s.Trim();
        outNode.path = VmessUi::ToUtf8(s);

        m_editSni.GetWindowText(s); s.Trim();
        outNode.sni = VmessUi::ToUtf8(s);

        m_editAlpn.GetWindowText(s); s.Trim();
        outNode.alpn = VmessUi::ToUtf8(s);

        m_cbFp.GetWindowText(s); s.Trim();
        outNode.fingerprint = VmessUi::ToUtf8(s);
    }

    void SetCoreStatus(const Vmess::CoreStatusSnapshot& snap)
    {
        if (!m_status.GetSafeHwnd())
            return;
        CStatusLabel::Tone tone = CStatusLabel::TONE_NEUTRAL;
        const CString label = VmessUi::FormatCoreStateLabel(snap, tone);
        m_status.SetStatus(label, tone);
        m_coreActive = (snap.state == Vmess::CoreState::Starting ||
                        snap.state == Vmess::CoreState::Ready ||
                        snap.state == Vmess::CoreState::Restarting);
    }

    bool IsCoreActive() const { return m_coreActive; }

    void HideAll()
    {
        if (!m_editUuid.GetSafeHwnd())
            return;
        CWnd* all[] = {
            &m_btnImport, &m_status, &m_btnViewLog, &m_btnStopCore,
            &m_lblUuid, &m_editUuid, &m_lblSecurity, &m_cbSecurity,
            &m_lblNetwork, &m_cbNetwork, &m_chkTls, &m_chkDisableQuic,
            &m_lblHost, &m_editHost, &m_lblPath, &m_editPath,
            &m_lblSni, &m_editSni, &m_lblAlpn, &m_editAlpn, &m_lblFp, &m_cbFp
        };
        for (size_t i = 0; i < _countof(all); ++i)
            all[i]->ShowWindow(SW_HIDE);
    }

    void UpdateDynamicLabels()
    {
        if (!m_cbNetwork.GetSafeHwnd())
            return;
        CString net;
        m_cbNetwork.GetWindowText(net);
        const bool isGrpc = (net.CompareNoCase(L"grpc") == 0);
        m_lblHost.SetWindowText(Localization::Get(isGrpc ? L"vmess.grpc_authority" : L"vmess.ws_host"));
        m_lblPath.SetWindowText(Localization::Get(isGrpc ? L"vmess.grpc_service" : L"vmess.ws_path"));
    }

    // Lays out controls inside CPage1's server card. Returns the new content Y after layout.
    // When vmessSelected is false but coreStatusVisible is true (subscription selected or core still active),
    // renders the compact core status + View Log + Stop Core strip so the running core remains manageable.
    int Layout(bool vmessSelected, bool coreStatusVisible, int x, int y, int scrollY, int width, int gapX, int labelH, int fieldH)
    {
        if (!m_editUuid.GetSafeHwnd())
            return y;

        HideAll();
        if (!vmessSelected && !coreStatusVisible && !m_coreActive)
            return y;

        auto S = [this](int v) { return UiTheme::ScaleForWindow(m_parent->m_hWnd, v); };
        auto move = [scrollY](CWnd& w, int lx, int ly, int lw, int lh) {
            w.SetWindowPos(NULL, lx, ly - scrollY, max(0, lw), max(0, lh), SWP_NOZORDER | SWP_NOACTIVATE);
            w.ShowWindow(SW_SHOW);
        };

        m_cbSecurity.SetItemHeight(-1, fieldH - S(6));
        m_cbNetwork.SetItemHeight(-1, fieldH - S(6));
        m_cbFp.SetItemHeight(-1, fieldH - S(6));

        const int spacing = S(2);
        const int rowStep = labelH + spacing + fieldH + S(8);
        const int btnGap = S(8);
        const int logW = S(92);
        const int stopW = m_coreActive ? S(108) : 0;
        const int importW = vmessSelected ? S(156) : 0;

        // Status / action toolbar row
        int rightEdge = x + width;
        if (m_coreActive)
        {
            rightEdge -= stopW;
            move(m_btnStopCore, rightEdge, y, stopW, fieldH);
            rightEdge -= btnGap;
        }
        rightEdge -= logW;
        move(m_btnViewLog, rightEdge, y, logW, fieldH);
        rightEdge -= btnGap;

        int leftEdge = x;
        if (vmessSelected)
        {
            move(m_btnImport, leftEdge, y, importW, fieldH);
            leftEdge += importW + btnGap;
        }
        if (rightEdge > leftEdge + S(40))
            move(m_status, leftEdge, y, rightEdge - leftEdge, fieldH);

        y += fieldH + S(10);

        if (!vmessSelected)
            return y;

        UpdateDynamicLabels();

        // Row: UUID (68%) + Security (32%)
        const int secW = min(S(168), (width - gapX) / 3);
        const int uuidW = width - gapX - secW;
        move(m_lblUuid, x, y, uuidW, labelH);
        move(m_editUuid, x, y + labelH + spacing, uuidW, fieldH);
        move(m_lblSecurity, x + uuidW + gapX, y, secW, labelH);
        move(m_cbSecurity, x + uuidW + gapX, y + labelH + spacing, secW, S(200));
        y += rowStep;

        // Row: Network + TLS toggle + Disable QUIC toggle
        const int netW = S(110);
        move(m_lblNetwork, x, y, netW, labelH);
        move(m_cbNetwork, x, y + labelH + spacing, netW, S(160));
        const int toggleY = y + labelH + spacing + (fieldH - S(24)) / 2;
        const int tlsX = x + netW + gapX;
        const int tlsW = S(90);
        move(m_chkTls, tlsX, toggleY, tlsW, S(24));
        const int quicX = tlsX + tlsW + gapX;
        move(m_chkDisableQuic, quicX, toggleY, max(S(140), x + width - quicX), S(24));
        y += rowStep;

        // Row (ws / grpc): Host + Path
        CString net;
        m_cbNetwork.GetWindowText(net);
        if (net.CompareNoCase(L"ws") == 0 || net.CompareNoCase(L"grpc") == 0)
        {
            const int half = (width - gapX) / 2;
            move(m_lblHost, x, y, half, labelH);
            move(m_editHost, x, y + labelH + spacing, half, fieldH);
            move(m_lblPath, x + half + gapX, y, width - half - gapX, labelH);
            move(m_editPath, x + half + gapX, y + labelH + spacing, width - half - gapX, fieldH);
            y += rowStep;
        }

        // Row (TLS): SNI + ALPN + Fingerprint
        if (m_chkTls.GetCheck() == BST_CHECKED)
        {
            const int third = (width - gapX * 2) / 3;
            move(m_lblSni, x, y, third, labelH);
            move(m_editSni, x, y + labelH + spacing, third, fieldH);
            move(m_lblAlpn, x + third + gapX, y, third, labelH);
            move(m_editAlpn, x + third + gapX, y + labelH + spacing, third, fieldH);
            const int fpX = x + (third + gapX) * 2;
            move(m_lblFp, fpX, y, x + width - fpX, labelH);
            move(m_cbFp, fpX, y + labelH + spacing, x + width - fpX, S(200));
            y += rowStep;
        }

        return y;
    }

private:
    static void SelectComboText(CComboBox& combo, const CString& value, int fallbackIndex)
    {
        const int idx = combo.FindStringExact(-1, value);
        combo.SetCurSel(idx != CB_ERR ? idx : fallbackIndex);
    }

    CWnd* m_parent = NULL;
    CModernButton m_btnImport;
    CStatusLabel m_status;
    CModernButton m_btnViewLog;
    CModernButton m_btnStopCore;
    CStatic m_lblUuid;
    CSoftEdit m_editUuid;
    CStatic m_lblSecurity;
    CSoftCombo m_cbSecurity;
    CStatic m_lblNetwork;
    CSoftCombo m_cbNetwork;
    CToggleButton m_chkTls;
    CToggleButton m_chkDisableQuic;
    CStatic m_lblHost;
    CSoftEdit m_editHost;
    CStatic m_lblPath;
    CSoftEdit m_editPath;
    CStatic m_lblSni;
    CSoftEdit m_editSni;
    CStatic m_lblAlpn;
    CSoftEdit m_editAlpn;
    CStatic m_lblFp;
    CSoftCombo m_cbFp;
    CString m_remark;
    bool m_coreActive = false;
};
