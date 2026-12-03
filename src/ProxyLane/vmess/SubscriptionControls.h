#pragma once

#include <afxwin.h>
#include "../Localization.h"
#include "../ModernUI.h"
#include "SubscriptionStore.h"
#include "VmessUiHelpers.h"

#include <string>
#include <vector>

// Dynamically created subscription configuration and node selection controls for CPage1.
class CSubscriptionControls
{
public:
    enum
    {
        UrlLabelId = 0x2460,
        UrlEditId,
        RefreshBtnId,
        RefreshStatusId,
        NodeLabelId,
        NodeComboId,
        LastId = NodeComboId
    };

    static bool IsSecondaryLabelId(UINT id)
    {
        return id == UrlLabelId || id == NodeLabelId;
    }

    void Create(CWnd* parent, CFont* font)
    {
        m_parent = parent;

        m_lblUrl.Create(Localization::Get(L"sub.url"), WS_CHILD | SS_NOPREFIX, CRect(), parent, UrlLabelId);
        m_editUrl.Create(WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD, CRect(), parent, UrlEditId);
        m_editUrl.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)L"https://...");

        m_btnRefresh.Create(Localization::Get(L"sub.refresh"),
            WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), parent, RefreshBtnId);
        m_btnRefresh.SetVisualStyle(CModernButton::STYLE_SECONDARY);
        m_btnRefresh.SetBackdropColor(UiTheme::Surface());

        m_refreshStatus.Create(L"", WS_CHILD | SS_NOPREFIX, CRect(), parent, RefreshStatusId);
        m_refreshStatus.SetInlineStyle(TRUE);

        m_lblNode.Create(Localization::Get(L"sub.node"), WS_CHILD | SS_NOPREFIX, CRect(), parent, NodeLabelId);
        m_cbNode.Create(WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, CRect(), parent, NodeComboId);

        CWnd* all[] = {
            &m_lblUrl, &m_editUrl, &m_btnRefresh, &m_refreshStatus,
            &m_lblNode, &m_cbNode
        };
        for (size_t i = 0; i < _countof(all); ++i)
            all[i]->SetFont(font);
    }

    void OrderAfter(CWnd* previous)
    {
        CWnd* ordered[] = {
            &m_editUrl, &m_btnRefresh, &m_cbNode
        };
        for (size_t i = 0; i < _countof(ordered); ++i)
        {
            ordered[i]->SetWindowPos(previous, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            previous = ordered[i];
        }
    }

    void HideAll()
    {
        if (!m_editUrl.GetSafeHwnd())
            return;
        CWnd* all[] = {
            &m_lblUrl, &m_editUrl, &m_btnRefresh, &m_refreshStatus,
            &m_lblNode, &m_cbNode
        };
        for (size_t i = 0; i < _countof(all); ++i)
            all[i]->ShowWindow(SW_HIDE);
    }

    void Load(const Vmess::SubscriptionConfig* sub, const std::vector<Vmess::SubscriptionNode>& nodes)
    {
        if (!m_editUrl.GetSafeHwnd())
            return;
        Vmess::SubscriptionConfig defaults;
        const Vmess::SubscriptionConfig& s = sub ? *sub : defaults;
        m_editUrl.SetWindowText(VmessUi::FromUtf8(s.url));
        SetNodes(nodes, VmessUi::FromUtf8(s.selectedNode));
        UpdateStatusDisplay(s, false);
    }

    void SetNodes(const std::vector<Vmess::SubscriptionNode>& nodes, const CString& selectedNodeName)
    {
        m_nodes = nodes;
        if (!m_cbNode.GetSafeHwnd())
            return;
        m_cbNode.ResetContent();
        int desiredSel = CB_ERR;
        for (size_t i = 0; i < nodes.size(); ++i)
        {
            CString name = VmessUi::FromUtf8(nodes[i].name);
            CString type = VmessUi::FromUtf8(nodes[i].type);
            type.MakeUpper();
            CString label = type.IsEmpty() ? name : (name + L" \x00b7 " + type);
            m_cbNode.AddString(label);
            if (!selectedNodeName.IsEmpty() && name == selectedNodeName)
                desiredSel = static_cast<int>(i);
        }
        if (desiredSel == CB_ERR && !nodes.empty())
            desiredSel = 0;
        m_cbNode.SetCurSel(desiredSel);
        m_cbNode.EnableWindow(!nodes.empty());
    }

    void UpdateStatusDisplay(const Vmess::SubscriptionConfig& sub, bool refreshing)
    {
        if (!m_refreshStatus.GetSafeHwnd())
            return;
        if (m_btnRefresh.GetSafeHwnd())
            m_btnRefresh.EnableWindow(!refreshing);
        if (refreshing)
        {
            m_refreshStatus.SetStatus(Localization::Get(L"sub.refreshing"), CStatusLabel::TONE_INFO);
            return;
        }
        if (sub.lastUpdate.empty() && sub.lastResult.empty())
        {
            m_refreshStatus.SetStatus(Localization::Get(L"sub.never_updated"), CStatusLabel::TONE_NEUTRAL);
            return;
        }
        CString text;
        if (!sub.lastUpdate.empty() && !sub.lastResult.empty())
            text = VmessUi::FromUtf8(sub.lastUpdate + " · " + sub.lastResult);
        else
            text = VmessUi::FromUtf8(sub.lastUpdate.empty() ? sub.lastResult : sub.lastUpdate);
        const bool failed = (sub.lastResult.rfind("ERR:", 0) == 0 || sub.lastResult.find("failed") != std::string::npos);
        m_refreshStatus.SetStatus(text, failed ? CStatusLabel::TONE_DANGER : CStatusLabel::TONE_SUCCESS);
    }

    CString ReadUrl() const
    {
        if (!m_editUrl.GetSafeHwnd())
            return CString();
        CString url;
        m_editUrl.GetWindowText(url);
        url.Trim();
        return url;
    }

    CString GetSelectedNodeName() const
    {
        if (!m_cbNode.GetSafeHwnd())
            return CString();
        const int idx = m_cbNode.GetCurSel();
        if (idx < 0 || idx >= static_cast<int>(m_nodes.size()))
            return CString();
        return VmessUi::FromUtf8(m_nodes[static_cast<size_t>(idx)].name);
    }

    const std::vector<Vmess::SubscriptionNode>& Nodes() const { return m_nodes; }

    int Layout(int x, int y, int scrollY, int width, int urlOffset, int gapX, int labelH, int fieldH)
    {
        if (!m_editUrl.GetSafeHwnd())
            return y;

        auto S = [this](int v) { return UiTheme::ScaleForWindow(m_parent->m_hWnd, v); };
        auto move = [scrollY](CWnd& w, int lx, int ly, int lw, int lh) {
            w.SetWindowPos(NULL, lx, ly - scrollY, max(0, lw), max(0, lh), SWP_NOZORDER | SWP_NOACTIVATE);
            w.ShowWindow(SW_SHOW);
        };

        m_cbNode.SetItemHeight(-1, fieldH - S(6));
        m_cbNode.SetDroppedWidth(max(width, S(320)));

        const int spacing = S(2);
        const int rowStep = labelH + spacing + fieldH + S(8);

        // The URL shares the proxy type row.
        move(m_lblUrl, x + urlOffset, y, width - urlOffset, labelH);
        move(m_editUrl, x + urlOffset, y + labelH + spacing, width - urlOffset, fieldH);
        y += rowStep;

        // Row 2: Refresh button + status
        const int btnW = S(116);
        move(m_btnRefresh, x, y, btnW, fieldH);
        const int statusX = x + btnW + gapX;
        if (x + width > statusX + S(40))
            move(m_refreshStatus, statusX, y, x + width - statusX, fieldH);
        y += fieldH + S(10);

        // Row 3: Node dropdown
        move(m_lblNode, x, y, width, labelH);
        move(m_cbNode, x, y + labelH + spacing, width, S(240));
        y += rowStep;

        return y;
    }

private:
    CWnd* m_parent = NULL;
    CStatic m_lblUrl;
    CSoftEdit m_editUrl;
    CModernButton m_btnRefresh;
    CStatusLabel m_refreshStatus;
    CStatic m_lblNode;
    CSoftCombo m_cbNode;
    std::vector<Vmess::SubscriptionNode> m_nodes;
};
