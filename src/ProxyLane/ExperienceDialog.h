#pragma once

#include "ModernUI.h"
#include <functional>

class CExperienceDialog : public CDialog
{
public:
	CExperienceDialog(CWnd* parent, const CString& title, int width, int height)
		: m_title(title), m_width(width), m_height(height)
	{
		m_template.dialog.style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU;
		m_template.dialog.cx = 220;
		m_template.dialog.cy = 120;
		InitModalIndirect(&m_template.dialog, parent);
	}

	std::function<void()> initialize;
	std::function<bool(UINT, UINT)> command;
	std::function<void()> tick;
	std::function<void()> closing;
	std::function<bool()> canClose;

	int Scale(int value) const { return UiTheme::ScaleForWindow(m_hWnd, value); }
	CRect Bounds(int x, int y, int width, int height) const
	{
		return CRect(Scale(x), Scale(y), Scale(x + width), Scale(y + height));
	}
	CFont* Font() { return &m_font; }
	HWND Add(LPCTSTR type, const CString& text, DWORD styles, UINT id, int x, int y, int width, int height)
	{
		const CRect bounds = Bounds(x, y, width, height);
		const HWND child = ::CreateWindowEx(0, type, text, WS_CHILD | WS_VISIBLE | styles,
			bounds.left, bounds.top, bounds.Width(), bounds.Height(), m_hWnd,
			reinterpret_cast<HMENU>(static_cast<UINT_PTR>(id)), AfxGetInstanceHandle(), NULL);
		if (child) ::SendMessage(child, WM_SETFONT, reinterpret_cast<WPARAM>(m_font.GetSafeHandle()), TRUE);
		return child;
	}
	void Button(const CString& text, UINT id, int x, int y, int width)
	{
		Add(L"BUTTON", text, WS_TABSTOP | BS_PUSHBUTTON, id, x, y, width, 28);
	}
	void Enable(UINT id, bool enabled)
	{
		if (CWnd* control = GetDlgItem(id)) control->EnableWindow(enabled);
	}

protected:
	BOOL OnInitDialog() override
	{
		CDialog::OnInitDialog();
		SetWindowText(m_title);
		UiTheme::CreateUiFont(m_font, m_hWnd, 9, FW_NORMAL);
		CRect bounds(0, 0, Scale(m_width), Scale(m_height));
		AdjustWindowRectEx(&bounds, GetStyle(), FALSE, GetExStyle());
		SetWindowPos(NULL, 0, 0, bounds.Width(), bounds.Height(), SWP_NOMOVE | SWP_NOZORDER);
		CenterWindow(GetParent());
		if (initialize) initialize();
		if (tick) SetTimer(1, 80, NULL);
		return TRUE;
	}
	BOOL OnCommand(WPARAM wParam, LPARAM lParam) override
	{
		return command && command(LOWORD(wParam), HIWORD(wParam)) ? TRUE : CDialog::OnCommand(wParam, lParam);
	}
	void OnCancel() override
	{
		if (canClose && !canClose()) return;
		if (closing) closing();
		CDialog::OnCancel();
	}
	void OnOK() override
	{
		if (CWnd* ok = GetDlgItem(IDOK))
			if (ok->IsWindowEnabled()) CDialog::OnOK();
	}
	LRESULT WindowProc(UINT message, WPARAM wParam, LPARAM lParam) override
	{
		if (message == WM_TIMER && wParam == 1 && tick) { tick(); return 0; }
		return CDialog::WindowProc(message, wParam, lParam);
	}

private:
	struct TemplateData { DLGTEMPLATE dialog; WORD menu, windowClass, title; } m_template{};
	CString m_title;
	int m_width, m_height;
	CFont m_font;
};
