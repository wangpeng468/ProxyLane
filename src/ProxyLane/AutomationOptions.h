#pragma once

#include <vector>

enum AutomationExitCode
{
	AUTOMATION_EXIT_SUCCESS = 0,
	AUTOMATION_EXIT_INVALID_COMMAND_LINE = 2,
	AUTOMATION_EXIT_PROFILE_INVALID = 3,
	AUTOMATION_EXIT_PROXY_START_FAILED = 4,
	AUTOMATION_EXIT_TARGET_INVALID = 5,
	AUTOMATION_EXIT_CREATE_PROCESS_FAILED = 6,
	AUTOMATION_EXIT_INJECTION_FAILED = 7,
	AUTOMATION_EXIT_ARCH_FORWARD_FAILED = 8,
	AUTOMATION_EXIT_COMMAND_FORWARD_FAILED = 9,
	AUTOMATION_EXIT_POLICY_BLOCKED = 10,
	AUTOMATION_EXIT_ROUTE_INVALID = 11,
	AUTOMATION_EXIT_CANCELLED = 12
};

enum class LaunchProxyMode { Named, Unified, Fixed };
enum class FixedProxyOperation { None, Query, Change = 3 };

struct LaunchProxyTarget
{
	CString profileId;
	CString subscriptionId;
	CString node;
	bool IsValid() const;
};

struct AutomationOptions
{
	AutomationOptions()
		: enabled(FALSE)
		, showHelp(FALSE)
		, elevated(FALSE), packaged(FALSE), shortcut(FALSE), waitExit(FALSE)
		, literalArguments(FALSE), showWindow(-1)
	{
	}

	BOOL enabled;
	BOOL showHelp;
	CString profileName;
	LaunchProxyMode proxyMode = LaunchProxyMode::Named;
	LaunchProxyTarget proxyTarget;
	FixedProxyOperation fixedOperation = FixedProxyOperation::None;
	LaunchProxyTarget fixedTarget;
	CString recentProfileId;
	CString targetPath;
	CString applicationName;
	CString initialArguments;
	CString workingDirectory;
	BOOL elevated;
	BOOL packaged;
	BOOL shortcut; // User-created link: report failures visibly, unlike unattended CLI calls.
	BOOL waitExit; // Explicit launcher mode; ordinary --auto remains asynchronous.
	BOOL literalArguments; // Shell has already interpreted the original request.
	int showWindow; // -1 keeps the ordinary CLI's default STARTUPINFO.
	std::vector<CString> targetArguments;
	CString bootstrapEventName;
	CString shellPipe; // Shell runas helper already owns the requested elevated token.
};

CString AutomationCommandKey(const AutomationOptions& options);
BOOL ParseAutomationOptions(
	LPCWSTR commandLine,
	AutomationOptions& options,
	CString& errorMessage);

CString QuoteCommandLineArgument(const CString& argument);
BOOL ExpandLaunchEnvironment(const CString& source, CString& expanded);
CString BuildAutomationCommandLine(
	const AutomationOptions& options,
	LPCTSTR bootstrapEventName);
