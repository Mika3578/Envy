// SPDX-License-Identifier: AGPL-3.0-or-later
// Exercise the real handlers with a disposable dump directory.
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#include "StdAfx.h"
#include "CrashReporter.cpp"
#include <map>
int wmain(int argc, wchar_t** argv)
{
	SetErrorMode(SEM_NOGPFAULTERRORBOX);
	CrashReporter::Initialize();
	GetCurrentDirectoryW(MAX_PATH, s_directory);
	PrepareLocalDump();
	CrashReporter::SetIdentity(L"1.0", L"test", L"Debug");
	if (argc != 2 || BugSplatHost::IsActive())
		return 2;
	_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#ifdef _DEBUG
	_CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_DEBUG);
	if (wcscmp(argv[1], L"assert") == 0)
	{
		std::map<int, int>::iterator it;
		return it->second;
	}
#endif
	if (wcscmp(argv[1], L"abort") == 0)
		abort();
	RaiseException(0xE0001234, EXCEPTION_NONCONTINUABLE, 0, nullptr);
	return 3;
}
