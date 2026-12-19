//
// SearchMonitorDiag.cpp
//
// Posts validated ED2K/Kad diagnostic events to an open Search Monitor.
// Does not parse wire packets and does not run library search answering.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "StdAfx.h"
#include "Envy.h"
#include "SearchMonitorDiag.h"
#include "WndMain.h"
#include "WndSearchMonitor.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif

void SearchMonitorDiagPost(
    int nProtocol,
    int nDirection,
    LPCTSTR pszType,
    LPCTSTR pszLocalText,
    const std::uint8_t* pHash,
    const SOCKADDR_IN* pEndpoint,
    LPCTSTR pszStatus)
{
	if (!pszType || !*pszType)
		return;

	CSingleLock oAppLock(&theApp.m_pSection);
	if (!oAppLock.Lock(250))
		return;

	CMainWnd* pMainWnd = theApp.SafeMainWnd();
	if (!pMainWnd)
		return;

	CRuntimeClass* pClass = RUNTIME_CLASS(CSearchMonitorWnd);
	CChildWnd* pChildWnd = NULL;
	while ((pChildWnd = pMainWnd->m_pWindows.Find(pClass, pChildWnd)) != NULL)
	{
		static_cast<CSearchMonitorWnd*>(pChildWnd)->OnDiagnosticEvent(
		    nProtocol, nDirection, pszType, pszLocalText, pHash, pEndpoint, pszStatus);
	}
}
