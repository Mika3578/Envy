//
// SearchMonitorDiag.cpp
//
// Queues validated ED2K/Kad diagnostic events for an open Search Monitor.
// Does not parse wire packets and does not run library search answering.
// Protocol threads may already hold Transfers or Kad locks, so posting only
// takes the diagnostic queue mutex and never theApp.m_pSection.
// CCriticalSection ignores CSingleLock timeouts; CMutexEx honors them.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "StdAfx.h"
#include "Envy.h"
#include "SearchMonitorDiag.h"
#include "Settings.h"
#include "WndSearchMonitor.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif

namespace
{
struct SearchMonitorDiagQueued
{
	DWORD nSeq;
	int nProtocol;
	int nDirection;
	CString sType;
	CString sLocalText;
	CString sStatus;
	bool bHash;
	std::uint8_t hash[SMD_HASH_SIZE];
	bool bEndpoint;
	SOCKADDR_IN endpoint;
};

CMutexEx s_diagSection;
CList<SearchMonitorDiagQueued*> s_diagQueue;
DWORD s_nDiagSeq = 0;

DWORD DiagQueueCap()
{
	return Settings.Search.MonitorQueue > 0 ? Settings.Search.MonitorQueue : 128;
}
}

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

	SearchMonitorDiagQueued* pEvent = new SearchMonitorDiagQueued;
	pEvent->nProtocol = nProtocol;
	pEvent->nDirection = nDirection;
	pEvent->sType = pszType;
	pEvent->sLocalText = pszLocalText ? pszLocalText : L"";
	pEvent->sStatus = pszStatus ? pszStatus : L"";
	pEvent->bHash = pHash != NULL;
	if (pEvent->bHash)
		memcpy(pEvent->hash, pHash, SMD_HASH_SIZE);
	else
		memset(pEvent->hash, 0, SMD_HASH_SIZE);
	pEvent->bEndpoint = pEndpoint != NULL;
	if (pEvent->bEndpoint)
		pEvent->endpoint = *pEndpoint;
	else
		memset(&pEvent->endpoint, 0, sizeof(pEvent->endpoint));

	CSingleLock oLock(&s_diagSection);
	// Do not wait behind the UI drain while a Kad or Transfers lock is held.
	if (!oLock.Lock(0))
	{
		delete pEvent;
		return;
	}

	pEvent->nSeq = ++s_nDiagSeq;
	s_diagQueue.AddTail(pEvent);
	while ((DWORD)s_diagQueue.GetCount() > DiagQueueCap())
		delete s_diagQueue.RemoveHead();
}

DWORD SearchMonitorDiagCurrentSeq()
{
	CSingleLock oLock(&s_diagSection);
	if (!oLock.Lock(100))
		return 0;
	return s_nDiagSeq;
}

void SearchMonitorDiagFlush(CSearchMonitorWnd* pWnd, DWORD& nSeq)
{
	if (!pWnd)
		return;

	CList<SearchMonitorDiagQueued*> pending;
	{
		CSingleLock oLock(&s_diagSection);
		if (!oLock.Lock(100))
			return;

		for (POSITION pos = s_diagQueue.GetHeadPosition(); pos;)
		{
			const SearchMonitorDiagQueued* pEvent = s_diagQueue.GetNext(pos);
			if (pEvent->nSeq > nSeq)
				pending.AddTail(new SearchMonitorDiagQueued(*pEvent));
		}
		if (!s_diagQueue.IsEmpty())
			nSeq = s_diagQueue.GetTail()->nSeq;
		else if (s_nDiagSeq > nSeq)
			nSeq = s_nDiagSeq;
	}

	for (POSITION pos = pending.GetHeadPosition(); pos;)
	{
		SearchMonitorDiagQueued* pEvent = pending.GetNext(pos);
		pWnd->OnDiagnosticEvent(
		    pEvent->nProtocol,
		    pEvent->nDirection,
		    pEvent->sType,
		    pEvent->sLocalText.IsEmpty() ? NULL : (LPCTSTR)pEvent->sLocalText,
		    pEvent->bHash ? pEvent->hash : NULL,
		    pEvent->bEndpoint ? &pEvent->endpoint : NULL,
		    pEvent->sStatus.IsEmpty() ? NULL : (LPCTSTR)pEvent->sStatus);
		delete pEvent;
	}
}
