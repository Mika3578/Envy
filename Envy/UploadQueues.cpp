//
// UploadQueues.cpp
//
// This file is part of Envy (getenvy.com) � 2016-2018
// Portions copyright Shareaza 2002-2007 and PeerProject 2008-2014
//
// Envy is free software. You may redistribute and/or modify it
// under the terms of the GNU Affero General Public License
// as published by the Free Software Foundation (fsf.org);
// version 3 or later at your option. (AGPLv3)
//
// Envy is distributed in the hope that it will be useful,
// but AS-IS WITHOUT ANY WARRANTY; without even implied warranty
// of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU Affero General Public License 3.0 for details:
// (http://www.gnu.org/licenses/agpl.html)
//

#include "StdAfx.h"
#include "Settings.h"
#include "Envy.h"
#include "UploadQueues.h"
#include "UploadQueue.h"
#include "UploadTransfer.h"
#include "SharedFile.h"
#include "Download.h"
#include "Network.h"
#include "TransferSettingsLimits.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug

CUploadQueues UploadQueues;

// Bounded lock waits for position lookups. Callers that pass a
// QueuePositionState* and hit the timeout (qpsTransientBusy) must retry on
// their next periodic ranking pass instead of dropping the client or calling
// Enqueue. Callers that omit pState still see -1 and must not treat that as
// "no queue" when they might already be seated.
static const DWORD UPLOAD_QUEUE_NETWORK_LOCK_WAIT = 500; // ms
static const DWORD UPLOAD_QUEUE_LOCK_WAIT = 250;         // ms

// Contention logs repeat at most once per interval; the event counter keeps
// the suppressed volume visible in the next logged message. The sentinel
// makes the first contention event log immediately instead of half a
// minute into uptime.
static const DWORD UPLOAD_QUEUE_CONTENTION_LOG_INTERVAL = 30000; // ms

//////////////////////////////////////////////////////////////////////
// CUploadQueues construction

CUploadQueues::CUploadQueues()
    : m_pTorrentQueue(new CUploadQueue())
    , m_pHistoryQueue(new CUploadQueue())
    , m_nContentionEvents(0)
    , m_tLastContentionLog(-(LONG)UPLOAD_QUEUE_CONTENTION_LOG_INTERVAL)
    , m_bDonkeyLimited(FALSE)
{
	m_pHistoryQueue->m_bExpanded = FALSE;
}

CUploadQueues::~CUploadQueues()
{
	Clear();
	delete m_pHistoryQueue;
	delete m_pTorrentQueue;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues enqueue and dequeue

BOOL CUploadQueues::Enqueue(CUploadTransfer* pUpload, BOOL bForce)
{
	CQuickLock oLock( m_pSection );

	ASSERT( pUpload != NULL );

	Dequeue( pUpload );

	ASSERT( pUpload->m_pQueue == NULL );

	if ( pUpload->m_nSize == 0 ) return FALSE;

	for ( POSITION pos = GetIterator(); pos; )
	{
		CUploadQueue* pQueue = GetNext( pos );

		if ( pQueue->CanAccept(	pUpload->m_nProtocol, pUpload->m_sName, pUpload->m_nSize,
								( pUpload->m_bFilePartial ? CUploadQueue::ulqPartial : CUploadQueue::ulqLibrary ),
								pUpload->m_sFileTags ) )
		{
			if ( pQueue->Enqueue( pUpload, bForce, bForce ) ) return TRUE;
		}
	}

	return FALSE;
}

BOOL CUploadQueues::Dequeue(CUploadTransfer* pUpload)
{
	CQuickLock oLock( m_pSection );

	ASSERT( pUpload != NULL );

	if ( Check( pUpload->m_pQueue ) )
		return pUpload->m_pQueue->Dequeue( pUpload );

	pUpload->m_pQueue = NULL;
	return FALSE;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues position lookup and optional start

void CUploadQueues::LogContention(CUploadTransfer* pUpload)
{
	const ULONG nEvents = (ULONG)InterlockedIncrement(&m_nContentionEvents);
	const DWORD tNow = GetTickCount();
	const LONG tLast = m_tLastContentionLog;

	if (tNow - (DWORD)tLast < UPLOAD_QUEUE_CONTENTION_LOG_INTERVAL) return;

	// Best-effort single winner: a lost update only delays the next message.
	if (InterlockedCompareExchange(&m_tLastContentionLog, (LONG)tNow, tLast) == tLast)
	{
		theApp.Message(MSG_ERROR, L"Upload queue position contention for %s: %lu lookups deferred since startup.",
		               (LPCTSTR)pUpload->m_sAddress, nEvents);
	}
}

int CUploadQueues::GetPosition(CUploadTransfer* pUpload, BOOL bStart, QueuePositionState* pState)
{
	ASSERT( pUpload != NULL );

	QueuePositionState nLocalState = qpsNoQueue;
	QueuePositionState& nResult = pState != NULL ? *pState : nLocalState;

	if (theApp.m_bClosing)
	{
		// Teardown owns the transfer; do not contest locks on the way out.
		nResult = qpsShutdown;
		DEBUG_ONLY(theApp.Message(MSG_DEBUG, L"Upload queue position lookup skipped during shutdown for %s.",
		                          (LPCTSTR)pUpload->m_sAddress));
		return -1;
	}

	int nPosition = -1;
	bool bBusy = false;

	{
		CSingleLock oLock1(&Network.m_pSection);
		CSingleLock oLock2(&m_pSection);
		if (oLock1.Lock(UPLOAD_QUEUE_NETWORK_LOCK_WAIT) &&
		    oLock2.Lock(UPLOAD_QUEUE_LOCK_WAIT))
		{
			if (Check(pUpload->m_pQueue))
			{
				nPosition = pUpload->m_pQueue->GetPosition(pUpload, bStart);
				if (nPosition >= 0)
					nResult = qpsReady;
				else
				{
					// The upload is no longer tracked by its queue.
					pUpload->m_pQueue = NULL;
					nResult = qpsNoQueue;
				}
			}
			else
			{
				// The upload has no valid queue: it was deleted or is no
				// longer tracked.
				pUpload->m_pQueue = NULL;
				nResult = qpsNoQueue;
			}
		}
		else
			bBusy = true;
	}
	// Both lock scopes have ended, so diagnostics never extend or block the
	// bounded critical sections.

	if (bBusy)
	{
		nResult = qpsTransientBusy;
		LogContention(pUpload);
		return -1;
	}

	if (nResult == qpsNoQueue)
		theApp.Message(MSG_ERROR, L"Rejecting Upload connection to %s, no valid upload queue.", (LPCTSTR)pUpload->m_sAddress);

	return nResult == qpsReady ? nPosition : -1;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues position stealing

BOOL CUploadQueues::StealPosition(CUploadTransfer* pTarget, CUploadTransfer* pSource)
{
	CQuickLock oLock( m_pSection );

	ASSERT( pTarget != NULL );
	ASSERT( pSource != NULL );

	Dequeue( pTarget );

	if ( ! Check( pSource->m_pQueue ) ) return FALSE;

	return pSource->m_pQueue->StealPosition( pTarget, pSource );
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues reorder queues

BOOL CUploadQueues::Reorder(CUploadQueue* pQueue, CUploadQueue* pBefore)
{
	CQuickLock oLock( m_pSection );

	POSITION pos1 = m_pList.Find( pQueue );
	if ( pos1 == NULL ) return FALSE;

	if ( pBefore != NULL )
	{
		POSITION pos2 = m_pList.Find( pBefore );
		if ( pos2 == NULL || pos1 == pos2 ) return FALSE;
		m_pList.RemoveAt( pos1 );
		m_pList.InsertBefore( pos2, pQueue );
	}
	else
	{
		m_pList.RemoveAt( pos1 );
		m_pList.AddTail( pQueue );
	}

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues create and delete queues

CUploadQueue* CUploadQueues::Create(LPCTSTR pszName, BOOL bTop)
{
	CQuickLock oLock( m_pSection );

	CUploadQueue* pQueue = new CUploadQueue();
	if ( pszName != NULL ) pQueue->m_sName = pszName;
	pQueue->m_bEnable = ! bTop;

	if ( bTop )
		m_pList.AddHead( pQueue );
	else
		m_pList.AddTail( pQueue );

	return pQueue;
}

void CUploadQueues::Delete(CUploadQueue* pQueue)
{
	CQuickLock oLock( m_pSection );

	if ( ! Check( pQueue ) )
		return;

	if ( POSITION pos = m_pList.Find( pQueue ) )
		m_pList.RemoveAt( pos );

	delete pQueue;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues queue selection

CUploadQueue* CUploadQueues::SelectQueue(PROTOCOLID nProtocol, CLibraryFile const * const pFile)
{
	return SelectQueue( nProtocol, pFile->m_sName, pFile->GetSize(), CUploadQueue::ulqLibrary, pFile->m_sShareTags );
}

CUploadQueue* CUploadQueues::SelectQueue(PROTOCOLID nProtocol, CDownload const * const pFile)
{
	return SelectQueue( nProtocol, pFile->m_sName, pFile->m_nSize, CUploadQueue::ulqPartial );
}

CUploadQueue* CUploadQueues::SelectQueue(PROTOCOLID nProtocol, LPCTSTR pszName, QWORD nSize, DWORD nFileState, LPCTSTR pszShareTags)
{
	CQuickLock oLock( m_pSection );

	int nIndex = 0;
	for ( POSITION pos = GetIterator(); pos; nIndex++ )
	{
		CUploadQueue* pQueue = GetNext( pos );
		pQueue->m_nIndex = nIndex;
		if ( pQueue->CanAccept( nProtocol, pszName, nSize, nFileState, pszShareTags ) )
			return pQueue;
	}

	return NULL;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues bandwidth methods

DWORD CUploadQueues::GetTotalBandwidthPoints( BOOL ActiveOnly )
{
	CQuickLock oLock( m_pSection );
	DWORD nCount = 0;
	CUploadQueue *pQptr;

	for ( POSITION pos = GetIterator(); pos; )
	{
		pQptr = GetNext( pos );
		if ( ActiveOnly )
		{
			if ( ! pQptr->m_bEnable )
				continue;

			if ( ( pQptr->m_nProtocols & ( 1 << PROTOCOL_ED2K ) ) != 0 )
			{
				if ( ! Settings.eDonkey.EnableAlways && ! Settings.eDonkey.Enabled )
					continue;
			}
		}
		nCount += pQptr->m_nBandwidthPoints;
	}

	return nCount;
}

BOOL CUploadQueues::IsTransferAvailable()
{
	CQuickLock oLock( m_pSection );

	for ( POSITION pos = GetIterator(); pos; )
	{
		if ( GetNext( pos )->GetAvailableBandwidth() > 0 ) return TRUE;
	}

	return FALSE;
}

BOOL CUploadQueues::CanUpload(PROTOCOLID nProtocol, CLibraryFile const * const pFile, BOOL bCanQueue)
{
	if ( pFile->m_nSize == 0 ) return FALSE;
	if ( ! pFile->IsAvailable() ) return FALSE;

	if ( nProtocol == PROTOCOL_G1 || nProtocol == PROTOCOL_G2 )
		nProtocol = PROTOCOL_HTTP;

	CQuickLock oLock( m_pSection );

	for ( POSITION pos = GetIterator(); pos; )
	{
		CUploadQueue* pQueue = GetNext( pos );

		if ( pQueue->CanAccept(	nProtocol, pFile->m_sName, pFile->m_nSize, CUploadQueue::ulqLibrary, pFile->m_sShareTags ) )
		{
			if ( ! bCanQueue || ! pQueue->IsFull() )
				return TRUE;
		}
	}

	return FALSE;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues management

void CUploadQueues::Clear()
{
	CQuickLock oLock( m_pSection );

	for ( POSITION pos = GetIterator(); pos; )
	{
		delete GetNext( pos );
	}

	m_pList.RemoveAll();
}

BOOL CUploadQueues::Load()
{
	CQuickLock oLock( m_pSection );

	CFile pFile;
	if ( ! pFile.Open( Settings.General.UserPath + L"\\Data\\UploadQueues.dat", CFile::modeRead ) )
		return FALSE;

	try
	{
		CArchive ar( &pFile, CArchive::load );
		Serialize( ar );
		ar.Close();
	}
	catch ( CException* pException )
	{
		pException->Delete();
		return FALSE;
	}

	pFile.Close();
	return TRUE;
}

BOOL CUploadQueues::Save()
{
	CQuickLock oLock( m_pSection );

	CFile pFile;
	if ( ! pFile.Open( Settings.General.UserPath + L"\\Data\\UploadQueues.dat", CFile::modeWrite | CFile::modeCreate ) )
		return FALSE;

	try
	{
		CArchive ar( &pFile, CArchive::store );
		Serialize( ar );
		ar.Close();
	}
	catch ( CException* pException )
	{
		pException->Delete();
		return FALSE;
	}

	pFile.Close();
	return TRUE;
}

void CUploadQueues::CreateDefault()
{
	CString strQueueName;

	if ( Settings.Connection.OutSpeed > 100 )	// >100 Kb/s (Broadband)
	{
		LoadString( strQueueName, IDS_UPLOAD_QUEUE_ED2K_PARTIALS );
		CUploadQueue* pQueue = Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 30;
		pQueue->m_nProtocols		= (1<<PROTOCOL_ED2K);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqPartial;
		pQueue->m_nCapacity			= 2000;
		pQueue->m_nMinTransfers		= 2;
		pQueue->m_nMaxTransfers		= 4;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 10*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_ED2K_CORE );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 10;
		pQueue->m_nProtocols		= (1<<PROTOCOL_ED2K);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqLibrary;
		pQueue->m_nCapacity			= 2000;
		pQueue->m_nMinTransfers		= 1;
		pQueue->m_nMaxTransfers		= 4;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 10*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_PARTIAL_FILES );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 30;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqPartial;
		pQueue->m_nMinTransfers		= 2;
		pQueue->m_nMaxTransfers		= 4;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 5*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_SMALL_FILES );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 10;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqLibrary;
		pQueue->m_nMaxSize			= 10 * 1024 * 1024;
		pQueue->m_nCapacity			= 8;
		pQueue->m_nMinTransfers		= 2;
		pQueue->m_nMaxTransfers		= 4;
		pQueue->m_bRewardUploaders	= FALSE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_LARGE_FILES );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 30;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqLibrary;
		pQueue->m_nMinSize			= 10 * 1024 * 1024;
		pQueue->m_nMinTransfers		= 3;
		pQueue->m_nMaxTransfers		= 4;
		pQueue->m_nCapacity			= 10;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 60*60;
		pQueue->m_bRewardUploaders	= FALSE;
	}
	else if ( Settings.Connection.OutSpeed > 50 )	// >50 Kb/s (Slow Broadband/ISDN)
	{
		LoadString( strQueueName, IDS_UPLOAD_QUEUE_ED2K_CORE );
		CUploadQueue* pQueue		= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 20;
		pQueue->m_nProtocols		= (1<<PROTOCOL_ED2K);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqBoth;
		pQueue->m_nCapacity			= 500;
		pQueue->m_nMinTransfers		= 1;
		pQueue->m_nMaxTransfers		= 3;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 30*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_PARTIAL_FILES );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 20;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqPartial;
		pQueue->m_nCapacity			= 8;
		pQueue->m_nMinTransfers		= 1;
		pQueue->m_nMaxTransfers		= 3;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 20*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_COMPLETE );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 20;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqLibrary;
		pQueue->m_nCapacity			= 8;
		pQueue->m_nMinTransfers		= 2;
		pQueue->m_nMaxTransfers		= 3;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 20*60;
		pQueue->m_bRewardUploaders	= FALSE;
	}
	else  // < 50 Kb/s (Dial up modem)
	{
		LoadString( strQueueName, IDS_UPLOAD_QUEUE_ED2K_CORE );
		CUploadQueue* pQueue		= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 20;
		pQueue->m_nProtocols		= (1<<PROTOCOL_ED2K);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqBoth;
		pQueue->m_nCapacity			= 500;
		pQueue->m_nMinTransfers		= 1;
		pQueue->m_nMaxTransfers		= 2;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 30*60;
		pQueue->m_bRewardUploaders	= TRUE;

		LoadString( strQueueName, IDS_UPLOAD_QUEUE_QUEUE );
		pQueue						= Create( strQueueName );
		pQueue->m_nBandwidthPoints	= 30;
		pQueue->m_nProtocols		= (1<<PROTOCOL_HTTP);
		pQueue->m_nFileStateFlag	= CUploadQueue::ulqBoth;
		pQueue->m_nCapacity			= 5;
		pQueue->m_nMinTransfers		= 1;
		pQueue->m_nMaxTransfers		= 2;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nRotateTime		= 20*60;
		pQueue->m_bRewardUploaders	= FALSE;
	}

	Save();
}

void CUploadQueues::Validate()
{
	CQuickLock oLock( m_pSection );

	const bool bHTTP_NoPartial =
		SelectQueue( PROTOCOL_HTTP, L"Filename", 1, CUploadQueue::ulqPartial ) == NULL ||
		SelectQueue( PROTOCOL_HTTP, L"Filename", SIZE_UNKNOWN - 1, CUploadQueue::ulqPartial ) == NULL;
	const bool bHTTP_NoLibrary =
		SelectQueue( PROTOCOL_HTTP, L"Filename", 1, CUploadQueue::ulqLibrary ) == NULL ||
		SelectQueue( PROTOCOL_HTTP, L"Filename", SIZE_UNKNOWN - 1, CUploadQueue::ulqLibrary ) == NULL;

	const bool bED2K_NoPartial =
		SelectQueue( PROTOCOL_ED2K, L"Filename", 1, CUploadQueue::ulqPartial ) == NULL ||
		SelectQueue( PROTOCOL_ED2K, L"Filename", SIZE_UNKNOWN - 1, CUploadQueue::ulqPartial ) == NULL;
	const bool bED2K_NoLibrary =
		SelectQueue( PROTOCOL_ED2K, L"Filename", 1, CUploadQueue::ulqLibrary ) == NULL ||
		SelectQueue( PROTOCOL_ED2K, L"Filename", SIZE_UNKNOWN - 1, CUploadQueue::ulqLibrary ) == NULL;

	if ( bHTTP_NoPartial || bHTTP_NoLibrary )
	{
		CUploadQueue* pQueue		= Create( LoadString( IDS_UPLOAD_QUEUE_HTTP_GUARD ) );
		pQueue->m_nProtocols		= ( 1 << PROTOCOL_HTTP );
		pQueue->m_nMaxTransfers		= 5;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nFileStateFlag	= ( bHTTP_NoPartial && bHTTP_NoLibrary ) ?
			CUploadQueue::ulqBoth : ( bHTTP_NoPartial ? CUploadQueue::ulqPartial : CUploadQueue::ulqLibrary );

		if ( Settings.Connection.OutSpeed > 100 )
		{
			pQueue->m_nMinTransfers		= 2;
			pQueue->m_nBandwidthPoints	= 30;
			pQueue->m_nCapacity			= 10;
			pQueue->m_nRotateTime		= 10*60;
		}
		else
		{
			pQueue->m_nMinTransfers		= 1;
			pQueue->m_nBandwidthPoints	= 20;
			pQueue->m_nCapacity			= 5;
			pQueue->m_nRotateTime		= 30*60;
		}
	}

	if ( bED2K_NoPartial || bED2K_NoLibrary )
	{
		CUploadQueue* pQueue		= Create( LoadString( IDS_UPLOAD_QUEUE_ED2K_GUARD ) );
		pQueue->m_nProtocols		= ( 1 << PROTOCOL_ED2K );
		pQueue->m_nMaxTransfers		= 5;
		pQueue->m_bRotate			= TRUE;
		pQueue->m_nFileStateFlag	= ( bED2K_NoPartial && bED2K_NoLibrary ) ?
			CUploadQueue::ulqBoth : ( bED2K_NoPartial ? CUploadQueue::ulqPartial : CUploadQueue::ulqLibrary );

		if ( Settings.Connection.OutSpeed > 100 )
		{
			pQueue->m_nMinTransfers		= 2;
			pQueue->m_nBandwidthPoints	= 30;
			pQueue->m_nCapacity			= 2000;
			pQueue->m_nRotateTime		= 10*60;
			pQueue->m_bRewardUploaders	= TRUE;
		}
		else
		{
			pQueue->m_nMinTransfers		= 1;
			pQueue->m_nBandwidthPoints	= 20;
			pQueue->m_nCapacity			= 500;
			pQueue->m_nRotateTime		= 30*60;
			pQueue->m_bRewardUploaders	= TRUE;
		}
	}

	m_bDonkeyLimited = ( GetMinimumDonkeyBandwidth() < 10240 );

	if ( m_bDonkeyLimited && Settings.eDonkey.Enabled || Settings.eDonkey.EnableAlways )
		theApp.Message( MSG_NOTICE, L"eDonkey upload ratio active: Low uploads may slow downloads." );
}

DWORD CUploadQueues::GetMinimumDonkeyBandwidth()
{
	CQuickLock oLock(m_pSection);

	DWORD nLimit = TransferBandwidthReferenceUploadBytes(Settings.Bandwidth.Uploads,
	                                                     Settings.Connection.OutSpeed);
	DWORD nDonkeyPoints = 0, nTotalPoints = 0, nBandwidth = 0;

	for (POSITION pos = GetIterator(); pos;)
	{
		CUploadQueue* pQueue = GetNext(pos);

		nTotalPoints += pQueue->m_nBandwidthPoints;

		if ( pQueue->m_nProtocols == 0 || ( pQueue->m_nProtocols & ( 1 << PROTOCOL_ED2K ) ) != 0 )
			nDonkeyPoints += pQueue->m_nBandwidthPoints;
	}

	if (nTotalPoints < 1) nTotalPoints = 1;

	nBandwidth = TransferBandwidthShareBytes(nLimit, nDonkeyPoints, nTotalPoints);

	return nBandwidth;
}

DWORD CUploadQueues::GetCurrentDonkeyBandwidth()
{
	DWORD nBandwidth = 0;
	CQuickLock oLock( m_pSection );

	for ( POSITION pos = GetIterator(); pos; )
	{
		CUploadQueue* pQueue = GetNext( pos );

		if ( pQueue->m_nProtocols == 0 || ( pQueue->m_nProtocols & ( 1 << PROTOCOL_ED2K ) ) != 0 )
			nBandwidth += pQueue->GetBandwidthLimit( pQueue->m_nMaxTransfers );
	}

	return nBandwidth;
}

//////////////////////////////////////////////////////////////////////
// CUploadQueues serialize

void CUploadQueues::Serialize(CArchive& ar)
{
	int nVersion = 1;

	if ( ar.IsStoring() )
	{
		ar << nVersion;

		ar << (INT_PTR)m_pList.GetCount();

		for ( POSITION pos = GetIterator(); pos; )
		{
			GetNext( pos )->Serialize( ar, nVersion );
		}
	}
	else
	{
		ar >> nVersion;

		Clear();

		INT_PTR nCount;
		ar >> nCount;

		for ( INT_PTR nItem = 0; nItem < nCount; nItem++ )
		{
			CUploadQueue* pQueue = new CUploadQueue();
			pQueue->Serialize( ar, nVersion );
			m_pList.AddTail( pQueue );
		}
	}
}
