//
// UploadTransferED2K.cpp
//
// This file is part of Envy (getenvy.com)  2016-2018
// Portions copyright Shareaza 2002-2007 and PeerProject 2008-2015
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
#include "UploadTransferED2K.h"
#include "UploadFile.h"
#include "UploadQueue.h"
#include "UploadQueues.h"
#include "Statistics.h"
#include "Datagrams.h"
#include "EDClient.h"
#include "EDPacket.h"
#include "Ed2kCompressedUpload.h"

#include "Buffer.h"
#include "Library.h"
#include "Download.h"
#include "Downloads.h"
#include "SharedFile.h"
#include "TransferFile.h"
#include "FragmentedFile.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug


//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K construction

CUploadTransferED2K::CUploadTransferED2K(CEDClient* pClient)
	: CUploadTransfer( PROTOCOL_ED2K )
	, m_pClient			( pClient )
	, m_nRanking		( 0 )
	, m_tRankingSent	( 0 )
	, m_tRankingCheck	( 0 )
	, m_tLastRun		( 0 )
{
	ASSERT( pClient != NULL );

	m_pHost				= pClient->m_pHost;
	m_sAddress			= pClient->m_sAddress;
	UpdateCountry();

	m_sUserAgent		= pClient->m_sUserAgent;
	m_bClientExtended	= pClient->m_bClientExtended;
	m_sRemoteNick		= pClient->m_sNick;
	m_nState			= upsReady;

	m_pClient->m_mOutput.pLimit = &m_nBandwidth;
}

CUploadTransferED2K::~CUploadTransferED2K()
{
	ASSERT( m_pClient == NULL );
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K request

BOOL CUploadTransferED2K::Request(const Hashes::Ed2kHash& oED2K)
{
	ASSERT( oED2K );
	BOOL bSame = validAndEqual( m_oED2K, oED2K );

	Cleanup( ! bSame );

	CSingleLock pLock( &Library.m_pSection );
	BOOL bLocked = pLock.Lock( 1000 );

	if ( CLibraryFile* pFile = ( bLocked ? LibraryMaps.LookupFileByED2K( oED2K, TRUE, TRUE ) : NULL ) )
	{
		// Send comments if necessary
		if ( m_pClient ) m_pClient->SendCommentsPacket( pFile->m_nRating, pFile->m_sComments );

		RequestComplete( pFile );
		if ( bLocked )
			pLock.Unlock();
	}
	else
	{
		if ( bLocked )
			pLock.Unlock();

		if ( CDownload* pDownload = Downloads.FindByED2K( oED2K, TRUE ) )
		{
			RequestPartial( pDownload);
		}
		else
		{
			UploadQueues.Dequeue( this );

			theApp.Message( MSG_ERROR, IDS_UPLOAD_FILENOTFOUND, (LPCTSTR)m_sAddress, (LPCTSTR)oED2K.toUrn() );

			CEDPacket* pReply = CEDPacket::New( ED2K_C2C_FILENOTFOUND );
			pReply->Write( oED2K );
			Send( pReply );

			Close();
			return FALSE;
		}
	}

	// A transient lock timeout must not enqueue a client that may already be
	// queued: Enqueue dequeues first and would reset its position. A seated
	// client keeps its place; a never-queued request fails closed.
	QueuePositionState nQueueState = qpsNoQueue;
	const int nQueuePosition = UploadQueues.GetPosition(this, FALSE, &nQueueState);
	if (nQueuePosition < 0)
	{
		if (QueuePositionKeepsSeatOnContention(nQueueState, m_pQueue != NULL))
		{
			// Seated client: skip Enqueue so the live seat is not reset.
		}
		else if (!QueuePositionAllowsEnqueue(nQueueState) ||
		         !UploadQueues.Enqueue(this))
		{
			// Busy or shutdown without a seat must fail closed. Parking an
			// unadmitted transfer as queued skips capacity checks.
			theApp.Message(MSG_ERROR, IDS_UPLOAD_BUSY_QUEUE, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress, L"ED2K");

			CEDPacket* pReply = CEDPacket::New(ED2K_C2C_FILENOTFOUND);
			pReply->Write(oED2K);
			Send(pReply);

			Close();
			return FALSE;
		}
	}

	AllocateBaseFile();

	theApp.Message( MSG_NOTICE, IDS_UPLOAD_FILE, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress );

	m_nRanking = -1;
	return CheckRanking();
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K close

void CUploadTransferED2K::Close(UINT nError)
{
	if ( m_nState == upsNull )
	{
		if ( m_pClient != NULL ) m_pClient->OnUploadClose();
		m_pClient = NULL;
		return;
	}

	if ( m_nState == upsUploading || m_nState == upsQueued )
	{
		if ( m_pBaseFile != NULL && m_pClient && m_pClient->IsOnline() )
			Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );
	}

	Cleanup();

	ASSERT( m_pClient != NULL );
	m_pClient->OnUploadClose();
	m_pClient = NULL;

	CUploadTransfer::Close( nError );
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K run

BOOL CUploadTransferED2K::OnRun()
{
	return OnRunEx( GetTickCount() );
}

BOOL CUploadTransferED2K::OnRunEx(DWORD tNow)
{
	// Limit per-source packet rate
	if ( tNow < m_tLastRun + Settings.eDonkey.SourceThrottle ) return FALSE;
	m_tLastRun = tNow;

	if ( m_nState == upsQueued )
	{
		if ( m_pClient->IsOnline() == FALSE && tNow > m_tRequest &&
			 tNow >= m_tRequest + Settings.eDonkey.DequeueTime * 1000 )
		{
			Close( IDS_UPLOAD_QUEUE_TIMEOUT );
			return FALSE;
		}

		DWORD nCheckThrottle;	// Throttle for how often ED2K clients have queue rank checked
		if ( m_nRanking <= 2 )
			nCheckThrottle = 2 * 1000;
		else if ( m_nRanking < 10 )
			nCheckThrottle = 15 * 1000;
		else if ( m_nRanking < 50 )
			nCheckThrottle = 1 * 60 * 1000;
		else if ( m_nRanking < 200 )
			nCheckThrottle = 4 * 60 * 1000;
		else // Over 200 at 8 minutes
			nCheckThrottle = 8 * 60 * 1000;

		if ( tNow > m_tRankingCheck && tNow >= m_tRankingCheck + nCheckThrottle )
		{
			// Check the queue rank. Start upload or send rank update if required.
			if ( ! CheckRanking() )
				return FALSE;
		}
	}
	else if ( m_nState == upsUploading )
	{
		if ( ! ServeRequests() )
			return FALSE;

		if ( tNow > m_pClient->m_mOutput.tLast &&	// Is this necessary?
			 tNow > m_pClient->m_mOutput.tLast + Settings.Connection.TimeoutTraffic * 3 )
		{
			Close( IDS_UPLOAD_TRAFFIC_TIMEOUT );
			return FALSE;
		}
	}
	else if ( m_nState == upsReady || m_nState == upsRequest )
	{
		if ( tNow > m_tRequest && tNow > m_tRequest + Settings.Connection.TimeoutHandshake )
		{
			Close( IDS_UPLOAD_REQUEST_TIMEOUT );
			return FALSE;
		}
	}
	else if ( m_nState == upsConnecting )
	{
		if ( tNow > m_tRequest && tNow > m_tRequest + Settings.Connection.TimeoutConnect + Settings.Connection.TimeoutHandshake + 10000 )
		{
			Close( IDS_UPLOAD_DROPPED );
			return FALSE;
		}
	}

	return CUploadTransfer::OnRun();
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K connection establishment

BOOL CUploadTransferED2K::OnConnected()
{
	if ( m_nState != upsConnecting ) return TRUE;

	m_tRequest = GetTickCount();
	m_nRanking = -1;

	m_pClient->m_mOutput.pLimit = &m_nBandwidth;

	return CheckRanking();
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K connection lost

void CUploadTransferED2K::OnDropped()
{
	if ( m_nState == upsQueued )
	{
		theApp.Message( MSG_INFO, IDS_UPLOAD_QUEUE_DROP, (LPCTSTR)m_sAddress );

		m_tRequest = GetTickCount();
		m_oRequested.clear();
		m_oServed.clear();
	}
	else
	{
		Close( IDS_UPLOAD_DROPPED );
	}
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K queue drop hook

// Virtual queue-drop hook. No production caller today (grep finds only the
// declaration and this override); kept so a future kick path can act without
// reintroducing the old drop-on-contention behaviour.
void CUploadTransferED2K::OnQueueKick()
{
	m_nRanking = -1;

	if ( m_nState == upsRequest || m_nState == upsUploading )
	{
		QueuePositionState nState = qpsNoQueue;
		int nPosition = UploadQueues.GetPosition(this, TRUE, &nState);

		if (nState == qpsShutdown) return;
		// The kick itself is authoritative: the queue has already removed
		// the transfer. Only skip when the lookup proves the transfer was
		// re-activated (position 0). Acting on the kick under lock
		// contention beats leaving the client occupying an upload slot
		// with nothing re-running the lookup.
		if (nPosition == 0) return;

		if ( m_pBaseFile != NULL && m_pClient->IsOnline() )
			Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );

		Cleanup( FALSE );
	}
	else
	{
		CheckRanking();
	}
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K speed measurement

DWORD CUploadTransferED2K::GetMeasuredSpeed()
{
	// Return if there is no client
	if ( m_pClient == NULL ) return 0;

	// Calculate Output
	m_pClient->MeasureOut();

	// Return calculated speed
	return m_pClient->m_mOutput.nMeasure;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K queue release

BOOL CUploadTransferED2K::OnQueueRelease(CEDPacket* /*pPacket*/)
{
	Cleanup();
	Close( IDS_UPLOAD_DROPPED );
	return FALSE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K part request

BOOL CUploadTransferED2K::OnRequestParts(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < Hashes::Ed2kHash::byteCount + 4 * 3 * 2 )
	{
		theApp.Message( MSG_ERROR, IDS_ED2K_CLIENT_BAD_PACKET, (LPCTSTR)m_sAddress, pPacket->m_nType );
		Close();
		return FALSE;
	}

	Hashes::Ed2kHash oED2K;
	pPacket->Read( oED2K );

	if ( validAndUnequal( oED2K, m_oED2K ) )
	{
		if ( ! Request( oED2K ) ) return FALSE;
	}

	if ( m_nState != upsQueued && m_nState != upsRequest && m_nState != upsUploading )
	{
		theApp.Message( MSG_ERROR, IDS_ED2K_CLIENT_BAD_PACKET, (LPCTSTR)m_sAddress, pPacket->m_nType );
		Close();
		return FALSE;
	}

	DWORD nOffset[2][3];
	pPacket->Read( nOffset, sizeof( DWORD ) * 2 * 3 );

	for ( int nRequest = 0; nRequest < 3; nRequest++ )
	{
		if ( nOffset[1][nRequest] <= m_nSize )
		{
			// Valid (or null) request, Add non-null ranges to the list
			if ( nOffset[0][nRequest] < nOffset[1][nRequest] )
				AddRequest( nOffset[0][nRequest], nOffset[1][nRequest] - nOffset[0][nRequest] );
		}
		else
		{
			// Invalid request- had an impossible range.
			theApp.Message( MSG_ERROR, IDS_UPLOAD_BAD_RANGE, (LPCTSTR)m_sAddress, (LPCTSTR)m_sName );

			// They probably have an incorrent hash associated with a file.
			// Calling close now will send "file not found" to stop them re-asking, then close the connection.
			Close();
			return FALSE;
		}
	}

	ServeRequests();

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K cleanup

void CUploadTransferED2K::Cleanup(BOOL bDequeue)
{
	if ( bDequeue )
		UploadQueues.Dequeue( this );

	if ( m_nState == upsUploading )
	{
		ASSERT( m_pBaseFile != NULL );
		if ( m_nLength < SIZE_UNKNOWN )
			m_pBaseFile->AddFragment( m_nOffset, m_nPosition );

		CloseFile();
	}

	ClearRequest();

	m_oRequested.clear();

	m_oServed.clear();

	m_pBaseFile	= NULL;
	m_nState	= upsReady;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K send

void CUploadTransferED2K::Send(CEDPacket* pPacket, BOOL bRelease)
{
	ASSERT( m_nState != upsNull );
	ASSERT( m_pClient != NULL );
	m_pClient->Send( pPacket, bRelease );
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K request a fragment

void CUploadTransferED2K::AddRequest(QWORD nOffset, QWORD nLength)
{
	ASSERT( m_pBaseFile != NULL );

	Fragments::Fragment oRequest( nOffset, nOffset + nLength );

	if ( std::find( m_oRequested.begin(), m_oRequested.end(), oRequest ) == m_oRequested.end() )
		m_oRequested.push_back( oRequest );
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K serve requests

BOOL CUploadTransferED2K::ServeRequests()
{
	if ( m_nState != upsUploading && m_nState != upsRequest )
		return TRUE;

	if ( ! m_pClient || ! m_pClient->IsOutputExist() ) return TRUE;
	if ( m_pClient->GetOutputLength() > 512000ul ) return TRUE;		// 500 KB (Was Settings.eDonkey.RequestSize) ToDo: 250000ul Lugdunum max?

	ASSERT( m_pBaseFile != NULL );

	if ( m_nLength == SIZE_UNKNOWN )
	{
		// Check has just finished
		if ( m_bStopTransfer )
		{
			m_tRotateTime = 0;
			m_bStopTransfer = FALSE;

			if ( CUploadQueue* pQueue = m_pQueue )
			{
				pQueue->Dequeue( this );
				pQueue->Enqueue( this, TRUE, FALSE );
			}

			QueuePositionState nQState = qpsNoQueue;
			int nQpos = UploadQueues.GetPosition(this, TRUE, &nQState);
			if (nQState == qpsTransientBusy || nQState == qpsShutdown)
			{
				// Contention reading back the rotated position. The upload
				// was already re-queued above; tell the peer the upload
				// ended (same guard as the sibling path) and hand the
				// transfer to the queued ranking loop instead of serving
				// another request while queued. During shutdown the
				// ranking loop is inert but keeps the state consistent
				// for teardown.
				if (m_pBaseFile != NULL && m_pClient->IsOnline())
					Send(CEDPacket::New(ED2K_C2C_FINISHUPLOAD));

				m_tRequest = GetTickCount();
				m_nState = upsQueued;
				m_nRanking = -1;
				return TRUE;
			}
			if ( nQpos != 0 )
			{
				if ( m_pBaseFile != NULL && m_pClient->IsOnline() )
					Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );

				if ( nQpos > 0 )	// If we aren't uploading any more (the queue wasn't empty)
				{
					// Set state to queued, and reset ranking to send a queue ranking packet.
					m_tRequest = GetTickCount();
					m_nState = upsQueued;
					m_nRanking = -1;
				}

				return TRUE;
			}
		}

		ASSERT( m_nState == upsRequest || m_nState == upsUploading );
		ASSERT( m_pBaseFile != NULL );

		if ( ! OpenFile() )
		{
			CEDPacket* pReply = CEDPacket::New( ED2K_C2C_FILENOTFOUND );
			pReply->Write( m_oED2K );
			Send( pReply );

			Cleanup();
			Close();
			return FALSE;
		}

		//ASSERT( ! m_pBaseFile->m_sPath.IsEmpty() );
		PostMainWndMessage( WM_NOWUPLOADING, 0, (LPARAM)new CString( m_pBaseFile->m_sPath ) );

		if ( ! StartNextRequest() )
			return FALSE;
	}

	if ( m_nLength != SIZE_UNKNOWN )
	{
		if ( DispatchNextChunk() )
		{
			CheckFinishedRequest();

			if ( ! Settings.eDonkey.Enabled && Settings.Connection.RequireForTransfers )
			{
				Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );
				Cleanup();
				Close();
				return FALSE;
			}
		}
		else
		{
			Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );
			Cleanup();
			Close();
			return FALSE;
		}
	}
	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K start the next request

BOOL CUploadTransferED2K::StartNextRequest()
{
	ASSERT( m_nState == upsUploading || m_nState == upsRequest );
	ASSERT( IsFileOpen() );

	while ( ! m_oRequested.empty() && m_nLength == SIZE_UNKNOWN )
	{
		Fragments::Queue::const_iterator iRequested = m_oRequested.begin();
		if ( std::find( m_oServed.begin(), m_oServed.end(), *iRequested ) == m_oServed.end()
			// This should be redundant (Camper)
			&& iRequested->begin() < m_nSize
			&& iRequested->end() <= m_nSize )
		{
			m_nOffset = iRequested->begin();
			m_nLength = iRequested->size();
			m_nPosition = 0;
			if (!ApplyFairUseLimit())
			{
				m_nOffset = SIZE_UNKNOWN;
				m_nLength = SIZE_UNKNOWN;
			}
		}
		m_oRequested.pop_front();
	}

	if ( m_nLength < SIZE_UNKNOWN )
	{
		if ( ! Settings.eDonkey.Enabled && Settings.Connection.RequireForTransfers )
		{
			Send( CEDPacket::New( ED2K_C2C_FINISHUPLOAD ) );
			Cleanup();
			Close();
			return FALSE;
		}

		m_nState	= upsUploading;
		m_tContent	= m_pClient->m_mOutput.tLast = GetTickCount();

		theApp.Message( MSG_INFO, IDS_UPLOAD_CONTENT, m_nOffset, m_nOffset + m_nLength - 1, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress, (LPCTSTR)m_sUserAgent );

		return TRUE;
	}
	else
	{
		m_nState = upsRequest;
		m_tRequest = GetTickCount();
		return TRUE;
	}
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K part packet helpers

CEDPacket* CUploadTransferED2K::MakeSendingPartPacket(QWORD nOffset, QWORD nEndExclusive, bool bI64) const
{
	CEDPacket* pPacket;
	if (bI64)
	{
		pPacket = CEDPacket::New(ED2K_C2C_SENDINGPART_I64, ED2K_PROTOCOL_EMULE);
		if (!pPacket)
			return NULL;
		pPacket->Write(m_oED2K);
		pPacket->WriteLongLE(nOffset & 0x00000000ffffffffull);
		pPacket->WriteLongLE((nOffset >> 32) & 0xffffffffull);
		pPacket->WriteLongLE(nEndExclusive & 0x00000000ffffffffull);
		pPacket->WriteLongLE((nEndExclusive >> 32) & 0xffffffffull);
	}
	else
	{
		pPacket = CEDPacket::New(ED2K_C2C_SENDINGPART);
		if (!pPacket)
			return NULL;
		pPacket->Write(m_oED2K);
		pPacket->WriteLongLE((DWORD)nOffset);
		pPacket->WriteLongLE((DWORD)nEndExclusive);
	}
	return pPacket;
}

void CUploadTransferED2K::WriteCompressedPartHeader(CEDPacket* pPacket, QWORD nOffset,
                                                    DWORD nCompressedTotal, bool bI64) const
{
	ASSERT(pPacket != NULL);
	pPacket->Write(m_oED2K);
	if (bI64)
	{
		pPacket->WriteLongLE(nOffset & 0x00000000ffffffffull);
		pPacket->WriteLongLE((nOffset >> 32) & 0xffffffffull);
	}
	else
	{
		pPacket->WriteLongLE((DWORD)nOffset);
	}
	pPacket->WriteLongLE(nCompressedTotal);
}

void CUploadTransferED2K::AdvanceUploadPosition(QWORD nSourceBytes, QWORD& nPacketRemain)
{
	nPacketRemain -= nSourceBytes;
	m_nPosition += nSourceBytes;
	m_nUploaded += nSourceBytes;
	ChargeFairUseBody(nSourceBytes);
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K chunk dispatch

BOOL CUploadTransferED2K::DispatchNextChunk()
{
	ASSERT( m_nState == upsUploading );

	if ( ! IsFileOpen() )
		return FALSE;

	ASSERT( m_nLength < SIZE_UNKNOWN );
	ASSERT( m_nPosition < m_nLength );

	QWORD nPacket = m_nLength - m_nPosition;

	Statistics.Current.Uploads.Volume += ( nPacket / 1024 );

	if ( nPacket > 1024000 ) nPacket = 1024000;		// 1000 KB

	while ( nPacket )
	{
		QWORD nChunk = min( nPacket, (QWORD)Settings.eDonkey.FrameSize );		// 10 KB limit for eMule (~512 others)

		if (m_nOffset > (SIZE_UNKNOWN - m_nPosition))
			return FALSE;
		const QWORD nOffset = m_nOffset + m_nPosition;

		QWORD nEndExclusive = 0;
		if (!Ed2kCompressedUploadEndOk(nOffset, nChunk, &nEndExclusive))
			return FALSE;

		const bool bI64Offset = Ed2kCompressedUploadNeedsI64(nOffset, nEndExclusive) != FALSE;

		// Peer Hello/MuleInfo compression version only — never our advertise bit.
		const DWORD nPeerCompVer = m_pClient ? (DWORD)m_pClient->m_bEmDeflate : 0u;
		BOOL bChunkHandled = FALSE;

		if (Ed2kShouldAttemptCompressedUpload(nPeerCompVer, nOffset, nChunk) &&
		    Ed2kCompressedUploadFilenameAllows(m_sName) &&
		    nChunk > 0 && nChunk <= 0xFFFFFFFFull)
		{
			const DWORD nSourceLen = (DWORD)nChunk;
			auto_array<BYTE> pSource(new BYTE[nSourceLen]);
			if (!pSource.get())
				return FALSE;

			QWORD nRead = nSourceLen;
			if (!ReadFile(m_nFileBase + nOffset, pSource.get(), nSourceLen, &nRead) ||
			    nRead != nSourceLen)
			{
				// Incomplete read — do not send a truncated COMPRESSEDPART stream.
				return FALSE;
			}

			const uLong nZBound = compressBound(nSourceLen);
			DWORD nSuggest = 0;
			if (Ed2kCompressedUploadSuggestBound(nSourceLen, (QWORD)nZBound, &nSuggest))
			{
				auto_array<BYTE> pCompressed(new BYTE[nSuggest]);
				if (pCompressed.get())
				{
					uLongf nNewSize = nSuggest;
					const int nLevel = (int)Settings.Connection.ZLibCompressionLevel;
					const int nZ = compress2(pCompressed.get(), &nNewSize, pSource.get(),
					                         nSourceLen, nLevel);

					if (nZ == Z_OK &&
					    nNewSize <= 0xFFFFFFFFull &&
					    Ed2kCompressedUploadBeneficial(nSourceLen, (DWORD)nNewSize))
					{
						const DWORD nCompressedTotal = (DWORD)nNewSize;
						DWORD nRemain = nCompressedTotal;
						DWORD nWireChunk = Ed2kCompressedUploadWireChunkSize(nCompressedTotal);
						DWORD nWirePos = 0;

						while (nRemain)
						{
							if (nRemain < nWireChunk * 2)
								nWireChunk = nRemain;
							if (nWireChunk == 0)
								break;

							CEDPacket* pCompPacket = CEDPacket::New(
							    Ed2kCompressedUploadOpcode(bI64Offset),
							    ED2K_PROTOCOL_EMULE);
							if (!pCompPacket)
								return FALSE;

							WriteCompressedPartHeader(pCompPacket, nOffset, nCompressedTotal, bI64Offset);

							BYTE* pOut = pCompPacket->WriteGetPointer(nWireChunk);
							if (!pOut)
							{
								pCompPacket->Release();
								return FALSE;
							}
							CopyMemory(pOut, pCompressed.get() + nWirePos, nWireChunk);
							Send(pCompPacket);

							nWirePos += nWireChunk;
							nRemain -= nWireChunk;
						}

						AdvanceUploadPosition(nSourceLen, nPacket);
						bChunkHandled = TRUE;
					}
				}
			}

			if (!bChunkHandled)
			{
				// eMule/aMule fallback: SENDINGPART with already-read source bytes.
				CEDPacket* pPacket = MakeSendingPartPacket(nOffset, nEndExclusive, bI64Offset);
				if (!pPacket)
					return FALSE;

				BYTE* pOut = pPacket->WriteGetPointer(nSourceLen);
				if (!pOut)
				{
					pPacket->Release();
					return FALSE;
				}
				CopyMemory(pOut, pSource.get(), nSourceLen);
				Send(pPacket);

				AdvanceUploadPosition(nSourceLen, nPacket);
				bChunkHandled = TRUE;
			}
		}

		if (bChunkHandled)
			continue;

		// Uncompressed SENDINGPART / SENDINGPART_I64 (peer without compression).
		CEDPacket* pPacket = MakeSendingPartPacket(nOffset, nEndExclusive, bI64Offset);
		if (!pPacket)
			return FALSE;

		if ( ! ReadFile( m_nFileBase + nOffset, pPacket->WriteGetPointer( nChunk ), nChunk, &nChunk ) || nChunk == 0 )
		{
			pPacket->Release();
			return FALSE;
		}

		Send( pPacket );

		AdvanceUploadPosition(nChunk, nPacket);
	}

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K request

BOOL CUploadTransferED2K::CheckFinishedRequest()
{
	ASSERT( m_nState == upsUploading );

	if ( m_nPosition < m_nLength &&
		 ( Settings.eDonkey.Enabled || ! Settings.Connection.RequireForTransfers ) )
		return FALSE;

	theApp.Message( MSG_INFO, IDS_UPLOAD_FINISHED, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress );

	m_oServed.push_back( Fragments::Fragment( m_nOffset, m_nOffset + m_nLength ) );
	m_pBaseFile->AddFragment( m_nOffset, m_nLength );
	m_nLength = SIZE_UNKNOWN;

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K ranking update

BOOL CUploadTransferED2K::CheckRanking()
{
	QueuePositionState nState = qpsNoQueue;
	int nPosition = UploadQueues.GetPosition(this, TRUE, &nState);

	if (nState == qpsTransientBusy)
	{
		if (m_pQueue == NULL)
		{
			// Never admitted. A busy lookup must not park this transfer as
			// queued without a queue seat.
			Cleanup();
			Close(IDS_UPLOAD_DROPPED);
			return FALSE;
		}

		// Keep the last known rank so a high-rank client is not moved onto
		// the 2-second ranking cadence. Enter upsQueued so upsReady callers
		// are retried by OnRunEx.
		m_nState = upsQueued;
		m_tRankingCheck = GetTickCount();
		return TRUE;
	}

	if (nState == qpsShutdown)
	{
		// Teardown owns the transfer; neither a drop nor a rank packet.
		return TRUE;
	}

	if ( nPosition < 0 )
	{
		// Queue deleted, or the upload is no longer tracked. Drop client and exit.
		Cleanup();
		Close( IDS_UPLOAD_DROPPED );
		return FALSE;
	}

	const DWORD tNow = GetTickCount();

	// Update 'ranking checked' timer
	m_tRankingCheck = tNow;

	// If queue ranking hasn't changed, don't bother sending an update
	// Note: if a rank was requested by the remote client, then m_nRanking will be set to -1.
	if ( m_nRanking == nPosition ) return TRUE;

	if ( nPosition == 0 )
	{
		// Ready to start uploading

		if ( m_pClient->IsOnline() )
		{
			if ( m_nState != upsUploading )
			{
				m_nState = upsRequest;
				Send( CEDPacket::New( ED2K_C2C_STARTUPLOAD ) );
			}
		}
		else
		{
			m_nState = upsConnecting;
			m_pClient->Connect();
		}

		// Update the 'request sent' timer
		m_tRequest = m_tRankingCheck;

		// Update the 'ranking sent' variables
		m_nRanking = nPosition;
		m_tRankingSent = tNow;
	}
	else if ( m_pClient->IsOnline() )
	{
		// Upload is queued

		// Check if we should send a ranking packet- If we have not sent one in a while, or one was requested
		if ( tNow > m_tRankingSent + Settings.eDonkey.QueueRankThrottle || m_nRanking == -1 )
		{
			// Send a queue rank packet
			CSingleLock pLock( &UploadQueues.m_pSection, TRUE );

			if ( UploadQueues.Check( m_pQueue ) )
				theApp.Message( MSG_INFO, IDS_UPLOAD_QUEUED, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress, nPosition, m_pQueue->GetQueuedCount(), (LPCTSTR)m_pQueue->m_sName );

			pLock.Unlock();

			m_nState = upsQueued;

			// eMule queue ranking
			if ( m_pClient->m_bEmule )
			{
				CEDPacket* pPacket = CEDPacket::New( ED2K_C2C_QUEUERANKING, ED2K_PROTOCOL_EMULE );
				pPacket->WriteShortLE( WORD( nPosition ) );
				pPacket->WriteShortLE( 0 );
				pPacket->WriteLongLE( 0 );
				pPacket->WriteLongLE( 0 );
				Send( pPacket );
			}
			else	// Older eDonkey style
			{
				CEDPacket* pPacket = CEDPacket::New( ED2K_C2C_QUEUERANK );
				pPacket->WriteLongLE( nPosition );
				Send( pPacket );
			}

			// Update the 'ranking sent' variables
			m_nRanking = nPosition;
			m_tRankingSent = tNow;
		}
	}

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K reask

BOOL CUploadTransferED2K::OnReask()
{
	if ( m_nState != upsQueued ) return FALSE;

	int nPosition = UploadQueues.GetPosition( this, TRUE );
	if ( nPosition < 0 ) return FALSE;

	CEDPacket* pPacket = CEDPacket::New( ED2K_C2C_UDP_REASKACK, ED2K_PROTOCOL_EMULE );
	pPacket->WriteShortLE( WORD( nPosition ) );
	Datagrams.Send( &m_pClient->m_pHost.sin_addr, m_pClient->m_nUDP, pPacket );

	m_tRequest = GetTickCount();

	return TRUE;
}


//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K 64bit Large file support

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K start upload

BOOL CUploadTransferED2K::OnStartUpload(CEDPacket* /*pPacket*/)
{
	if ( m_nState == upsRequest )
	{
		m_nState = upsUploading;
		theApp.Message( MSG_NOTICE, IDS_UPLOAD_FILE, (LPCTSTR)m_sName, (LPCTSTR)m_sAddress );
		return TRUE;
	}
	return FALSE;
}

//////////////////////////////////////////////////////////////////////
// CUploadTransferED2K request parts 64bit

BOOL CUploadTransferED2K::OnRequestParts64(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < Hashes::Ed2kHash::byteCount + 4 * 3 * 2 )
	{
		theApp.Message( MSG_ERROR, IDS_ED2K_CLIENT_BAD_PACKET, (LPCTSTR)m_sAddress, pPacket->m_nType );
		Close();
		return FALSE;
	}

	Hashes::Ed2kHash oED2K;
	pPacket->Read( oED2K );

	if ( validAndUnequal( oED2K, m_oED2K ) )
	{
		if ( ! Request( oED2K ) ) return FALSE;
	}

	if ( m_nState != upsQueued && m_nState != upsRequest && m_nState != upsUploading )
	{
		theApp.Message( MSG_ERROR, IDS_ED2K_CLIENT_BAD_PACKET, (LPCTSTR)m_sAddress, pPacket->m_nType );
		Close();
		return FALSE;
	}

	QWORD nOffset[2][3];
	pPacket->Read( nOffset, sizeof( QWORD ) * 2 * 3 );

	for ( int nRequest = 0; nRequest < 3; nRequest++ )
	{
		if ( nOffset[1][nRequest] <= m_nSize )
		{
			// Valid (or null) request, Add non-null ranges to the list
			if ( nOffset[0][nRequest] < nOffset[1][nRequest] )
				AddRequest( nOffset[0][nRequest], nOffset[1][nRequest] - nOffset[0][nRequest] );
		}
		else
		{
			// Invalid request- had an impossible range.
			theApp.Message( MSG_ERROR, IDS_UPLOAD_BAD_RANGE, (LPCTSTR)m_sAddress, (LPCTSTR)m_sName );
			// They probably have an incorrent hash associated with a file.
			// Calling close now will send "file not found" to stop them re-asking, then close the connection.
			Close();
			return FALSE;
		}
	}

	ServeRequests();

	return TRUE;
}
