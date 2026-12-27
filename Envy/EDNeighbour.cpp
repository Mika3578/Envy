//
// EDNeighbour.cpp
//
// This file is part of Envy (getenvy.com) � 2016-2018
// Portions copyright Shareaza 2002-2008 and PeerProject 2008-2014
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
#include "EDNeighbour.h"
#include "EDPacket.h"
#include "EDClients.h"
#include "PacketLengthValidate.h"
#include "Neighbours.h"
#include "Network.h"
#include "Statistics.h"
#include "Security.h"
#include "GProfile.h"
#include "HostCache.h"

#include "Library.h"
#include "SharedFile.h"
#include "Transfers.h"
#include "Downloads.h"
#include "Download.h"
#include "QuerySearch.h"
#include "QueryHit.h"

#include "UploadQueues.h"
#include "Schema.h"
#include "XML.h"

#include <cstring>
#include <memory>
#include <vector>

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug


//////////////////////////////////////////////////////////////////////
// CEDNeighbour construction

CEDNeighbour::CEDNeighbour() : CNeighbour( PROTOCOL_ED2K )
	, m_nClientID 	( 0 )
	, m_nUserCount	( 0 )
	, m_nUserLimit	( 0 )
	, m_nFileLimit	( 2000 )
	, m_nTCPFlags 	( 0 )
	, m_nUDPFlags 	( 0 )
	, m_nFilesSent	( 0 )
{
	m_nNodeType 	= ntHub;
}

CEDNeighbour::~CEDNeighbour()
{
}

DWORD CEDNeighbour::GetID() const
{
	return CEDPacket::IsLowID( m_nClientID ) ? m_nClientID :
		( Network.IsConnected() ? Network.m_pHost.sin_addr.s_addr : 0 );
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour connect to

BOOL CEDNeighbour::ConnectTo(const IN_ADDR* pAddress, WORD nPort, BOOL bAutomatic)
{
	if ( CConnection::ConnectTo( pAddress, nPort ) )
	{
		WSAEventSelect( m_hSocket, Network.GetWakeupEvent(), FD_CONNECT|FD_READ|FD_WRITE|FD_CLOSE );

		theApp.Message( MSG_INFO, IDS_ED2K_SERVER_CONNECTING, (LPCTSTR)m_sAddress, htons( m_pHost.sin_port ) );
	}
	else
	{
		theApp.Message( MSG_ERROR, IDS_CONNECTION_CONNECT_FAIL, (LPCTSTR)CString( inet_ntoa( m_pHost.sin_addr ) ) );
		return FALSE;
	}

	m_nState		= nrsConnecting;
	m_bAutomatic	= bAutomatic;

	Neighbours.Add( this );

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour send packet

BOOL CEDNeighbour::Send(CPacket* pPacket, BOOL bRelease, BOOL /*bBuffered*/)
{
	if ( pPacket && pPacket->m_nProtocol == PROTOCOL_ED2K )
	{
		pPacket->SmartDump( &m_pHost, FALSE, TRUE, (DWORD_PTR)this );

		m_nOutputCount++;
		Statistics.Current.eDonkey.Outgoing++;

		if ( m_pZOutput )
			pPacket->ToBuffer( m_pZOutput );
		else
			Write( pPacket );

		QueueRun();

		if ( bRelease )
			pPacket->Release();

		return TRUE;
	}

	return FALSE;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour run event

BOOL CEDNeighbour::OnRun()
{
	if ( ! CNeighbour::OnRun() )
		return FALSE;

	if ( m_nState == nrsConnected )
	{
		const DWORD tNow = GetTickCount();

		if ( m_nClientID == 0 )
		{
			if ( tNow - m_tConnected > Settings.Connection.TimeoutHandshake )
			{
				Close( IDS_HANDSHAKE_TIMEOUT );
				return FALSE;
			}
		}
		else if ( Settings.eDonkey.ForceHighID && CEDPacket::IsLowID( m_nClientID ) && Network.IsStable() && ! Network.IsFirewalled() )
		{
			// We got a low ID when we should have gotten a high ID.
			// Most likely, the user's router needs to get a few UDP packets before it opens up.
			if ( tNow - Neighbours.m_tLastED2KServerHop > ( Neighbours.m_nLowIDCount + 1 ) * 10 * 60 * 1000 )	// 10 minutes x attempts
			{
				Neighbours.m_tLastED2KServerHop = tNow;
				Neighbours.m_nLowIDCount++;

				// Try another server.
				theApp.Message( MSG_DEBUG, L"eDonkey server %s fake low ID detected.", (LPCTSTR)m_sAddress );

				Close( IDS_CONNECTION_CLOSED );
				return FALSE;
			}
		}

		// Recheck late validation and resumed downloads without calling the network from a verifier.
		if (m_nClientID && m_oOfferSchedule.Due(tNow))
			SendSharedFiles();
	}

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour connection event

BOOL CEDNeighbour::OnConnected()
{
	if ( ! CNeighbour::OnConnected() )
		return FALSE;

	theApp.Message( MSG_INFO, IDS_ED2K_SERVER_CONNECTED, (LPCTSTR)m_sAddress );

	m_nState = nrsHandshake1;

	return SendLogin();
}

void CEDNeighbour::OnDropped()
{
	if ( m_nState < nrsConnected )
		HostCache.OnFailure( &m_pHost.sin_addr, htons( m_pHost.sin_port ), PROTOCOL_ED2K, false );

	if ( m_nState == nrsConnecting )
		Close( IDS_CONNECTION_REFUSED );
	else
		Close( IDS_CONNECTION_DROPPED );
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour read event

BOOL CEDNeighbour::OnRead()
{
	if (!CNeighbour::OnRead())
		return FALSE;

	return ProcessPackets();
}

BOOL CEDNeighbour::ProcessPackets()
{
	CLockedBuffer pInputLocked( GetInput() );

	CBuffer* pInput = m_pZInput ? m_pZInput : (CBuffer*)pInputLocked;

	return ProcessPackets( pInput );
}

BOOL CEDNeighbour::ProcessPackets(CBuffer* pInput)
{
	if ( ! pInput )
		return FALSE;

	BOOL bSuccess = TRUE;

	while ( CEDPacket* pPacket = CEDPacket::ReadBuffer( pInput ) )
	{
		try
		{
			// Inflate compressed server packets before processing
			// Server packets can arrive with ED2K_PROTOCOL_EMULE_PACKED (0xD4)
			if ( pPacket->m_nEdProtocol == ED2K_PROTOCOL_EMULE_PACKED )
			{
				// Inflate uses ED2K_PACKED_INFLATE_MAX (512 KiB) by default.
				if (!pPacket->Inflate())
				{
					// Inflation failed or exceeded size cap - discard packet safely
					pPacket->Release();
					continue;
				}
				// After inflation, treat as EDONKEY protocol for server responses (eMule behavior)
				pPacket->m_nEdProtocol = ED2K_PROTOCOL_EDONKEY;
			}

			bSuccess = OnPacket( pPacket );
		}
		catch ( CException* pException )
		{
			pException->Delete();
		}

		pPacket->Release();
		if ( ! bSuccess )
			break;
	}

	return bSuccess;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour packet handler

BOOL CEDNeighbour::OnPacket(CEDPacket* pPacket)
{
	pPacket->SmartDump( &m_pHost, FALSE, FALSE, (DWORD_PTR)this );

	m_nInputCount++;
	Statistics.Current.eDonkey.Incoming++;
	m_tLastPacket = GetTickCount();

	switch ( pPacket->m_nType )
	{
	case ED2K_S2C_REJECTED:
		return OnRejected( pPacket );
	case ED2K_S2C_SERVERMESSAGE:
		return OnServerMessage( pPacket );
	case ED2K_S2C_IDCHANGE:
		return OnIdChange( pPacket );
	case ED2K_S2C_SERVERLIST:
		return OnServerList( pPacket );
	case ED2K_S2C_SERVERSTATUS:
		return OnServerStatus( pPacket );
	case ED2K_S2C_SERVERIDENT:
		return OnServerIdent( pPacket );
	case ED2K_S2C_CALLBACKREQUESTED:
		return OnCallbackRequested( pPacket );
	case ED2K_S2C_SEARCHRESULTS:
		return OnSearchResults( pPacket );
	case ED2K_S2C_FOUNDSOURCES:
		return OnFoundSources( pPacket );
	}

	DEBUG_ONLY( pPacket->Debug( L"Unknown ED2K packet from " + m_sAddress ) );

	return TRUE;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour server packets

BOOL CEDNeighbour::OnRejected(CEDPacket* /*pPacket*/)
{
	Close( IDS_ED2K_SERVER_REJECTED );
	return FALSE;
}

BOOL CEDNeighbour::OnServerMessage(CEDPacket* pPacket)
{
	// Server message format: <len 2><Message len>
	// Fail-closed on wire length before ReadEDString (clamp / throw paths).
	if (!Ed2kEdStringHeaderOk(pPacket->GetRemaining()))
		return TRUE;

	const DWORD nMsgPos = pPacket->m_nPosition;
	const WORD nMsgLen = pPacket->ReadShortLE();
	if (!Ed2kEdStringPayloadOk(nMsgLen, pPacket->GetRemaining()))
	{
		theApp.Message(MSG_WARNING, L"ED2K invalid server-message length from %s", (LPCTSTR)m_sAddress);
		return TRUE;
	}
	if (!Ed2kServerMessageLengthOk(nMsgLen))
	{
		theApp.Message( MSG_WARNING, L"ED2K server message too long from %s", (LPCTSTR)m_sAddress );
		return TRUE;
	}
	pPacket->m_nPosition = nMsgPos;

	// Read the message string with Unicode support if server indicates it
	CString strMessage = pPacket->ReadEDString(
	    (m_nTCPFlags & ED2K_SERVER_TCP_UNICODE) != 0);

	// Debug logging for server messages
	#ifdef _DEBUG
	theApp.Message( MSG_DEBUG, L"ED2K server message from %s: %s", (LPCTSTR)m_sAddress, (LPCTSTR)strMessage );
	#endif

	// Handle empty messages
	if ( strMessage.IsEmpty() ) return TRUE;

	// Parse message line by line, handling different line endings properly
	int nStart = 0;
	while ( nStart < strMessage.GetLength() )
	{
		// Find the end of the current line
		int nEnd = nStart;
		while ( nEnd < strMessage.GetLength() )
		{
			TCHAR ch = strMessage[nEnd];
			if ( ch == L'\r' || ch == L'\n' )
				break;
			nEnd++;
		}

		// Extract the line
		if ( nEnd > nStart )
		{
			CString strLine = strMessage.Mid( nStart, nEnd - nStart );
			if ( ! strLine.IsEmpty() )
			{
				theApp.Message( MSG_NOTICE, IDS_ED2K_SERVER_MESSAGE, (LPCTSTR)m_sAddress, (LPCTSTR)strLine );
			}
		}

		// Skip line ending characters (\r\n, \n, or \r)
		if ( nEnd < strMessage.GetLength() )
		{
			TCHAR ch = strMessage[nEnd];
			nEnd++; // Skip the \r or \n
			if ( ch == L'\r' && nEnd < strMessage.GetLength() && strMessage[nEnd] == L'\n' )
			{
				nEnd++; // Skip the \n in \r\n sequence
			}
		}

		nStart = nEnd;
	}

	return TRUE;
}

BOOL CEDNeighbour::OnIdChange(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < 4 ) return TRUE;

	DWORD nClientID = pPacket->ReadLongLE();

	if ( nClientID == 0 )
	{
		Close( IDS_ED2K_SERVER_REFUSED );
		return FALSE;
	}

	if ( pPacket->GetRemaining() >= 4 )
		m_nTCPFlags = pPacket->ReadLongLE();

	if ( m_nClientID == 0 )
	{
		theApp.Message( MSG_INFO, IDS_ED2K_SERVER_ONLINE, (LPCTSTR)m_sAddress, nClientID );

		SendSharedFiles();

		if ( Settings.eDonkey.LearnNewServers )
			Send( CEDPacket::New( ED2K_C2S_GETSERVERLIST ) );
	}
	else
	{
		theApp.Message( MSG_INFO, IDS_ED2K_SERVER_IDCHANGE, (LPCTSTR)m_sAddress, m_nClientID, nClientID );
	}

	theApp.Message( MSG_DEBUG, L"eDonkey server %s TCP flags: %s", (LPCTSTR)m_sAddress, GetED2KServerTCPFlags( m_nTCPFlags ) );

	m_nState	= nrsConnected;
	m_nClientID	= nClientID;

	if ( ! CEDPacket::IsLowID( m_nClientID ) )
	{
		Neighbours.m_nLowIDCount = 0;

		IN_ADDR pMyAddress;
		pMyAddress.s_addr = m_nClientID;
		Network.AcquireLocalAddress( pMyAddress );
	}
	else if ( Settings.eDonkey.ForceHighID )
	{
		theApp.Message( MSG_WARNING, L"eDonkey server %s gave a low-id when we were expecting a high-id.", (LPCTSTR)m_sAddress );
	}

	return TRUE;
}

BOOL CEDNeighbour::OnServerList(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < 1 ) return TRUE;

	DWORD nCount = pPacket->ReadByte();
	if ( pPacket->GetRemaining() < nCount * 6u ) return TRUE;

	while ( nCount-- > 0 )
	{
		DWORD nAddress	= pPacket->ReadLongLE();
		WORD nPort		= pPacket->ReadShortLE();

		theApp.Message( MSG_DEBUG, L"CEDNeighbour::OnServerList(): %s: %s:%i",
			(LPCTSTR)m_sAddress, (LPCTSTR)CString( inet_ntoa( (IN_ADDR&)nAddress ) ), nPort );

		if ( Settings.eDonkey.LearnNewServers )
			HostCache.eDonkey.Add( (IN_ADDR*)&nAddress, nPort );
	}

	return TRUE;
}

BOOL CEDNeighbour::OnServerStatus(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < 8 ) return TRUE;

	m_nUserCount = pPacket->ReadLongLE();
	m_nFileCount = pPacket->ReadLongLE();

	CQuickLock oLock( HostCache.eDonkey.m_pSection );

	if ( CHostCacheHostPtr pHost = HostCache.eDonkey.Add( &m_pHost.sin_addr, htons( m_pHost.sin_port ) ) )
	{
		// pHost->m_nUserCount = max( pHost->m_nUserCount, m_nUserCount );	// ToDo:?
		pHost->m_nFailures = 0;
		pHost->m_tFailure = 0;
		pHost->m_bCheckedLocally = TRUE;
		pHost->m_nUserCount = m_nUserCount;
		pHost->m_nUserLimit = max( pHost->m_nUserLimit, m_nUserCount );
	}

	return TRUE;
}

BOOL CEDNeighbour::OnServerIdent(CEDPacket* pPacket)
{
	if ( pPacket->GetRemaining() < Hashes::Guid::byteCount + 6 + 4 ) return TRUE;

	pPacket->Read( m_oGUID );

	pPacket->ReadLongLE();	// IP
	pPacket->ReadShortLE();	// Port

	DWORD nTags = pPacket->ReadLongLE();
	CString strDescription;

	while ( nTags-- > 0 && pPacket->GetRemaining() > 1 )
	{
		CEDTag pTag;
		if ( ! pTag.Read( pPacket, ( m_nTCPFlags & ED2K_SERVER_TCP_UNICODE ) != 0 ) )
			break;

		switch ( pTag.m_nKey )
		{
		case ED2K_ST_SERVERNAME:
			//if ( pTag.m_nType == ED2K_TAG_STRING )	// "Short strings" may be possible...
			m_sServerName = pTag.m_sValue;
			break;
		case ED2K_ST_DESCRIPTION:
			strDescription = pTag.m_sValue;
			break;
		case ED2K_ST_MAXUSERS:
			m_nUserLimit = (DWORD)pTag.m_nValue;
			break;
		//case ED2K_ST_MAXFILES:
		//	nMaxFiles = pTag.m_nValue;
		//	break;
		//case ED2K_ST_UDPFLAGS:
		//	nUDPFlags = pTag.m_nValue;
		//	break;
		default:
			theApp.Message( MSG_DEBUG, L"Unknown ED2K Server Ident packet from %s (Opcode 0x%x:0x%x)",
				(LPCTSTR)m_sAddress, (int)pTag.m_nKey, (int)pTag.m_nType );
#ifdef _DEBUG
			CString str;
			str.Format( L"Unknown ED2K Server Ident packet from %s  (Opcode 0x%x:0x%x)",
				LPCTSTR( m_sAddress ), int( pTag.m_nKey ), int( pTag.m_nType ) );
			pPacket->Debug( str );
#endif	// Debug
		}
	}

	// Ineffective?
	//if ( m_sServerName.IsEmpty() )
	//{
	//	// Fix for most common servers: (See DefaultServers.dat)
	//	if ( ::IsText( m_sAddress, _P( L"176.103.48.36" ) ) )
	//		m_sServerName = L"TV Underground";
	//	else if ( ::StartsWith( m_sAddress, _P( L"91.200.42." ) ) )
	//		m_sServerName = L"eMule Security";
	//	else if ( ::IsText( m_sAddress, _P( L"195.154.83.5" ) ) )
	//		m_sServerName = L"Peerates.net";
	//}

	m_sUserAgent = L"eDonkey2000 Server";		// protocolNames[ PROTOCOL_ED2K ]

	//if ( *m_oGUID.begin() == 0x2A2A2A2A )
	//	m_sUserAgent = L"eFarm Server";			// Very obsolete http://sourceforge.net/projects/efarm/

	CQuickLock oLock( HostCache.eDonkey.m_pSection );

	if ( CHostCacheHostPtr pHost = HostCache.eDonkey.Add( &m_pHost.sin_addr, htons( m_pHost.sin_port ) ) )
	{
		pHost->m_sName			= m_sServerName;
		pHost->m_sDescription	= strDescription;
		pHost->m_nUserLimit		= m_nUserLimit;
		pHost->m_nTCPFlags		= m_nTCPFlags;

		// We can assume some UDP flags based on TCP flags
		if ( m_nTCPFlags & ED2K_SERVER_TCP_DEFLATE )
		{
			pHost->m_nUDPFlags |= ED2K_SERVER_UDP_GETSOURCES;
			pHost->m_nUDPFlags |= ED2K_SERVER_UDP_GETFILES;
		}
		if ( m_nTCPFlags & ED2K_SERVER_TCP_UNICODE )
			pHost->m_nUDPFlags |= ED2K_SERVER_UDP_UNICODE;
		if ( m_nTCPFlags & ED2K_SERVER_TCP_GETSOURCES2 )
			pHost->m_nUDPFlags |= ED2K_SERVER_UDP_GETSOURCES2;
	}

	theApp.Message( MSG_NOTICE, IDS_ED2K_SERVER_IDENT, (LPCTSTR)m_sAddress, (LPCTSTR)m_sServerName );

	return TRUE;
}

BOOL CEDNeighbour::OnCallbackRequested(CEDPacket* pPacket)
{
	// Check if packet is too small
	if ( pPacket->GetRemaining() < 6 )
	{
		// Ignore packet and return that it was handled
		theApp.Message( MSG_NOTICE, IDS_PROTOCOL_SIZE_PACKET, m_sAddress, L"push" );
		++Statistics.Current.eDonkey.Dropped;
		++m_nDropCount;
		return TRUE;
	}

	// Get IP address and port
	DWORD nAddress	= pPacket->ReadLongLE();
	WORD nPort		= pPacket->ReadShortLE();

	// Check the security list to make sure the IP address isn't on it
	if ( Security.IsDenied( (IN_ADDR*)&nAddress ) )
	{
		// Failed security check, ignore packet and return that it was handled
		++Statistics.Current.Gnutella1.Dropped;
		++m_nDropCount;
		return TRUE;
	}

	// Check that remote client has a port number, isn't firewalled, or using reserved address
	if ( ! nPort
		|| Network.IsFirewalledAddress( (IN_ADDR*)&nAddress )
		|| Network.IsReserved( (IN_ADDR*)&nAddress ) )
	{
		// Can't push open a connection, ignore packet and return that it was handled
		theApp.Message( MSG_NOTICE, IDS_PROTOCOL_ZERO_PUSH, m_sAddress );
		++Statistics.Current.eDonkey.Dropped;
		++m_nDropCount;
		return TRUE;
	}

	// Set up push connection
	EDClients.PushTo( nAddress, nPort );

	// Return that packet was handled
	return TRUE;
}

BOOL CEDNeighbour::OnSearchResults(CEDPacket* pPacket)
{
	Hashes::Guid oGUID;
	bool bHasValidGUID = false;

	// Try to get the search GUID for this response
	if ( m_pQueries.GetCount() > 0 )
	{
		oGUID = m_pQueries.RemoveHead();
		bHasValidGUID = true;
	}
	else
	{
		// No pending queries - this might be a GetSources response or stray packet
		// Use an empty GUID, which will still allow processing but won't match any search
		oGUID.clear();
		bHasValidGUID = false;
	}

	CQueryHit* pHits = CQueryHit::FromEDPacket( pPacket, &m_pHost, m_nTCPFlags & ED2K_SERVER_TCP_UNICODE, oGUID );

	if ( pHits == NULL )
	{
		if ( pPacket->m_nLength != 17 && pPacket->m_nLength != 5 )
		{
			DEBUG_ONLY( pPacket->Debug( L"BadSearchResult" ) );
			theApp.Message( MSG_ERROR, IDS_PROTOCOL_BAD_HIT, (LPCTSTR)m_sAddress );
			Statistics.Current.eDonkey.Dropped++;
			m_nDropCount++;
		}

		return TRUE;
	}

	// Process the 'more results available' packet.
	if ( pPacket->m_nType == ED2K_S2C_SEARCHRESULTS && pPacket->GetRemaining() == 1 && bHasValidGUID )
	{
		// This will be remembered by the neighbour, and if the search continues, more results can be requested.
		if ( pPacket->ReadByte() == TRUE )
		{
			m_oMoreResultsGUID = oGUID;
			theApp.Message( MSG_DEBUG, L"Additional results packet received." );
		}
	}

	Network.OnQueryHits( pHits );

	return TRUE;
}

BOOL CEDNeighbour::OnFoundSources(CEDPacket* pPacket)
{
	CQueryHit* pHits = CQueryHit::FromEDPacket( pPacket, &m_pHost, m_nTCPFlags & ED2K_SERVER_TCP_UNICODE );

	if ( ! pHits )
	{
		if ( pPacket->m_nLength != 17 && pPacket->m_nLength != 5 )
		{
			DEBUG_ONLY( pPacket->Debug( L"BadSearchResult" ) );
			theApp.Message( MSG_ERROR, IDS_PROTOCOL_BAD_HIT, (LPCTSTR)m_sAddress );
			Statistics.Current.eDonkey.Dropped++;
			m_nDropCount++;
		}

		return TRUE;
	}

	Network.OnQueryHits( pHits );

	return TRUE;
}

bool CEDNeighbour::IsGoodSize(QWORD nFileSize) const
{
	return ( nFileSize != SIZE_UNKNOWN ) &&
		   ( Settings.eDonkey.MinServerFileSize == 0 || ( nFileSize >= (QWORD)Settings.eDonkey.MinServerFileSize * 1024ull * 1024ull ) ) &&
		   ( nFileSize <= MAX_SIZE_32BIT || ( Settings.eDonkey.LargeFileSupport && ( m_nTCPFlags & ED2K_SERVER_TCP_64BITSIZE ) ) );
}

// The login message is the first message send by the client to the server after TCP connection establishment.

BOOL CEDNeighbour::SendLogin()
{
	CEDPacket* pPacket = CEDPacket::New( ED2K_C2S_LOGINREQUEST );
	if ( ! pPacket )
		return FALSE;	// Out of memory

	Hashes::Guid oGUID = MyProfile.oGUID;
	oGUID[ 5 ] = 14;
	oGUID[ 14 ] = 111;
	pPacket->Write( oGUID );

	pPacket->WriteLongLE( m_nClientID );
	pPacket->WriteShortLE( htons( Network.m_pHost.sin_port ) );

	// Number of tags
	pPacket->WriteLongLE( Settings.eDonkey.SendPortServer ? 5 : 4 );

	// Tags sent to the server

	// 1 - User name
	if ( Settings.eDonkey.LearnNewServers )
		CEDTag( ED2K_CT_NAME, MyProfile.GetNick().Left( 255 ) ).Write( pPacket );
	else
		CEDTag( ED2K_CT_NAME, MyProfile.GetNick().Left( 255 - 13 ) + L" - nolistsrvs" ).Write( pPacket );
		// nolistsrvs in the nick say to the server that we don't want server list

	// 2 - Version ('ed2k version')
	CEDTag( ED2K_CT_VERSION, ED2K_VERSION ).Write( pPacket );

	// 3 - Flags indicating capability
	CEDTag( ED2K_CT_SERVER_FLAGS, ED2K_SRVCAP_ZLIB | ED2K_SRVCAP_NEWTAGS | ED2K_SRVCAP_UNICODE | ( Settings.eDonkey.LargeFileSupport ? ED2K_SRVCAP_LARGEFILES : 0 ) ).Write( pPacket );

	// 4 - Software Version ('Client Version')
	CEDTag( ED2K_CT_SOFTWAREVERSION,
		( ( ( ED2K_CLIENT_ID & 0xFF ) << 24 ) |
		( ( theApp.m_nVersion[0] & 0x7F ) << 17 ) |
		( ( theApp.m_nVersion[1] & 0x7F ) << 10 ) |
		( ( theApp.m_nVersion[2] & 0x07 ) << 7  ) |
		( ( theApp.m_nVersion[3] & 0x7F )       ) ) ).Write( pPacket );

	// 5 - Port
	if ( Settings.eDonkey.SendPortServer )
		CEDTag( ED2K_CT_PORT, htons( Network.m_pHost.sin_port ) ).Write( pPacket );

	return Send( pPacket );
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour file adverising

// This function sends the list of shared files to the ed2k server. Note that it's best to keep it
// as brief as possible to reduce load. This means metadata should be limited to known good values,
// and only files that are actually available for upload right now should be sent.

BOOL CEDNeighbour::SendSharedFiles()
{
	using Outcome = Ed2kOfferSchedule::Outcome;
	m_oOfferSchedule.Record(GetTickCount(), Outcome::Busy);
	m_nFileLimit = Settings.eDonkey.MaxShareCount;
	{
		CQuickLock oLock(HostCache.eDonkey.m_pSection);
		const auto* server = HostCache.eDonkey.Find(&m_pHost.sin_addr);
		if (server && server->m_nFileLimit)
			m_nFileLimit = min(m_nFileLimit, server->m_nFileLimit);
	}

	const DWORD limit = Ed2kOfferSchedule::Capacity(m_nFileLimit, m_nFilesSent);
	if (!limit)
		return FALSE;

	const auto release = [](CEDPacket* p)
	{ p->Release(); };
	std::unique_ptr<CEDPacket, decltype(release)> packet(CEDPacket::New(ED2K_C2S_OFFERFILES), release);
	if (!packet)
		return FALSE;

	DWORD offered = 0;
	packet->WriteLongLE(offered);
	if (packet->m_nLength != sizeof(offered))
		return FALSE;

	// Keep only file metadata while switching from Transfers to Library.
	std::vector<CEnvyFile> partials;
	std::set<Hashes::Ed2kHash> batch;
	std::size_t next = 0;
	{
		CSingleLock lock(&Transfers.m_pSection);
		if (!lock.Lock(0))
			return FALSE;

		// A list edit can invalidate a saved POSITION. Resume by ordinal instead.
		POSITION pos = Downloads.GetIterator();
		for (std::size_t i = 0; pos && i < m_nOfferCursor; ++i)
			Downloads.GetNext(pos);

		std::size_t checked = 0;
		while (pos && partials.size() < limit && checked < 256)
		{
			CDownload* download = Downloads.GetNext(pos);
			++checked;
			const auto& hash = download->m_oED2K;
			if (!hash || m_oOfferedFiles.count(hash) || !IsGoodSize(download->m_nSize) ||
			    download->IsCompleted() || download->IsMoving() || !download->IsShared() ||
			    !download->IsStarted() || !download->HasVerifiedEd2kPart() || !batch.insert(hash).second)
				continue;

			auto& snapshot = partials.emplace_back();
			snapshot.m_oED2K = hash;
			snapshot.m_nSize = download->m_nSize;
			snapshot.m_sName = download->m_sName;
		}
		if (pos)
			next = m_nOfferCursor + checked;
	}

	const DWORD cookie = Library.GetCookie();
	const bool scanLibrary = m_bLibraryPending || m_nOfferLibraryCookie != cookie;
	bool moreFiles = false;
	if (scanLibrary || !partials.empty())
	{
		CSingleLock lock(&Library.m_pSection);
		if (!lock.Lock(0))
			return FALSE;

		const auto canUpload = [](const CLibraryFile* file)
		{ return UploadQueues.CanUpload(PROTOCOL_ED2K, file); };
		std::set<Hashes::Ed2kHash> deferred;
		for (const auto& partial : partials)
		{
			const auto* file = LibraryMaps.LookupFileByED2K(partial.m_oED2K, TRUE, TRUE);
			const auto source = Ed2kResolvePartialOffer(partial.m_nSize, file, canUpload);
			if (source == Ed2kOfferSource::Defer)
			{
				deferred.insert(batch.extract(partial.m_oED2K));
				continue;
			}
			if (source == Ed2kOfferSource::Complete)
				packet->WriteFile(file, partial.m_nSize, nullptr, this, false);
			else
				packet->WriteFile(&partial, partial.m_nSize, nullptr, this, true);
			++offered;
		}

		POSITION pos = scanLibrary ? LibraryMaps.GetFileIterator() : nullptr;
		while (pos && offered < limit)
		{
			const CLibraryFile* file = LibraryMaps.GetNextFile(pos);
			const auto& hash = file->m_oED2K;
			if (!hash || deferred.count(hash) || m_oOfferedFiles.count(hash) || batch.count(hash))
				continue;

			const QWORD size = file->GetSize();
			if (file->IsShared() && IsGoodSize(size) && canUpload(file))
			{
				batch.insert(hash);
				packet->WriteFile(file, size, nullptr, this, false);
				++offered;
			}
		}
		moreFiles = pos != nullptr;
	}

	if (offered)
	{
		std::memcpy(packet->m_pBuffer, &offered, sizeof(offered));
		packet->m_bDeflate = (m_nTCPFlags & ED2K_SERVER_TCP_DEFLATE) != 0;
		if (!Send(packet.get(), FALSE))
			return FALSE;

		// Commit only after queue admission. A refused batch stays eligible on this server.
		m_oOfferedFiles.merge(batch);
		m_nFilesSent += offered;
		m_oOfferSchedule.Record(GetTickCount(), Outcome::Published);
	}
	else if (next)
		m_oOfferSchedule.Record(GetTickCount(), Outcome::MoreCandidates);

	m_nOfferCursor = next;
	m_nOfferLibraryCookie = cookie;
	m_bLibraryPending = moreFiles;
	return offered != 0;
}

//////////////////////////////////////////////////////////////////////
// CEDNeighbour file advertising

BOOL CEDNeighbour::SendQuery(const CQuerySearch* pSearch, CPacket* pPacket, BOOL bLocal)
{
	// If the caller didn't give us a packet, or one that isn't for our protocol, leave now
	if ( pPacket == NULL || pPacket->m_nProtocol != PROTOCOL_ED2K )
		return FALSE;

	if ( ! bLocal )
		return FALSE;	// Non local searches disabled

	if ( m_nClientID == 0 )
		return FALSE;	// We're not ready

	// Add GUID for all queries that might return SEARCHRESULTS
	// This includes text searches and GetSources requests (in case servers send SEARCHRESULTS instead of FOUNDSOURCES)
	m_pQueries.AddTail( pSearch->m_oGUID );

	return CNeighbour::SendQuery( pSearch, pPacket, bLocal );
}
