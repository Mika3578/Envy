//
// CtrlUploads.cpp
//
// This file is part of Envy (getenvy.com) © 2016-2020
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
#include "CtrlUploads.h"
#include "UploadQueues.h"
#include "UploadQueue.h"
#include "UploadFiles.h"
#include "UploadFile.h"
#include "UploadTransfer.h"
#include "Transfers.h"
#include "FragmentBar.h"
#include "DisplayData.h"
#include "ShellIcons.h"
#include "CoolInterface.h"
#include "Colors.h"
#include "Images.h"
#include "Flags.h"
#include "UploadColumnModel.h"

#include <algorithm>
#include <string>
#include <vector>

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug

#define HEADER_HEIGHT			20
//#define ITEM_HEIGHT			17	// Settings.Skin.RowSize

// Set Column Order. Values match UploadColumnId so persistence and paint agree.
enum {
	COL_TITLE = UploadColTitle,
	COL_SIZE = UploadColSize,
	COL_TRANSFER = UploadColTransfer,
	COL_SPEED = UploadColSpeed,
	COL_PROGRESS = UploadColProgress,
	COL_RATING = UploadColRating,
	COL_USER = UploadColUser,
	COL_CLIENT = UploadColClient,
	COL_COUNTRY = UploadColCountry,
	COL_PROTOCOL = UploadColProtocol,
	COL_STATE = UploadColState,
	COL_ADDRESS = UploadColAddress,
	COL_PORT = UploadColPort,
	COL_POSITION = UploadColPosition,
	COL_AVERAGE = UploadColAverageSpeed,
	COL_MAXSPEED = UploadColMaxSpeed,
	COL_REQUESTS = UploadColRequests,
	COL_PRIORITY = UploadColPriority,
	COL_CONNECTED = UploadColConnected,
	COL_DURATION = UploadColDuration,
	COL_CLIENTID = UploadColClientId,
	COL_CRYPT = UploadColCrypt,
	COL_SECUREIDENT = UploadColSecureIdent,
	COL_ACTIVITY = UploadColLastActivity,
	COL_LAST = UploadColCount
};


IMPLEMENT_DYNAMIC(CUploadsCtrl, CWnd)

BEGIN_MESSAGE_MAP(CUploadsCtrl, CWnd)
	ON_WM_CREATE()
	ON_WM_DESTROY()
	ON_WM_SIZE()
	ON_WM_PAINT()
	ON_WM_VSCROLL()
	ON_WM_HSCROLL()
	ON_WM_KEYDOWN()
	ON_WM_MOUSEMOVE()
	ON_WM_MOUSEWHEEL()
	ON_WM_LBUTTONDOWN()
	ON_WM_RBUTTONDOWN()
	ON_WM_LBUTTONDBLCLK()
	ON_WM_LBUTTONUP()
	ON_WM_RBUTTONUP()
	ON_WM_SETFOCUS()
	ON_WM_KILLFOCUS()
	ON_WM_GETDLGCODE()
	ON_NOTIFY(HDN_ITEMCHANGEDW, AFX_IDW_PANE_FIRST, OnChangeHeader)
	ON_NOTIFY(HDN_ITEMCHANGEDA, AFX_IDW_PANE_FIRST, OnChangeHeader)
	ON_NOTIFY(HDN_ENDDRAG, AFX_IDW_PANE_FIRST, OnChangeHeader)
	ON_NOTIFY(HDN_ITEMCLICKW, AFX_IDW_PANE_FIRST, OnClickHeader)
	ON_NOTIFY(HDN_ITEMCLICKA, AFX_IDW_PANE_FIRST, OnClickHeader)
END_MESSAGE_MAP()


//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl construction

CUploadsCtrl::CUploadsCtrl()
	: m_nFocus		( 0 )
	, m_nHover		( -1 )
	, m_pDeselect	( NULL )
	, m_nSortColumn	( -1 )
	, m_bSortAscending ( TRUE )
{
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl operations

BOOL CUploadsCtrl::Create(CWnd* pParentWnd, UINT nID)
{
	return CWnd::CreateEx( WS_EX_CONTROLPARENT, NULL, L"CUploadsCtrl",
		WS_CHILD | WS_CLIPSIBLINGS | WS_TABSTOP | WS_GROUP, CRect( 0 ), pParentWnd, nID );
}

BOOL CUploadsCtrl::Update()
{
	OnSize( 1982, 0, 0 );
	return TRUE;
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl system message handlers

int CUploadsCtrl::OnCreate(LPCREATESTRUCT lpCreateStruct)
{
	if ( CWnd::OnCreate( lpCreateStruct ) == -1 )
		return -1;

	CRect rect( 0, 0, 0, 0 );
	m_wndHeader.Create( WS_CHILD|HDS_DRAGDROP|HDS_HOTTRACK|HDS_FULLDRAG, rect, this, AFX_IDW_PANE_FIRST );
	m_wndHeader.SetFont( &theApp.m_gdiFont );

	m_wndTip.Create( this, &Settings.Interface.TipUploads );

	GetDesktopWindow()->GetWindowRect( &rect );

	InsertColumn( COL_TITLE, L"Uploaded File", LVCFMT_LEFT, rect.Width() > 1600 ? 400 : 300 );
	InsertColumn( COL_SIZE, L"Size", LVCFMT_CENTER, 64 );
	InsertColumn( COL_TRANSFER, L"Transfer", LVCFMT_CENTER, 64 );
	InsertColumn( COL_SPEED, L"Speed", LVCFMT_CENTER, 74 );
	InsertColumn( COL_PROGRESS, L"Progress", LVCFMT_CENTER, 100 );
	InsertColumn( COL_RATING, L"Rating", LVCFMT_CENTER, 0 );
	InsertColumn( COL_USER, L"Remote User", LVCFMT_CENTER, 134 );
	InsertColumn( COL_CLIENT, L"Client", LVCFMT_CENTER, 108 );
	InsertColumn( COL_COUNTRY, L"Country", LVCFMT_LEFT, 54 );
	InsertColumn( COL_PROTOCOL, L"Protocol", LVCFMT_LEFT, 0 );
	InsertColumn( COL_STATE, L"State", LVCFMT_LEFT, 0 );
	InsertColumn( COL_ADDRESS, L"Address", LVCFMT_LEFT, 0 );
	InsertColumn( COL_PORT, L"Port", LVCFMT_CENTER, 0 );
	InsertColumn( COL_POSITION, L"Position", LVCFMT_CENTER, 0 );
	InsertColumn( COL_AVERAGE, L"Average Speed", LVCFMT_CENTER, 0 );
	InsertColumn( COL_MAXSPEED, L"Max Speed", LVCFMT_CENTER, 0 );
	InsertColumn( COL_REQUESTS, L"Requests", LVCFMT_CENTER, 0 );
	InsertColumn( COL_PRIORITY, L"Priority", LVCFMT_CENTER, 0 );
	InsertColumn( COL_CONNECTED, L"Connected", LVCFMT_CENTER, 0 );
	InsertColumn( COL_DURATION, L"Duration", LVCFMT_CENTER, 0 );
	InsertColumn( COL_CLIENTID, L"Client ID", LVCFMT_CENTER, 0 );
	InsertColumn( COL_CRYPT, L"Obfuscation", LVCFMT_CENTER, 0 );
	InsertColumn( COL_SECUREIDENT, L"SecureIdent", LVCFMT_CENTER, 0 );
	InsertColumn( COL_ACTIVITY, L"Last Activity", LVCFMT_CENTER, 0 );

	LoadColumnState();

	m_nSortColumn = theApp.GetProfileInt( L"ListStates", L"CUploadCtrl.SortColumn", -1 );
	m_bSortAscending = theApp.GetProfileInt( L"ListStates", L"CUploadCtrl.SortAscending", 1 ) != 0;
	if ( m_nSortColumn < -1 || m_nSortColumn >= COL_LAST )
		m_nSortColumn = -1;

//	CoolInterface.LoadIconsTo( m_gdiProtocols, protocolIDs );

	m_nFocus	= 0;
	m_nHover	= -1;
	m_pDeselect	= NULL;

	return 0;
}

void CUploadsCtrl::OnDestroy()
{
	SaveColumnState();
	CWnd::OnDestroy();
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl column helpers

void CUploadsCtrl::InsertColumn(int nColumn, LPCTSTR pszCaption, int nFormat, int nWidth)
{
	HDITEM pColumn = {};

	pColumn.mask	= HDI_FORMAT | HDI_LPARAM | HDI_TEXT | HDI_WIDTH;
	pColumn.pszText	= (LPTSTR)pszCaption;
	pColumn.cxy		= SCALE( nWidth );
	pColumn.fmt		= nFormat;
	pColumn.lParam	= nColumn;

	m_wndHeader.InsertItem( m_wndHeader.GetItemCount(), &pColumn );
}

void CUploadsCtrl::SaveColumnState()
{
	HDITEM pItem = { HDI_WIDTH|HDI_ORDER };

	CString strOrdering, strWidths, strItem;

	for ( int nColumns = 0; m_wndHeader.GetItem( nColumns, &pItem ); nColumns++ )
	{
		m_wndHeader.GetItem( nColumns, &pItem );

		strItem.Format( L"%.2x", pItem.iOrder );
		strOrdering += strItem;

		strItem.Format( L"%.4x", pItem.cxy );
		strWidths += strItem;
	}

	theApp.WriteProfileString( L"ListStates", L"CUploadCtrl.Ordering", strOrdering );
	theApp.WriteProfileString( L"ListStates", L"CUploadCtrl.Widths", strWidths );
	theApp.WriteProfileInt( L"ListStates", L"CUploadCtrl.SortColumn", m_nSortColumn );
	theApp.WriteProfileInt( L"ListStates", L"CUploadCtrl.SortAscending", m_bSortAscending ? 1 : 0 );
}

BOOL CUploadsCtrl::LoadColumnState()
{
	CString strOrdering	= theApp.GetProfileString( L"ListStates", L"CUploadCtrl.Ordering", L"" );
	CString strWidths	= theApp.GetProfileString( L"ListStates", L"CUploadCtrl.Widths", L"" );
	if ( strOrdering.IsEmpty() || strWidths.IsEmpty() )
		return FALSE;

	CStringA sOrdering( strOrdering );
	CStringA sWidths( strWidths );
	int defaults[ COL_LAST ] = {};
	HDITEM pItem = { HDI_WIDTH };
	for ( int nColumns = 0; nColumns < COL_LAST && m_wndHeader.GetItem( nColumns, &pItem ); nColumns++ )
		defaults[ nColumns ] = pItem.cxy;

	UploadColumnLayout layout;
	if ( ! UploadDecodeColumnState( sOrdering.GetString(), sWidths.GetString(), COL_LAST, defaults, layout ) )
		return FALSE;

	for ( int nColumns = 0; nColumns < COL_LAST; nColumns++ )
	{
		pItem.mask = HDI_WIDTH | HDI_ORDER;
		pItem.cxy = layout.width[ static_cast<size_t>( nColumns ) ];
		pItem.iOrder = layout.order[ static_cast<size_t>( nColumns ) ];
		m_wndHeader.SetItem( nColumns, &pItem );
	}

	return TRUE;
}

BOOL CUploadsCtrl::IsHeaderPoint(CPoint ptClient) const
{
	return ptClient.y >= 0 && ptClient.y < HEADER_HEIGHT;
}

void CUploadsCtrl::SetColumnVisible(int nColumn, BOOL bVisible)
{
	if ( nColumn <= COL_TITLE || nColumn >= COL_LAST )
		return;

	HDITEM pItem = { HDI_WIDTH };
	if ( ! m_wndHeader.GetItem( nColumn, &pItem ) )
		return;

	if ( bVisible )
	{
		if ( pItem.cxy < 6 )
			pItem.cxy = SCALE( UploadPreferredWidth( nColumn ) );
	}
	else
		pItem.cxy = 0;

	m_wndHeader.SetItem( nColumn, &pItem );
}

void CUploadsCtrl::RestoreCompactColumns()
{
	CRect rect( 0, 0, 0, 0 );
	GetDesktopWindow()->GetWindowRect( &rect );
	const bool bWide = rect.Width() > 1600;
	for ( int nColumn = 0; nColumn < COL_LAST; nColumn++ )
	{
		HDITEM pItem = { HDI_WIDTH | HDI_ORDER };
		pItem.cxy = SCALE( UploadDefaultWidth( nColumn, bWide ) );
		pItem.iOrder = nColumn;
		m_wndHeader.SetItem( nColumn, &pItem );
	}
	m_nSortColumn = -1;
	SaveColumnState();
	Invalidate();
}

void CUploadsCtrl::ShowAdvancedColumns()
{
	for ( int nColumn = COL_PROTOCOL; nColumn < COL_LAST; nColumn++ )
		SetColumnVisible( nColumn, TRUE );
	SaveColumnState();
	Invalidate();
}

void CUploadsCtrl::ShowColumnMenu(CPoint ptScreen)
{
	CMenu menu;
	if ( ! menu.CreatePopupMenu() )
		return;

	for ( int nColumn = 0; nColumn < COL_LAST; nColumn++ )
	{
		HDITEM pItem = {};
		pItem.mask = HDI_WIDTH | HDI_TEXT;
		TCHAR szText[ 64 ] = {};
		pItem.pszText = szText;
		pItem.cchTextMax = 63;
		if ( ! m_wndHeader.GetItem( nColumn, &pItem ) )
			continue;
		UINT nFlags = MF_STRING;
		if ( pItem.cxy >= 6 )
			nFlags |= MF_CHECKED;
		if ( nColumn == COL_TITLE )
			nFlags |= MF_GRAYED;
		menu.AppendMenu( nFlags, static_cast<UINT_PTR>( nColumn + 1 ), szText[ 0 ] ? szText : CString( UploadColumnCaption( nColumn ) ) );
	}

	menu.AppendMenu( MF_SEPARATOR );
	menu.AppendMenu( MF_STRING, 100, L"Compact columns" );
	menu.AppendMenu( MF_STRING, 101, L"Show advanced columns" );
	menu.AppendMenu( MF_STRING, 102, L"Clear sort" );

	const UINT nCmd = menu.TrackPopupMenu( TPM_RETURNCMD | TPM_LEFTALIGN | TPM_RIGHTBUTTON, ptScreen.x, ptScreen.y, this );
	if ( nCmd >= 1 && nCmd <= static_cast<UINT>( COL_LAST ) )
	{
		const int nColumn = static_cast<int>( nCmd - 1 );
		HDITEM pItem = { HDI_WIDTH };
		m_wndHeader.GetItem( nColumn, &pItem );
		SetColumnVisible( nColumn, pItem.cxy < 6 );
		SaveColumnState();
		Invalidate();
	}
	else if ( nCmd == 100 )
		RestoreCompactColumns();
	else if ( nCmd == 101 )
		ShowAdvancedColumns();
	else if ( nCmd == 102 )
	{
		m_nSortColumn = -1;
		SaveColumnState();
		Invalidate();
	}
}

void CUploadsCtrl::OnClickHeader(NMHDR* pNotifyStruct, LRESULT* pResult)
{
	NMHEADER* pHeader = reinterpret_cast<NMHEADER*>( pNotifyStruct );
	if ( pResult )
		*pResult = 0;
	if ( pHeader == NULL || pHeader->iItem < 0 )
		return;

	HDITEM pItem = { HDI_LPARAM };
	if ( ! m_wndHeader.GetItem( pHeader->iItem, &pItem ) )
		return;

	const int nColumn = static_cast<int>( pItem.lParam );
	if ( m_nSortColumn == nColumn )
		m_bSortAscending = ! m_bSortAscending;
	else
	{
		m_nSortColumn = nColumn;
		m_bSortAscending = TRUE;
	}
	SaveColumnState();
	Invalidate();
}

void CUploadsCtrl::CollectQueueFiles(CUploadQueue* pQueue, CArray< CUploadFile* >& pFiles)
{
	pFiles.RemoveAll();
	for ( POSITION posFile = GetFileIterator( pQueue ); posFile; )
	{
		CUploadFile* pFile = GetNextFile( pQueue, posFile );
		if ( pFile != NULL )
			pFiles.Add( pFile );
	}
	if ( m_nSortColumn >= 0 )
		SortQueueFiles( pFiles );
}

int CUploadsCtrl::CompareUploadFiles(CUploadFile* pLeft, CUploadFile* pRight) const
{
	CUploadTransfer* pA = pLeft ? pLeft->GetActive() : NULL;
	CUploadTransfer* pB = pRight ? pRight->GetActive() : NULL;
	if ( pA == NULL && pB == NULL ) return 0;
	if ( pA == NULL ) return 1;
	if ( pB == NULL ) return -1;

	CUploadDisplayData a( pLeft, pA );
	CUploadDisplayData b( pRight, pB );
	const bool bAsc = m_bSortAscending != FALSE;

	auto cmpNum = [ bAsc ]( unsigned long long nLeft, unsigned long long nRight, bool bLeftUnknown, bool bRightUnknown ) -> int
	{
		return UploadCompareNumber( nLeft, nRight, bLeftUnknown, bRightUnknown, bAsc );
	};
	auto cmpText = [ bAsc ]( const CString& sLeft, const CString& sRight ) -> int
	{
		return UploadCompareText( CStringA( sLeft ).GetString(), CStringA( sRight ).GetString(), bAsc );
	};

	switch ( m_nSortColumn )
	{
	case COL_TITLE: return cmpText( a.m_sName, b.m_sName );
	case COL_SIZE: return cmpNum( a.m_nSize, b.m_nSize, false, false );
	case COL_TRANSFER: return cmpNum( a.m_nUploaded, b.m_nUploaded, false, false );
	case COL_SPEED: return cmpNum( a.m_nSpeed, b.m_nSpeed, false, false );
	case COL_PROGRESS:
		return cmpNum( a.m_nLength ? a.m_nPosition : 0, b.m_nLength ? b.m_nPosition : 0, a.m_nLength == 0, b.m_nLength == 0 );
	case COL_RATING: return cmpNum( a.m_nUserRating, b.m_nUserRating, false, false );
	case COL_USER: return cmpText( a.m_sRemoteNick.IsEmpty() ? a.m_sAddress : a.m_sRemoteNick, b.m_sRemoteNick.IsEmpty() ? b.m_sAddress : b.m_sRemoteNick );
	case COL_CLIENT: return cmpText( a.m_sUserAgent, b.m_sUserAgent );
	case COL_COUNTRY: return cmpText( a.m_sCountry, b.m_sCountry );
	case COL_PROTOCOL: return cmpText( CString( UploadProtocolName( static_cast<int>( a.m_nProtocol ) ) ), CString( UploadProtocolName( static_cast<int>( b.m_nProtocol ) ) ) );
	case COL_STATE: return cmpNum( a.m_nState, b.m_nState, false, false );
	case COL_ADDRESS: return cmpText( a.m_sAddress, b.m_sAddress );
	case COL_PORT: return cmpNum( a.m_nPort, b.m_nPort, a.m_nPort == 0, b.m_nPort == 0 );
	case COL_POSITION: return cmpNum( a.m_nQueuePosition > 0 ? a.m_nQueuePosition : 0, b.m_nQueuePosition > 0 ? b.m_nQueuePosition : 0, a.m_nQueuePosition <= 0, b.m_nQueuePosition <= 0 );
	case COL_AVERAGE: return cmpNum( a.m_nAverageSpeed, b.m_nAverageSpeed, false, false );
	case COL_MAXSPEED: return cmpNum( a.m_nMaxSpeed, b.m_nMaxSpeed, false, false );
	case COL_REQUESTS: return cmpNum( a.m_nRequests, b.m_nRequests, false, false );
	case COL_PRIORITY: return cmpNum( a.m_bPriority ? 1 : 0, b.m_bPriority ? 1 : 0, false, false );
	case COL_CONNECTED: return cmpNum( a.m_nConnectedSeconds, b.m_nConnectedSeconds, ! a.m_bConnectedKnown, ! b.m_bConnectedKnown );
	case COL_DURATION: return cmpNum( a.m_nUploadSeconds, b.m_nUploadSeconds, ! a.m_bUploadKnown, ! b.m_bUploadKnown );
	case COL_CLIENTID: return cmpNum( a.m_nClientID, b.m_nClientID, a.m_nClientIdKind != 2 && a.m_nClientIdKind != 3, b.m_nClientIdKind != 2 && b.m_nClientIdKind != 3 );
	case COL_CRYPT: return cmpNum( a.m_nCrypt, b.m_nCrypt, a.m_nCrypt < 2, b.m_nCrypt < 2 );
	case COL_SECUREIDENT: return cmpNum( a.m_nSecureIdent, b.m_nSecureIdent, false, false );
	case COL_ACTIVITY: return cmpNum( a.m_nActivitySeconds, b.m_nActivitySeconds, ! a.m_bActivityKnown, ! b.m_bActivityKnown );
	default: return 0;
	}
}

void CUploadsCtrl::SortQueueFiles(CArray< CUploadFile* >& pFiles)
{
	const INT_PTR nCount = pFiles.GetCount();
	if ( nCount < 2 )
		return;

	std::vector< CUploadFile* > items;
	items.reserve( static_cast<size_t>( nCount ) );
	for ( INT_PTR i = 0; i < nCount; ++i )
		items.push_back( pFiles.GetAt( i ) );

	std::stable_sort( items.begin(), items.end(), [ this ]( CUploadFile* pLeft, CUploadFile* pRight )
	{
		return CompareUploadFiles( pLeft, pRight ) < 0;
	} );

	for ( INT_PTR i = 0; i < nCount; ++i )
		pFiles.SetAt( i, items[ static_cast<size_t>( i ) ] );
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl item helpers

void CUploadsCtrl::SelectTo(int nIndex)
{
	BOOL bShift		= GetAsyncKeyState( VK_SHIFT ) & 0x8000;
	BOOL bControl	= GetAsyncKeyState( VK_CONTROL ) & 0x8000;
	BOOL bRight		= GetAsyncKeyState( VK_RBUTTON ) & 0x8000;

	if ( ! bShift && ! bControl && ! bRight && m_pDeselect == NULL )
	{
		DeselectAll();
		Update();
	}

	int nMin, nMax;
	GetScrollRange( SB_VERT, &nMin, &nMax );
	nIndex = max( 0, min( nIndex - nMin, nMax - 1 ) );	// Visible index, to match DisplayData

	const int nScroll = GetScrollPos( SB_VERT );

	CUploadFile* pFile;
	CUploadQueue* pQueue;

	CSingleLock pLock( &Transfers.m_pSection );
	if ( ! SafeLock( pLock ) ) return;

	if ( bShift )
	{
		if ( m_nFocus < nIndex )
		{
			for ( m_nFocus++; m_nFocus <= nIndex; m_nFocus++ )
			{
				GetAt( m_nFocus, &pQueue, &pFile );
				if ( pQueue ) pQueue->m_bSelected = TRUE;
				if ( pFile )  pFile->m_bSelected = TRUE;
			}
		}
		else if ( m_nFocus > nIndex )
		{
			for ( m_nFocus--; m_nFocus >= nIndex; m_nFocus-- )
			{
				GetAt( m_nFocus, &pQueue, &pFile );
				if ( pQueue != NULL ) pQueue->m_bSelected = TRUE;
				if ( pFile != NULL ) pFile->m_bSelected = TRUE;
			}
		}

		m_nFocus = nIndex;
	}
	else
	{
		m_nFocus = nIndex;
		GetAt( m_nFocus, &pQueue, &pFile );

		if ( bControl )
		{
			if ( pQueue != NULL ) pQueue->m_bSelected = ! pQueue->m_bSelected;
			if ( pFile != NULL ) pFile->m_bSelected = ! pFile->m_bSelected;
		}
		else
		{
			if ( pQueue != NULL ) pQueue->m_bSelected = TRUE;
			if ( pFile != NULL ) pFile->m_bSelected = TRUE;
		}
	}

	BOOL bUpdate = TRUE;
	if ( m_nFocus < nScroll )
	{
		SetScrollPos( SB_VERT, m_nFocus );
	}
	else
	{
		CRect rcClient;
		GetClientRect( &rcClient );
		int nHeight = ( rcClient.bottom - HEADER_HEIGHT ) / Settings.Skin.RowSize - 1;
		if ( nHeight < 0 ) nHeight = 0;

		if ( m_nFocus > nScroll + nHeight )
			SetScrollPos( SB_VERT, max( 0, m_nFocus - nHeight ) );
		else
			bUpdate = FALSE;
	}

//	UpdateUploadsData( TRUE );	// Obsolete

	pLock.Unlock();

	bUpdate ? Update() : Invalidate();
}

void CUploadsCtrl::DeselectAll(CUploadFile* /*pExcept*/)
{
	CSingleLock pLock( &UploadQueues.m_pSection );
	if ( ! SafeLock( pLock ) ) return;

	UploadQueues.m_pTorrentQueue->m_bSelected = FALSE;
	UploadQueues.m_pHistoryQueue->m_bSelected = FALSE;

	for ( POSITION pos = UploadQueues.GetIterator(); pos; )
	{
		CUploadQueue* pQueue = UploadQueues.GetNext( pos );
		pQueue->m_bSelected = FALSE;
	}

	for ( POSITION pos = UploadFiles.GetIterator(); pos; )
	{
		CUploadFile* pFile = UploadFiles.GetNext( pos );
	//	if ( pFile == pExcept ) continue;
		pFile->m_bSelected = FALSE;
	}

	pLock.Unlock();

	Invalidate();
}

BOOL CUploadsCtrl::HitTest(const CPoint& point, CUploadQueue** ppQueue, CUploadFile** ppFile, int* pnIndex, RECT* prcItem)
{
	ASSUME_LOCK( Transfers.m_pSection );

	CRect rcClient, rcItem;

	GetClientRect( &rcClient );
	rcClient.top += HEADER_HEIGHT;

	rcItem.CopyRect( &rcClient );
	rcItem.left -= GetScrollPos( SB_HORZ );
	rcItem.bottom = rcItem.top + Settings.Skin.RowSize;

	int nScroll = GetScrollPos( SB_VERT );
	int nIndex = 0;

	if ( ppQueue != NULL ) *ppQueue = NULL;
	if ( ppFile != NULL ) *ppFile = NULL;

	CSingleLock pLock( &UploadQueues.m_pSection );
	if ( ! pLock.Lock( 500 ) )
		return FALSE;

	for ( POSITION posQueue = GetQueueIterator(); posQueue && rcItem.top < rcClient.bottom; )
	{
		CUploadQueue* pQueue = GetNextQueue( posQueue );

		POSITION posFile = GetFileIterator( pQueue );
		if ( posFile == NULL ) continue;

		if ( nScroll > 0 )
		{
			nScroll --;
		}
		else
		{
			if ( rcItem.PtInRect( point ) )
			{
				if ( ppQueue != NULL ) *ppQueue = pQueue;
				if ( pnIndex != NULL ) *pnIndex = nIndex;
				if ( prcItem != NULL ) *prcItem = rcItem;
				return TRUE;
			}
			rcItem.OffsetRect( 0, Settings.Skin.RowSize );
		}

		nIndex ++;
		if ( ! pQueue->m_bExpanded ) continue;

		if ( m_nSortColumn >= 0 )
		{
			CArray< CUploadFile* > pFiles;
			CollectQueueFiles( pQueue, pFiles );
			for ( INT_PTR nFile = 0; nFile < pFiles.GetCount() && rcItem.top < rcClient.bottom; nFile++ )
			{
				CUploadFile* pFile = pFiles.GetAt( nFile );
				if ( nScroll > 0 )
					nScroll--;
				else
				{
					if ( rcItem.PtInRect( point ) )
					{
						if ( ppFile != NULL ) *ppFile = pFile;
						if ( pnIndex != NULL ) *pnIndex = nIndex;
						if ( prcItem != NULL ) *prcItem = rcItem;
						return TRUE;
					}
					rcItem.OffsetRect( 0, Settings.Skin.RowSize );
				}
				nIndex++;
			}
			continue;
		}

		while ( posFile && rcItem.top < rcClient.bottom )
		{
			CUploadFile* pFile = GetNextFile( pQueue, posFile );
			if ( pFile == NULL ) continue;

			if ( nScroll > 0 )
			{
				nScroll --;
			}
			else
			{
				if ( rcItem.PtInRect( point ) )
				{
					if ( ppFile != NULL ) *ppFile = pFile;
					if ( pnIndex != NULL ) *pnIndex = nIndex;
					if ( prcItem != NULL ) *prcItem = rcItem;
					return TRUE;
				}
				rcItem.OffsetRect( 0, Settings.Skin.RowSize );
			}

			nIndex ++;
		}
	}

	return FALSE;
}

BOOL CUploadsCtrl::HitTest(int nIndex, CUploadQueue** ppQueue, CUploadFile** ppFile)
{
	ASSUME_LOCK( Transfers.m_pSection );

	int nScroll = GetScrollPos( SB_VERT );
	int nCount = nIndex - 1;

	if ( ppQueue != NULL ) *ppQueue = NULL;
	if ( ppFile != NULL ) *ppFile = NULL;

	CSingleLock pLock( &UploadQueues.m_pSection );
	if ( ! pLock.Lock( 500 ) )
		return FALSE;

	for ( POSITION posQueue = GetQueueIterator(); posQueue && nCount >= 0; )
	{
		CUploadQueue* pQueue = GetNextQueue( posQueue );

		POSITION posFile = GetFileIterator( pQueue );
		if ( posFile == NULL ) continue;

		if ( nScroll > 0 )
		{
			nScroll --;
		}
		else
		{
			if ( ! nCount )
			{
				if ( ppQueue != NULL ) *ppQueue = pQueue;
				return TRUE;
			}
			nCount--;
		}

		if ( ! pQueue->m_bExpanded ) continue;

		if ( m_nSortColumn >= 0 )
		{
			CArray< CUploadFile* > pFiles;
			CollectQueueFiles( pQueue, pFiles );
			for ( INT_PTR nFile = 0; nFile < pFiles.GetCount() && nCount; nFile++ )
			{
				CUploadFile* pFile = pFiles.GetAt( nFile );
				if ( nScroll > 0 )
					nScroll--;
				else
				{
					if ( ! nCount )
					{
						if ( ppFile != NULL ) *ppFile = pFile;
						return TRUE;
					}
					nCount--;
				}
			}
			continue;
		}

		while ( posFile && nCount )
		{
			CUploadFile* pFile = GetNextFile( pQueue, posFile );
			if ( pFile == NULL ) continue;

			if ( nScroll > 0 )
			{
				nScroll--;
			}
			else
			{
				if ( ! nCount )
				{
					if ( ppFile != NULL ) *ppFile = pFile;
					return TRUE;
				}
				nCount--;
			}
		}
	}

	return FALSE;
}

BOOL CUploadsCtrl::GetAt(int nSelect, CUploadQueue** ppQueue, CUploadFile** ppFile)
{
	ASSUME_LOCK( Transfers.m_pSection );

	/*int nScroll =*/ GetScrollPos( SB_VERT );
	int nIndex = 0;

	if ( ppQueue != NULL ) *ppQueue = NULL;
	if ( ppFile != NULL ) *ppFile = NULL;

	CSingleLock pLock( &UploadQueues.m_pSection );
	if ( ! SafeLock( pLock ) )
		return FALSE;

	for ( POSITION posQueue = GetQueueIterator(); posQueue; )
	{
		CUploadQueue* pQueue = GetNextQueue( posQueue );

		POSITION posFile = GetFileIterator( pQueue );
		if ( posFile == NULL ) continue;

		if ( nIndex++ == nSelect )
		{
			if ( ppQueue != NULL ) *ppQueue = pQueue;
			return TRUE;
		}

		if ( ! pQueue->m_bExpanded ) continue;

		if ( m_nSortColumn >= 0 )
		{
			CArray< CUploadFile* > pFiles;
			CollectQueueFiles( pQueue, pFiles );
			for ( INT_PTR nFile = 0; nFile < pFiles.GetCount(); nFile++ )
			{
				if ( nIndex++ == nSelect )
				{
					if ( ppFile != NULL )
						*ppFile = pFiles.GetAt( nFile );
					return TRUE;
				}
			}
			continue;
		}

		while ( posFile )
		{
			CUploadFile* pFile = GetNextFile( pQueue, posFile );
			if ( pFile == NULL ) continue;

			if ( nIndex++ == nSelect )
			{
				if ( ppFile != NULL )
					*ppFile = pFile;
				return TRUE;
			}
		}
	}

	return FALSE;
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl queue / file abstractation layer

POSITION CUploadsCtrl::GetQueueIterator()
{
	ASSUME_LOCK( UploadQueues.m_pSection );

	if ( Settings.Uploads.FilterMask & ULF_TORRENT )
		return (POSITION)UploadQueues.m_pTorrentQueue;
	if ( Settings.Uploads.FilterMask & ( ULF_ACTIVE | ULF_QUEUED ) )
		return UploadQueues.GetIterator();
	if ( Settings.Uploads.FilterMask & ULF_HISTORY )
		return (POSITION)UploadQueues.m_pHistoryQueue;

	return NULL;
}

CUploadQueue* CUploadsCtrl::GetNextQueue(POSITION& pos)
{
	ASSUME_LOCK( UploadQueues.m_pSection );
	ASSERT( pos != NULL );

	if ( pos == (POSITION)UploadQueues.m_pTorrentQueue )
	{
		if ( Settings.Uploads.FilterMask & ( ULF_ACTIVE | ULF_QUEUED ) )
		{
			pos = UploadQueues.GetIterator();
			if ( pos == NULL )
				pos = (POSITION)UploadQueues.m_pHistoryQueue;
		}
		else if ( Settings.Uploads.FilterMask & ULF_HISTORY )
		{
			pos = (POSITION)UploadQueues.m_pHistoryQueue;
		}
		else
		{
			pos = NULL;
		}

		return UploadQueues.m_pTorrentQueue;
	}
	else if ( pos == (POSITION)UploadQueues.m_pHistoryQueue )
	{
		pos = NULL;
		return UploadQueues.m_pHistoryQueue;
	}
	else // Normal queue
	{
		CUploadQueue* pQueue = UploadQueues.GetNext( pos );

		if ( pos == NULL && ( Settings.Uploads.FilterMask & ULF_HISTORY ) )
			pos = (POSITION)UploadQueues.m_pHistoryQueue;

		return pQueue;
	}
}

POSITION CUploadsCtrl::GetFileIterator(CUploadQueue* pQueue)
{
	ASSUME_LOCK( UploadQueues.m_pSection );

	if ( pQueue == UploadQueues.m_pTorrentQueue )
	{
		for ( POSITION posNext = UploadFiles.GetIterator(); posNext; )
		{
			POSITION posThis = posNext;
			CUploadFile* pFile = UploadFiles.GetNext( posNext );
			CUploadTransfer* pTransfer = pFile->GetActive();
			if ( pTransfer == NULL || pTransfer->m_nState == upsNull ) continue;
			if ( pTransfer->m_nProtocol != PROTOCOL_BT ) continue;
			return posThis;
		}
	}
	else if ( pQueue == UploadQueues.m_pHistoryQueue )
	{
		for ( POSITION posNext = UploadFiles.GetIterator(); posNext; )
		{
			POSITION posThis = posNext;
			CUploadFile* pFile = UploadFiles.GetNext( posNext );
			CUploadTransfer* pTransfer = pFile->GetActive();
			if ( pTransfer != NULL )
			{
				if ( pTransfer->m_nProtocol == PROTOCOL_BT && pTransfer->m_nState != upsNull ) continue;
				if ( pTransfer->m_pQueue != NULL ) continue;
			}
			return posThis;
		}
	}
	else // Normal queue
	{
		if ( Settings.Uploads.FilterMask & ULF_ACTIVE )
		{
			if ( pQueue->GetActiveCount() > 0 )
				return pQueue->GetActiveIterator();
		}

		if ( Settings.Uploads.FilterMask & ULF_QUEUED )
		{
			if ( pQueue->GetQueuedCount() > 0 )
				return (POSITION)1;
		}
	}

	return NULL;
}

CUploadFile* CUploadsCtrl::GetNextFile(CUploadQueue* pQueue, POSITION& pos, int* pnPosition)
{
	ASSUME_LOCK( Transfers.m_pSection );
	ASSERT( pos != NULL );

	if ( pnPosition != NULL )
		*pnPosition = -1;

	if ( pQueue == UploadQueues.m_pTorrentQueue )
	{
		CUploadFile* pReturn = UploadFiles.GetNext( pos );

		for ( ; pos; )
		{
			POSITION posThis = pos;
			CUploadFile* pFile = UploadFiles.GetNext( pos );
			CUploadTransfer* pTransfer = pFile->GetActive();
			if ( pTransfer == NULL || pTransfer->m_nState == upsNull ) continue;
			if ( pTransfer->m_nProtocol != PROTOCOL_BT ) continue;
			pos = posThis;
			break;
		}

		return pReturn;
	}

	if ( pQueue == UploadQueues.m_pHistoryQueue )
	{
		CUploadFile* pReturn = UploadFiles.GetNext( pos );

		for ( ; pos; )
		{
			POSITION posThis = pos;
			CUploadFile* pFile = UploadFiles.GetNext( pos );
			CUploadTransfer* pTransfer = pFile->GetActive();
			if ( pTransfer != NULL )
			{
				//if ( pTransfer->m_nProtocol == PROTOCOL_BT && pTransfer->m_nState != upsNull ) continue;
				if ( pTransfer->m_nState != upsNull ) continue;
				if ( pTransfer->m_pQueue != NULL ) continue;
			}
			pos = posThis;
			break;
		}

		return pReturn;
	}

	if ( (DWORD_PTR)pos > pQueue->GetQueuedCount() )
	{
		CUploadTransfer* pTransfer = pQueue->GetNextActive( pos );

		if ( pos == NULL && ( Settings.Uploads.FilterMask & ULF_QUEUED ) )
		{
			if ( pQueue->GetQueuedCount() > 0 )
				pos = (POSITION)1;
		}

		if ( pnPosition != NULL )
			*pnPosition = 0;
		return pTransfer->m_pBaseFile;
	}

	// Default
	{
		DWORD_PTR nPos = (DWORD_PTR)pos;
		CUploadTransfer* pTransfer = pQueue->GetQueuedAt( nPos - 1 );
		if ( pnPosition != NULL )
			*pnPosition = static_cast< int >( nPos );
		nPos++;
		if ( nPos > pQueue->GetQueuedCount() )
			nPos = 0;
		pos = (POSITION)nPos;
		return pTransfer->m_pBaseFile;
	}
}

UINT CUploadsCtrl::GetFileCount(CUploadQueue* pQueue)
{
	ASSUME_LOCK( UploadQueues.m_pSection );

	if ( pQueue == UploadQueues.m_pTorrentQueue )
		return (UINT)pQueue->GetActiveCount();

	if ( pQueue != UploadQueues.m_pHistoryQueue )
		return (UINT)pQueue->GetQueuedCount();

	CSingleLock pTransfersLock( &Transfers.m_pSection );
	if ( ! pTransfersLock.Lock( 500 ) )
		return 0;

	// History
	UINT nCount = 0;
	for ( POSITION pos = UploadFiles.GetIterator(); pos; )
	{
		CUploadFile* pFile = UploadFiles.GetNext( pos );
		CUploadTransfer* pTransfer = pFile->GetActive();
		if ( pTransfer != NULL )
		{
			if ( pTransfer->m_nProtocol == PROTOCOL_BT && pTransfer->m_nState != upsNull ) continue;
			if ( pTransfer->m_pQueue != NULL ) continue;
		}
		++nCount;
	}
	return nCount;
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl presentation message handlers

void CUploadsCtrl::OnSize(UINT nType, int cx, int cy)
{
	if ( nType != 1982 ) CWnd::OnSize( nType, cx, cy );

	int nWidth = 0, nHeight = 0;

	CRect rcClient;
	GetClientRect( &rcClient );

	HDITEM pColumn = {};
	pColumn.mask = HDI_WIDTH;

	for ( int nColumn = 0; m_wndHeader.GetItem( nColumn, &pColumn ); nColumn ++ )
		nWidth += pColumn.cxy;

	SCROLLINFO pScroll = {};
	pScroll.cbSize	= sizeof( pScroll );
	pScroll.fMask	= SIF_RANGE|SIF_PAGE;
	pScroll.nMin	= 0;
	pScroll.nMax	= nWidth;
	pScroll.nPage	= rcClient.right;
	SetScrollInfo( SB_HORZ, &pScroll, TRUE );

	int nScroll = GetScrollPos( SB_HORZ );
	m_wndHeader.SetWindowPos( NULL, -nScroll, 0, rcClient.right + nScroll, HEADER_HEIGHT, SWP_SHOWWINDOW );

	// Note no transfers lock here, in get file count if needed.

	CSingleLock pUploadQueuesLock( &UploadQueues.m_pSection );
	if ( ! pUploadQueuesLock.Lock( 250 ) )
		return;

	for ( POSITION posQueue = GetQueueIterator(); posQueue; )
	{
		CUploadQueue* pQueue = GetNextQueue( posQueue );

		UINT nCount = GetFileCount( pQueue );
		if ( nCount == 0 )
		{
			pQueue->m_bSelected = FALSE;
			continue;
		}

		++nHeight;

		if ( pQueue->m_bExpanded )
			nHeight += nCount;
	}

	pUploadQueuesLock.Unlock();

	ZeroMemory( &pScroll, sizeof( pScroll ) );
	pScroll.cbSize	= sizeof( pScroll );
	pScroll.fMask	= SIF_RANGE|SIF_PAGE;
	pScroll.nMin	= 0;
	pScroll.nMax	= nHeight;
	pScroll.nPage	= ( rcClient.bottom - HEADER_HEIGHT ) / Settings.Skin.RowSize + 1;
	SetScrollInfo( SB_VERT, &pScroll, TRUE );

	m_nFocus = min( m_nFocus, max( 0, nHeight - 1 ) );

	Invalidate();
}


//////////////////////////////////////////////////////////////////////////////
// CDownloadsCtrl populate duplicate Uploads/Queues data (isolated to minimize locks)  Obsolete.

//void CUploadsCtrl::UpdateUploadsData(BOOL bForce /*FALSE*/)
//{
//	static DWORD tUpdate = 0;
//	if ( ! bForce && tUpdate + 500 > GetTickCount() )
//		return;
//
//	CRect rcClient;
//	GetClientRect( &rcClient );
//	const int nMin = GetScrollPos( SB_VERT );
//	const int nMax = nMin + ( rcClient.Height() / Settings.Skin.RowSize ) + 1;
//	int nCount = 0;
//
//	CSingleLock pUploadQueuesLock( &UploadQueues.m_pSection );
//	if ( ! pUploadQueuesLock.Lock( 250 ) )
//		return;
//
//	CSingleLock pTransfersLock( &Transfers.m_pSection );
//	if ( ! pTransfersLock.Lock( 50 ) )
//		return;
//
//	INT_PTR nQueue = 0;
//	for ( POSITION posQueue = GetQueueIterator(); posQueue; )
//	{
//		CUploadQueue* pQueue = GetNextQueue( posQueue );
//
//		POSITION posFile = GetFileIterator( pQueue );
//		if ( posFile == NULL )
//			continue;
//
//		if ( nCount++ < nMin - 1 && ! pQueue->m_bExpanded )
//			continue;
//
//		CQueueDisplayData pQueueData( pQueue );
//
//		if ( pQueue->m_bExpanded )
//		{
//			if ( nCount < nMin )
//				pQueueData.m_sName.Empty();		// Do not display
//
//			if ( pQueueData.m_nCount )
//				pQueueData.m_pUploadsData.SetSize( min( pQueueData.m_nCount, (DWORD)nMax - nCount ) );
//
//			UINT nUpload = 0;
//			while ( posFile )
//			{
//				int nPosition;
//				CUploadFile* pFile = GetNextFile( pQueue, posFile, &nPosition );
//				if ( pFile == NULL )
//					continue;
//
//				if ( nCount++ < nMin )
//					continue;
//
//				pQueueData.m_pUploadsData.SetAtGrow( nUpload, CUploadDisplayData( pFile, pFile->GetActive() ) );
//				nUpload++;
//
//				if ( nCount > nMax )
//					break;
//			}
//			pQueueData.m_nCount = nUpload;
//		}
//
//		m_pDisplayData.SetAtGrow( nQueue, pQueueData );
//		nQueue++;
//
//		if ( nCount > nMax )
//			break;
//	}
//
//	pTransfersLock.Unlock();
//	pUploadQueuesLock.Unlock();
//
//	while ( m_pDisplayData.GetCount() > nQueue )
//		m_pDisplayData.RemoveAt( nQueue );
//
//	tUpdate = GetTickCount();
//}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl painting

void CUploadsCtrl::OnPaint()
{
	CPaintDC dc( this );
	CRect rcClient, rcItem;

	GetClientRect( &rcClient );
	rcClient.top += HEADER_HEIGHT;

	rcItem.CopyRect( &rcClient );
	rcItem.left -= GetScrollPos( SB_HORZ );
	rcItem.bottom = rcItem.top + Settings.Skin.RowSize;

	int nScroll = GetScrollPos( SB_VERT );
	const BOOL bFocus = ( GetFocus() == this );
	const int nFocus  = bFocus ? m_nFocus - nScroll : -1;

	CFont* pfOld = (CFont*)dc.SelectObject( &CoolInterface.m_fntNormal );
	if ( Settings.General.LanguageRTL )
		dc.SetTextAlign( TA_RTLREADING );

	static CList< CQueueDisplayData > pUploadsData;
	static DWORD tUploadsData = 0;
	int nIndex = 0;

	// Update DisplayData
	if ( tUploadsData < GetTickCount() - 50 )
	{
		CSingleLock pTransfersLock( &Transfers.m_pSection );
		CSingleLock pQueuesLock( &UploadQueues.m_pSection, FALSE );
		if ( pTransfersLock.Lock( 250 ) && pQueuesLock.Lock( 250 ) )
		{
			pUploadsData.RemoveAll();

			for ( POSITION posQueue = GetQueueIterator(); posQueue && rcItem.top < rcClient.bottom; )
			{
				CUploadQueue* pQueue = GetNextQueue( posQueue );
				POSITION posFile = GetFileIterator( pQueue );
				if ( posFile == NULL ) continue;

				if ( nScroll > 0 )
				{
					--nScroll;
				}
				else
				{
					if ( rcItem.bottom > rcClient.top )
						pUploadsData.AddTail( CQueueDisplayData( pQueue ) );
					//	PaintQueue( dc, rcItem, pQueue, bFocus && ( m_nFocus == nIndex ) );
					rcItem.OffsetRect( 0, Settings.Skin.RowSize );
				}

				++nIndex;

				if ( ! pQueue->m_bExpanded )
					continue;

				UINT nFile = 0;
				if ( m_nSortColumn >= 0 )
				{
					CArray< CUploadFile* > pFiles;
					CollectQueueFiles( pQueue, pFiles );
					for ( INT_PTR nSorted = 0; nSorted < pFiles.GetCount() && rcItem.top < rcClient.bottom; nSorted++ )
					{
						CUploadFile* pFile = pFiles.GetAt( nSorted );
						if ( nScroll > 0 )
							--nScroll;
						else
						{
							if ( pUploadsData.IsEmpty() )
								pUploadsData.AddTail( CQueueDisplayData( pQueue ) );
							pUploadsData.GetTail().m_pUploadsData.SetAtGrow( nFile, CUploadDisplayData( pFile, pFile->GetActive() ) );
							rcItem.OffsetRect( 0, Settings.Skin.RowSize );
						}
						++nFile;
					}
					++nIndex;
					continue;
				}

				while ( posFile && rcItem.top < rcClient.bottom )
				{
					int nPosition;
					CUploadFile* pFile = GetNextFile( pQueue, posFile, &nPosition );
					if ( pFile == NULL ) continue;

					if ( nScroll > 0 )
					{
						--nScroll;
					}
					else
					{
						if ( pUploadsData.IsEmpty() )
							pUploadsData.AddTail( CQueueDisplayData( pQueue ) );

						pUploadsData.GetTail().m_pUploadsData.SetAtGrow( nFile, CUploadDisplayData( pFile, pFile->GetActive() ) );
						// Was PaintFile( dc, rcItem, pQueue, pFile, nPosition, bFocus && ( m_nFocus == nIndex ) );
						rcItem.OffsetRect( 0, Settings.Skin.RowSize );
					}

					++nFile;
				}
			}

			tUploadsData = GetTickCount();
		}
	}

	// Reset
	nIndex = 0;
	rcItem.top = rcClient.top;
	rcItem.bottom = rcItem.top + Settings.Skin.RowSize;

	// Paint DisplayData
	for ( POSITION pos = pUploadsData.GetHeadPosition(); pos; )
	{
		if ( rcItem.top > rcClient.bottom )
			break;

		const CQueueDisplayData* pQueueData = &pUploadsData.GetNext( pos );

		if ( pQueueData == NULL )
			continue;

		if ( ! pQueueData->m_sName.IsEmpty() )
		{
			PaintQueue( dc, rcItem, pQueueData, nIndex == m_nFocus && bFocus );
			rcItem.OffsetRect( 0, (int)Settings.Skin.RowSize );
			if ( rcItem.top > rcClient.bottom )
				break;
			nIndex++;
		}

		if ( ! pQueueData->m_bExpanded )
			continue;

		for ( INT_PTR nUpload = 0, nMax = pQueueData->m_pUploadsData.GetUpperBound(); nUpload <= nMax && rcItem.top < rcClient.bottom; nUpload++ )
		{
			PaintFile( dc, rcItem, &pQueueData->m_pUploadsData.GetAt( nUpload ), bFocus && ( nFocus == nIndex ) );
			rcItem.OffsetRect( 0, Settings.Skin.RowSize );
			if ( rcItem.top > rcClient.bottom )
				break;
			nIndex++;
		}
	}

	if ( rcItem.top < rcClient.bottom )
	{
		rcClient.top = rcItem.top;
		dc.FillSolidRect( &rcClient, Colors.m_crWindow );
	}

	dc.SelectObject( pfOld );
}

void CUploadsCtrl::PaintQueue(CDC& dc, const CRect& rcRow, const CQueueDisplayData* pQueueData, BOOL bFocus)
{
//	ASSUME_NO_LOCK( UploadQueues.m_pSection );		// Note no locks

	const BOOL bSelected = pQueueData->m_bSelected;
	//const BOOL bActive = bSelected && ( GetFocus() == this );
	BOOL bLeftMargin = TRUE;

	COLORREF crNatural	= Colors.m_crWindow;
	COLORREF crBack		= bSelected ? Colors.m_crHighlight : crNatural;
	COLORREF crLeftMargin = crBack;

	// Skinnable Selection Highlight
	BOOL bSelectmark = FALSE;
	if ( bSelected && Images.DrawButtonState( &dc, &rcRow, GetFocus() == this ? IMAGE_SELECTED : IMAGE_SELECTEDGREY ) )
	{
		bSelectmark = TRUE;
	}
	else
	{
		// Update Full Row Highlight
		dc.FillSolidRect( rcRow, crBack );
		dc.SetBkColor( crBack );
	}

	dc.SetBkMode( bSelectmark ? TRANSPARENT : OPAQUE );
	dc.SetTextColor( bSelected ? Colors.m_crHiText : Colors.m_crText );

	int nTextLeft = rcRow.right, nTextRight = rcRow.left;

	HDITEM pColumn = {};
	pColumn.mask = HDI_FORMAT | HDI_LPARAM;

	dc.SelectObject( &CoolInterface.m_fntBold );

	for ( int nColumn = 0; m_wndHeader.GetItem( nColumn, &pColumn ); nColumn++ )
	{
		CString strText;
		CRect rcCell;

		m_wndHeader.GetItemRect( nColumn, &rcCell );
		rcCell.left		+= rcRow.left;
		rcCell.right	+= rcRow.left;
		rcCell.top		= rcRow.top;
		rcCell.bottom	= rcRow.bottom;

		if ( rcCell.Width() < 6 )
			continue;

		switch ( pColumn.lParam )
		{
		case COL_TITLE:
			bLeftMargin = rcRow.left == rcCell.left;
			crLeftMargin = ( bLeftMargin ? crNatural : bSelected ? -1 : crBack );
			if ( bLeftMargin || ! bSelected && rcCell.Height() > 16 )
				dc.FillSolidRect( rcCell.left, rcCell.top + 16, 32, rcCell.Height() - 16, crLeftMargin );

			{
				POINT ptHover;
				GetCursorPos( &ptHover );
				ScreenToClient( &ptHover );
				RECT rcTick = { rcCell.left + 1, rcCell.top + 1, rcCell.left + 15, rcCell.bottom - 1 };

				if ( PtInRect( &rcTick, ptHover ) )
					CoolInterface.Draw( &dc, pQueueData->m_bExpanded ? IDI_CLOSETICK_HOVER : IDI_OPENTICK_HOVER, 16, rcCell.left, rcCell.top, crLeftMargin );
				else
					CoolInterface.Draw( &dc, pQueueData->m_bExpanded ? IDI_CLOSETICK : IDI_OPENTICK, 16, rcCell.left, rcCell.top, crLeftMargin );
			}

			rcCell.left += 16;
			if ( pQueueData->m_bTorrentQueue )
			{
				ImageList_DrawEx( m_gdiProtocols, PROTOCOL_BT, dc.GetSafeHdc(),
						rcCell.left, rcCell.top, 16, 16, crLeftMargin, CLR_DEFAULT, bSelected ? ILD_SELECTED : ILD_NORMAL );
			}
			else if ( pQueueData->m_bHTTPQueue )
			{
				ImageList_DrawEx( m_gdiProtocols, PROTOCOL_HTTP, dc.GetSafeHdc(),
						rcCell.left, rcCell.top, 16, 16, crLeftMargin, CLR_DEFAULT, bSelected ? ILD_SELECTED : ILD_NORMAL );
			}
			else if ( pQueueData->m_bED2KQueue )
			{
				ImageList_DrawEx( m_gdiProtocols, PROTOCOL_ED2K, dc.GetSafeHdc(),
						rcCell.left, rcCell.top, 16, 16, crLeftMargin, CLR_DEFAULT, bSelected ? ILD_SELECTED : ILD_NORMAL );
			}
			else
			{
				CoolInterface.Draw( &dc, pQueueData->m_bExpanded ? IDI_FOLDER_OPEN : IDI_FOLDER_CLOSED,
					16, rcCell.left, rcCell.top, crLeftMargin, bSelected );
			}
			rcCell.left += 16;
			if ( bLeftMargin || ! bSelected )
				dc.FillSolidRect( rcCell.left, rcCell.top, 1, rcCell.Height(), crLeftMargin );
			rcCell.left++;

			strText = pQueueData->m_sName;
			break;

		case COL_SIZE:
			if ( ! pQueueData->m_bHistoryQueue )
				strText.Format( L"%u/%u", pQueueData->m_nMinTransfers, pQueueData->m_nMaxTransfers );	// GetTransferCount(), GetQueuedCount()
			break;

		case COL_SPEED:
			if ( ! pQueueData->m_bHistoryQueue )
				strText = Settings.SmartSpeed( pQueueData->m_nSpeed );
			break;
		}

		if ( strText.IsEmpty() )
			continue;

		if ( dc.GetTextExtent( strText ).cx > rcCell.Width() - 8 )
		{
			while ( dc.GetTextExtent( strText + L'\x2026' ).cx > ( rcCell.Width() - 8 ) && ! strText.IsEmpty() )
			{
				strText.Truncate( strText.GetLength() - 1 );
			}

			if ( ! strText.IsEmpty() )
				strText += L'\x2026';
		}

		nTextLeft  = min( nTextLeft,  (int)rcCell.left );
		nTextRight = max( nTextRight, (int)rcCell.right );

		int nPosition = 0;

		switch ( pColumn.fmt & LVCFMT_JUSTIFYMASK )
		{
		default:
			nPosition = rcCell.left + 4;
			break;
		case LVCFMT_CENTER:
			nPosition = ( ( rcCell.left + rcCell.right ) / 2 ) - ( dc.GetTextExtent( strText ).cx / 2 );
			break;
		case LVCFMT_RIGHT:
			nPosition = rcCell.right - 4 - dc.GetTextExtent( strText ).cx;
			break;
		}

		dc.SetBkColor( bSelectmark ? CLR_NONE : crBack );
		dc.ExtTextOut( nPosition, rcCell.top + 2,
			ETO_CLIPPED|( bSelectmark ? 0 : ETO_OPAQUE ),
			&rcCell, strText, NULL );
	}

	// Non-column whitespace area (redundant)
	//if ( nTextRight < rcRow.right && ! bSelectmark )
	//	dc.FillSolidRect( nTextRight, rcRow.top, rcRow.right, rcRow.bottom, crBack );

	dc.SelectObject( &CoolInterface.m_fntNormal );

	if ( bFocus )
	{
		CRect rcFocus( nTextLeft, rcRow.top, max( (int)rcRow.right, nTextRight ), rcRow.bottom );
		dc.Draw3dRect( &rcFocus, Colors.m_crHiBorder, Colors.m_crHiBorder );

		if ( Settings.Skin.RoundedSelect )
		{
			dc.SetPixel( rcFocus.left, rcFocus.top, crNatural );
			dc.SetPixel( rcFocus.left, rcFocus.bottom - 1, crNatural );
			dc.SetPixel( rcRow.right - 1, rcRow.top, crNatural );
			dc.SetPixel( rcRow.right - 1, rcRow.bottom - 1, crNatural );
		}

		if ( Colors.m_crHiBorderIn )
		{
			rcFocus.DeflateRect( 1, 1 );
			dc.Draw3dRect( &rcFocus, Colors.m_crHiBorderIn, Colors.m_crHiBorderIn );
		}
	}
}

void CUploadsCtrl::PaintFile(CDC& dc, const CRect& rcRow, const CUploadDisplayData* pUploadData, BOOL bFocus)
{
//	ASSUME_NO_LOCK( Transfers.m_pSection );	// Note no lock

	const BOOL bSelected = pUploadData->m_bSelected;
	//const BOOL bFocus = bSelected && ( GetFocus() == this );
	BOOL bLeftMargin = TRUE;

	COLORREF crNatural		= Colors.m_crWindow;
	COLORREF crBorder		= bSelected ? Colors.m_crFragmentBorderSelected : Colors.m_crFragmentBorder;
	COLORREF crBack			= bSelected ? Colors.m_crHighlight : crNatural;
	COLORREF crLeftMargin	= crBack;

	// Skinnable Selection Highlight
	BOOL bSelectmark = FALSE;
	if ( bSelected && Images.DrawButtonState( &dc, &rcRow, GetFocus() == this ? IMAGE_SELECTED : IMAGE_SELECTEDGREY ) )
	{
	//	if ( Images.m_bmSelectedGrey.m_hObject && GetFocus() != this )
	//		CoolInterface.DrawWatermark( &dc, &rcDraw, &Images.m_bmSelectedGrey );
	//	else
	//		CoolInterface.DrawWatermark( &dc, &rcDraw, &Images.m_bmSelected );
		bSelectmark = TRUE;
	}
	else
	{
		// Update Full Row Highlight
		dc.FillSolidRect( rcRow, crBack );
		dc.SetBkColor( crBack );
	}

	dc.SetBkMode( bSelectmark ? TRANSPARENT : OPAQUE );

	if ( bSelected )
		dc.SetTextColor( Colors.m_crHiText );
	else if ( pUploadData->m_bTransferNull )
		dc.SetTextColor( Colors.m_crDisabled );
	else
		dc.SetTextColor( Colors.m_crText );

	int nTextLeft = rcRow.right, nTextRight = rcRow.left;

	HDITEM pColumn = {};
	pColumn.mask = HDI_FORMAT | HDI_LPARAM;

	for ( int nColumn = 0; m_wndHeader.GetItem( nColumn, &pColumn ); nColumn++ )
	{
		CRect rcCell;
		m_wndHeader.GetItemRect( nColumn, &rcCell );
		rcCell.left		+= rcRow.left;
		rcCell.right	+= rcRow.left;
		rcCell.top		= rcRow.top;
		rcCell.bottom	= rcRow.bottom;

		if ( rcCell.Width() < 6 )
			continue;

		CString strText;
		switch ( pColumn.lParam )
		{
		case COL_TITLE:
			bLeftMargin = rcRow.left == rcCell.left;
			crLeftMargin = ( bLeftMargin ? crNatural : bSelectmark ? -1 : crBack );

			if ( bLeftMargin || ! bSelectmark )
				dc.FillSolidRect( rcCell.left, rcCell.top, 24, rcCell.Height(), crLeftMargin );
			rcCell.left += 24;
			if ( bLeftMargin || ! bSelectmark && Settings.Skin.RowSize > 16 )
				dc.FillSolidRect( rcCell.left, rcCell.top + 16, 16, rcCell.Height() - 16, crLeftMargin );

			{
				CString strExt = PathFindExtension( pUploadData->m_sPath );
				if ( pUploadData->m_bTorrent || strExt.Compare( L".partial" ) == 0 )
					strExt = PathFindExtension( pUploadData->m_sName );

				if ( pUploadData->m_bTorrent && ( strExt.IsEmpty() || ! IsValidExtension( strExt ) ) )
					CoolInterface.Draw( &dc, IDI_TORRENT, 16, rcCell.left, rcCell.top, crLeftMargin, bSelected );
				else
					ShellIcons.Draw( &dc, ShellIcons.Get( strExt, 16 ), 16, rcCell.left, rcCell.top, crLeftMargin, bSelected );
			}

			rcCell.left += 16;
			if ( bLeftMargin || ! bSelectmark )
				dc.FillSolidRect( rcCell.left, rcCell.top, 1, rcCell.Height(), crLeftMargin );
			rcCell.left++;
			strText = pUploadData->m_sName;
			break;

		case COL_SIZE:
			strText = Settings.SmartVolume( pUploadData->m_nSize );
			break;

		case COL_PROGRESS:
			rcCell.DeflateRect( 1, 2 );
			dc.Draw3dRect( &rcCell, crBorder, crBorder );
			rcCell.DeflateRect( 1, 1 );
			CFragmentBar::DrawUpload( &dc, &rcCell, pUploadData, crNatural );
			break;

		case COL_TRANSFER:
			if ( pUploadData->m_nUploaded != NULL )
				strText = Settings.SmartVolume( pUploadData->m_nUploaded );
			break;

		case COL_SPEED:
			if ( pUploadData->m_bTransferNull )
			{
				LoadString( strText, IDS_STATUS_COMPLETED );
			}
			else if ( pUploadData->m_bTorrent )
			{
				if ( ! pUploadData->m_sState.IsEmpty() )
					strText = pUploadData->m_sState;	// IDS_STATUS_UNINTERESTED IDS_STATUS_CHOKED
				else if ( pUploadData->m_nSpeed )
					strText = Settings.SmartSpeed( pUploadData->m_nSpeed );
			}
			else if ( pUploadData->m_nSpeed )
			{
				strText = Settings.SmartSpeed( pUploadData->m_nSpeed );
			}
			else
			{
				LoadString( strText, IDS_STATUS_NEXT );
			}
			break;

		case COL_RATING:
			strText.Format( L"%u", pUploadData->m_nUserRating );
			break;

		case COL_USER:
		//	if ( pUploadData->m_bTransferNull )
		//		strText.Empty();
			if ( pUploadData->m_sRemoteNick.IsEmpty() )
				strText = pUploadData->m_sAddress;
			else
				strText = pUploadData->m_sRemoteNick + L" (" + pUploadData->m_sAddress + L")";
			break;

		case COL_CLIENT:
		//	if ( ! pUploadData->m_bTransferNull )
				strText = pUploadData->m_sUserAgent;
			break;

		case COL_PROTOCOL:
			strText = UploadProtocolName( static_cast<int>( pUploadData->m_nProtocol ) );
			if ( pUploadData->m_nProtocol == 0 )
				strText = L"Unknown";
			break;

		case COL_STATE:
			switch ( pUploadData->m_nState )
			{
			case upsNull: strText = L"Completed"; break;
			case upsReady: strText = L"Ready"; break;
			case upsConnecting: strText = L"Connecting"; break;
			case upsRequest: strText = L"Request"; break;
			case upsHeaders: strText = L"Headers"; break;
			case upsQueued: strText = L"Queued"; break;
			case upsUploading: strText = L"Uploading"; break;
			case upsResponse: strText = L"Response"; break;
			case upsBrowse: strText = L"Browse"; break;
			case upsTigerTree: strText = L"TigerTree"; break;
			case upsMetadata: strText = L"Metadata"; break;
			case upsPreview: strText = L"Preview"; break;
			case upsPreQueue: strText = L"PreQueue"; break;
			default: strText = L"Unknown"; break;
			}
			break;

		case COL_ADDRESS:
			strText = pUploadData->m_sAddress.IsEmpty() ? L"Unknown" : pUploadData->m_sAddress;
			break;

		case COL_PORT:
			if ( pUploadData->m_nPort == 0 )
				strText = L"Unknown";
			else
				strText.Format( L"%u", pUploadData->m_nPort );
			break;

		case COL_POSITION:
			if ( pUploadData->m_nQueuePosition > 0 )
				strText.Format( L"%i", pUploadData->m_nQueuePosition );
			else if ( pUploadData->m_nQueuePosition < 0 )
				strText = L"Unknown";
			else
				strText = L"n/a";
			break;

		case COL_AVERAGE:
			strText = Settings.SmartSpeed( pUploadData->m_nAverageSpeed );
			break;

		case COL_MAXSPEED:
			strText = Settings.SmartSpeed( pUploadData->m_nMaxSpeed );
			break;

		case COL_REQUESTS:
			strText.Format( L"%u", pUploadData->m_nRequests );
			break;

		case COL_PRIORITY:
			strText = pUploadData->m_bPriority ? L"Yes" : L"No";
			break;

		case COL_CONNECTED:
		case COL_DURATION:
		case COL_ACTIVITY:
			{
				char szDuration[ 32 ] = {};
				if ( pColumn.lParam == COL_CONNECTED )
					UploadFormatDuration( pUploadData->m_nConnectedSeconds, pUploadData->m_bConnectedKnown != FALSE, pUploadData->m_bConnectedApplicable != FALSE, szDuration, sizeof( szDuration ) );
				else if ( pColumn.lParam == COL_DURATION )
					UploadFormatDuration( pUploadData->m_nUploadSeconds, pUploadData->m_bUploadKnown != FALSE, true, szDuration, sizeof( szDuration ) );
				else
					UploadFormatDuration( pUploadData->m_nActivitySeconds, pUploadData->m_bActivityKnown != FALSE, true, szDuration, sizeof( szDuration ) );
				strText = szDuration;
			}
			break;

		case COL_CLIENTID:
			if ( ! UploadColumnAppliesToProtocol( UploadColClientId, static_cast<int>( pUploadData->m_nProtocol ) ) )
				strText = L"n/a";
			else if ( pUploadData->m_nClientIdKind == 3 )
				strText.Format( L"LowID %u", pUploadData->m_nClientID );
			else if ( pUploadData->m_nClientIdKind == 2 )
				strText.Format( L"HighID %u", pUploadData->m_nClientID );
			else
				strText = L"Unknown";
			break;

		case COL_CRYPT:
			if ( ! UploadColumnAppliesToProtocol( UploadColCrypt, static_cast<int>( pUploadData->m_nProtocol ) ) )
				strText = L"n/a";
			else if ( pUploadData->m_nCrypt == 3 )
				strText = L"On";
			else if ( pUploadData->m_nCrypt == 2 )
				strText = L"Off";
			else
				strText = L"Unknown";
			break;

		case COL_SECUREIDENT:
			if ( ! UploadColumnAppliesToProtocol( UploadColSecureIdent, static_cast<int>( pUploadData->m_nProtocol ) ) )
				strText = L"n/a";
			else
				strText = L"Not available";
			break;

		case COL_COUNTRY:
			int nFlagImage = Flags.GetFlagIndex( pUploadData->m_sCountry );

			if ( ! bSelectmark )
				dc.FillSolidRect( rcCell.left, rcCell.top, Flags.Width + 4, rcCell.Height(), crBack );
			rcCell.left += 2;
			if ( nFlagImage >= 0 )
				Flags.Draw( nFlagImage, dc.GetSafeHdc(), rcCell.left, rcCell.top,
					bSelectmark ? CLR_NONE : crBack, CLR_DEFAULT, bSelected ? ILD_SELECTED : ILD_NORMAL );
			rcCell.left += Flags.Width;

			strText = pUploadData->m_sCountry;
			break;
		}

		if ( strText.IsEmpty() )	// pColumn.lParam == COL_PROGRESS
			continue;

		if ( dc.GetTextExtent( strText ).cx > rcCell.Width() - 8 )
		{
			while ( dc.GetTextExtent( strText + L'\x2026' ).cx > ( rcCell.Width() - 8 ) && ! strText.IsEmpty() )
			{
				strText.Truncate( strText.GetLength() - 1 );
			}

			if ( ! strText.IsEmpty() )
				strText += L'\x2026';
		}

		nTextLeft  = min( nTextLeft,  (int)rcCell.left );
		nTextRight = max( nTextRight, (int)rcCell.right );

		int nPos = 0;

		switch ( pColumn.fmt & LVCFMT_JUSTIFYMASK )
		{
		case LVCFMT_CENTER:
			nPos = ( ( rcCell.left + rcCell.right ) / 2 ) - ( dc.GetTextExtent( strText ).cx / 2 );
			break;
		case LVCFMT_RIGHT:
			nPos = ( rcCell.right - 4 - dc.GetTextExtent( strText ).cx );
			break;
		default:
			nPos = ( rcCell.left + 4 );
			break;
		}

		dc.SetBkColor( bSelectmark ? CLR_NONE : crBack );
		dc.ExtTextOut( nPos, rcCell.top + 2,
			ETO_CLIPPED|( bSelectmark ? 0 : ETO_OPAQUE ),
			&rcCell, strText, NULL );
	}

	// Non-column whitespace area (redundant)
	//if ( nTextRight < rcRow.right && ! bSelectmark )
	//	dc.FillSolidRect( nTextRight, rcRow.top, rcRow.right, rcRow.bottom, crBack );

	if ( bFocus )
	{
		CRect rcFocus( nTextLeft, rcRow.top, max( (int)rcRow.right, nTextRight ), rcRow.bottom );
		dc.Draw3dRect( &rcFocus, Colors.m_crHiBorder, Colors.m_crHiBorder );

		if ( Settings.Skin.RoundedSelect )
		{
			dc.SetPixel( rcFocus.left, rcFocus.top, crNatural );
			dc.SetPixel( rcFocus.left, rcFocus.bottom - 1, crNatural );
			dc.SetPixel( rcRow.right - 1, rcRow.top, crNatural );
			dc.SetPixel( rcRow.right - 1, rcRow.bottom - 1, crNatural );
		}

		if ( Colors.m_crHiBorderIn )
		{
			rcFocus.DeflateRect( 1, 1 );
			dc.Draw3dRect( &rcFocus, Colors.m_crHiBorderIn, Colors.m_crHiBorderIn );
		}
	}
}

void CUploadsCtrl::OnSkinChange()
{
	m_wndHeader.SetFont( &CoolInterface.m_fntNormal );

	CoolInterface.LoadIconsTo( m_gdiProtocols, protocolIDs );

	// Update Dropshadow
	m_wndTip.DestroyWindow();
	m_wndTip.Create( this, &Settings.Interface.TipUploads );
}

//////////////////////////////////////////////////////////////////////////////
// CUploadsCtrl interaction message handlers

void CUploadsCtrl::OnVScroll(UINT nSBCode, UINT nPos, CScrollBar* /*pScrollBar*/)
{
	SCROLLINFO pInfo = {};
	pInfo.cbSize	= sizeof( pInfo );
	pInfo.fMask		= SIF_ALL & ~SIF_TRACKPOS;

	GetScrollInfo( SB_VERT, &pInfo );
	int nDelta = pInfo.nPos;

	switch ( nSBCode )
	{
	case SB_BOTTOM:
		pInfo.nPos = pInfo.nMax - pInfo.nPage;
		break;
	case SB_LINEDOWN:
		pInfo.nPos ++;
		break;
	case SB_LINEUP:
		pInfo.nPos --;
		break;
	case SB_PAGEDOWN:
		pInfo.nPos += pInfo.nPage;
		break;
	case SB_PAGEUP:
		pInfo.nPos -= pInfo.nPage;
		break;
	case SB_THUMBPOSITION:
	case SB_THUMBTRACK:
		pInfo.nPos = nPos;
		break;
	case SB_TOP:
		pInfo.nPos = 0;
		break;
	}

	pInfo.nPos = max( 0, min( pInfo.nPos, pInfo.nMax - (int)pInfo.nPage + 1 ) );
	if ( pInfo.nPos == nDelta ) return;

	SetScrollInfo( SB_VERT, &pInfo, TRUE );
	Invalidate();
}

void CUploadsCtrl::OnHScroll(UINT nSBCode, UINT nPos, CScrollBar* /*pScrollBar*/)
{
	SCROLLINFO pInfo = {};
	pInfo.cbSize	= sizeof( pInfo );
	pInfo.fMask		= SIF_ALL & ~SIF_TRACKPOS;

	GetScrollInfo( SB_HORZ, &pInfo );
	int nDelta = pInfo.nPos;

	switch ( nSBCode )
	{
	case SB_BOTTOM:
		pInfo.nPos = pInfo.nMax - pInfo.nPage;
		break;
	case SB_LINEDOWN:
		pInfo.nPos ++;
		break;
	case SB_LINEUP:
		pInfo.nPos --;
		break;
	case SB_PAGEDOWN:
		pInfo.nPos += pInfo.nPage;
		break;
	case SB_PAGEUP:
		pInfo.nPos -= pInfo.nPage;
		break;
	case SB_THUMBPOSITION:
	case SB_THUMBTRACK:
		pInfo.nPos = nPos;
		break;
	case SB_TOP:
		pInfo.nPos = 0;
		break;
	}

	pInfo.nPos = max( 0, min( pInfo.nPos, pInfo.nMax - (int)pInfo.nPage + 1 ) );
	if ( pInfo.nPos == nDelta ) return;

	SetScrollInfo( SB_HORZ, &pInfo, TRUE );

	CRect rcClient;
	GetClientRect( &rcClient );

	m_wndHeader.SetWindowPos( NULL, -pInfo.nPos, 0,
		rcClient.right + pInfo.nPos, HEADER_HEIGHT, SWP_NOZORDER );

	RedrawWindow( NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW );
}

BOOL CUploadsCtrl::OnMouseWheel(UINT /*nFlags*/, short zDelta, CPoint /*pt*/)
{
	OnVScroll( SB_THUMBPOSITION, GetScrollPos( SB_VERT ) - zDelta / WHEEL_DELTA * theApp.m_nMouseWheel );
	return TRUE;
}

void CUploadsCtrl::OnKeyDown(UINT nChar, UINT nRepCnt, UINT nFlags)
{
	m_wndTip.Hide();

	CSingleLock pLock( &Transfers.m_pSection, FALSE );	// Only where needed

	switch ( nChar )
	{
	case VK_HOME:
		SelectTo( 0 );
		return;
	case VK_END:
		{
			int nMin, nMax;
			GetScrollRange( SB_VERT, &nMin, &nMax );
			if ( nMax > 0 )
				SelectTo( nMax - 1 );
		}
		return;
	case VK_UP:
		SelectTo( m_nFocus - 1 );
		return;
	case VK_DOWN:
		SelectTo( m_nFocus + 1 );
		return;
	case VK_PRIOR:
		{
			CRect rcClient;
			GetClientRect( &rcClient );
			int nMax = ( rcClient.Height() / Settings.Skin.RowSize ) - 1;
			if ( nMax < 1 ) nMax = 1;
			SelectTo( m_nFocus - nMax );
		}
		return;
	case VK_NEXT:
		{
			CRect rcClient;
			GetClientRect( &rcClient );
			int nMax = ( rcClient.Height() / Settings.Skin.RowSize ) - 1;
			if ( nMax < 1 ) nMax = 1;
			SelectTo( m_nFocus + nMax );
		}
		return;
	case VK_LEFT:
	case '-':
		if ( SafeLock( pLock ) )
		{
			CUploadFile* pFile;
			CUploadQueue* pQueue;
			if ( GetAt( m_nFocus, &pQueue, &pFile ) )
			{
				if ( pFile != NULL && pFile->GetActive() != NULL )
					pQueue = pFile->GetActive()->m_pQueue;
				if ( pQueue != NULL && pQueue->m_bExpanded == TRUE )
				{
					pQueue->m_bExpanded = FALSE;
					pLock.Unlock();
					Update();
				}
			}
		}
		return;
	case VK_RIGHT:
	case '+':
		if ( SafeLock( pLock ) )
		{
			CUploadQueue* pQueue;
			if ( GetAt( m_nFocus, &pQueue, NULL ) )
			{
				if ( pQueue != NULL && pQueue->m_bExpanded == FALSE )
				{
					pQueue->m_bExpanded = TRUE;
					pLock.Unlock();
					Update();
				}
			}
		}
		return;
	}

	CWnd::OnKeyDown( nChar, nRepCnt, nFlags );
}

void CUploadsCtrl::OnLButtonDown(UINT nFlags, CPoint point)
{
	CUploadFile* pFile;
	CUploadQueue* pQueue;
	CRect rcItem;
	int nIndex;

	SetFocus();
	m_wndTip.Hide();

	CSingleLock pLock( &Transfers.m_pSection );
	if ( ! SafeLock( pLock ) ) return;

	if ( HitTest( point, &pQueue, &pFile, &nIndex, &rcItem ) )
	{
		int nTitleStarts = GetExpandableColumnX();
		if ( point.x > nTitleStarts && point.x <= nTitleStarts + rcItem.left + 16 )
		{
			if ( pQueue != NULL )
			{
				pQueue->m_bExpanded = ! pQueue->m_bExpanded;

				if ( ! pQueue->m_bExpanded )
				{
					for ( POSITION posActive = pQueue->GetActiveIterator(); posActive; )
					{
						CUploadTransfer* pTransfer = pQueue->GetNextActive( posActive );
						if ( pTransfer->m_pBaseFile != NULL )
							pTransfer->m_pBaseFile->m_bSelected = FALSE;
					}

					for ( DWORD nPos = 0; nPos < pQueue->GetQueuedCount(); nPos++ )
					{
						CUploadTransfer* pTransfer = (CUploadTransfer*)pQueue->GetQueuedAt( nPos );
						if ( pTransfer->m_pBaseFile != NULL )
							pTransfer->m_pBaseFile->m_bSelected = FALSE;
					}
				}

			//	UpdateUploadsData( TRUE );	// Obsolete

				pLock.Unlock();
				Update();
			}
		}
		else
		{
			if ( pFile != NULL && pFile->m_bSelected )
			{
				if ( ( nFlags & ( MK_SHIFT | MK_CONTROL | MK_RBUTTON ) ) == 0 )
					m_pDeselect = pFile;
			}
			else if ( nFlags & MK_RBUTTON )
			{
				DeselectAll();
			}

			SelectTo( nIndex );
		}
	}
	else if ( ( nFlags & ( MK_SHIFT | MK_CONTROL ) ) == 0 )
	{
		pLock.Unlock();
		DeselectAll();
		Update();
	}
}

void CUploadsCtrl::OnRButtonDown(UINT nFlags, CPoint point)
{
	//m_wndTip.Hide();
	OnLButtonDown( nFlags, point );
	CWnd::OnRButtonDown( nFlags, point );
}

void CUploadsCtrl::OnLButtonDblClk(UINT nFlags, CPoint point)
{
	int nTitleStarts = GetExpandableColumnX();
	if ( point.x <= nTitleStarts + 16 && point.x > nTitleStarts )
		return OnLButtonDown( nFlags, point );	// Toggle

	CUploadFile* pFile;
	CUploadQueue* pQueue;
	CRect rcItem;

	SetFocus();

	CSingleLock pLock( &Transfers.m_pSection );
	if ( SafeLock( pLock ) )
	{
		if ( HitTest( point, &pQueue, &pFile, NULL, &rcItem ) )
		{
			if ( pQueue != NULL )
			{
				GetOwner()->PostMessage( WM_TIMER, 5 );
				GetOwner()->PostMessage( WM_COMMAND, ID_UPLOADS_SETTINGS );
			}
			else if ( pFile != NULL )
			{
				GetOwner()->PostMessage( WM_TIMER, 5 );
				GetOwner()->PostMessage( WM_COMMAND, ID_UPLOADS_LAUNCH );
			}
		}

		pLock.Unlock();
	}

	CWnd::OnLButtonDblClk( nFlags, point );
}

void CUploadsCtrl::OnLButtonUp(UINT nFlags, CPoint point)
{
	if ( m_pDeselect )
	{
		DeselectAll( m_pDeselect );
		m_pDeselect = NULL;
	}

	CWnd::OnLButtonUp( nFlags, point );
}

void CUploadsCtrl::OnRButtonUp(UINT nFlags, CPoint point)
{
	if ( m_pDeselect )
	{
		DeselectAll( m_pDeselect );
		m_pDeselect = NULL;
	}

	CWnd::OnRButtonUp( nFlags, point );
}

void CUploadsCtrl::OnMouseMove(UINT nFlags, CPoint point)
{
	CWnd::OnMouseMove( nFlags, point );

	const int nIndex = int( point.y / Settings.Skin.RowSize );

	if ( ( nFlags & ( MK_LBUTTON|MK_RBUTTON ) ) != 0 )
	{
		m_wndTip.Hide();
		m_nHover = nIndex;
		return;
	}

	if ( nIndex == m_nHover )
	{
		if ( point.x < 22 && point.x > 10 )
			RedrawWindow( CRect( 1, ( nIndex * Settings.Skin.RowSize ) + 1, 16, ( nIndex * Settings.Skin.RowSize ) + ( Settings.Skin.RowSize - 1 ) ) );
		return;
	}

	// Expandable Tick Hoverstates
	if ( point.x < 18 )
	{
		CRect rcUpdate( 1, ( nIndex * Settings.Skin.RowSize ) + 1, 15, ( nIndex * Settings.Skin.RowSize ) + ( Settings.Skin.RowSize - 1 ) );
		if ( m_nHover > nIndex )
			rcUpdate.bottom = ( m_nHover * Settings.Skin.RowSize ) + ( Settings.Skin.RowSize - 1 );
		else if ( m_nHover >= 0 )
			rcUpdate.top = ( m_nHover * Settings.Skin.RowSize ) + 1;

		m_nHover = nIndex;
		RedrawWindow( rcUpdate );

		m_wndTip.Hide();
		return;
	}

	CSingleLock pLock( &Transfers.m_pSection );
	if ( pLock.Lock( 50 ) )
	{
		m_nHover = nIndex;
		CUploadFile* pFile;
		if ( HitTest( nIndex, NULL, &pFile ) )
		{
			if ( pFile != NULL )
			{
				m_wndTip.Show( pFile );
				return;
			}
		}
	//	m_wndTip.Hide();
	}
}

void CUploadsCtrl::OnSetFocus(CWnd* pOldWnd)
{
	CWnd::OnSetFocus( pOldWnd );
	Invalidate();
}

void CUploadsCtrl::OnKillFocus(CWnd* pNewWnd)
{
	CWnd::OnKillFocus( pNewWnd );
	Invalidate();
}

void CUploadsCtrl::OnChangeHeader(NMHDR* /*pNotifyStruct*/, LRESULT* /*pResult*/)
{
	Update();
}

int CUploadsCtrl::GetExpandableColumnX() const
{
	int nTitleStarts = 0;

	HDITEM pColumn = {};
	pColumn.mask = HDI_LPARAM | HDI_WIDTH;

	for ( int nColumn = 0; m_wndHeader.GetItem( m_wndHeader.OrderToIndex( nColumn ), &pColumn ); nColumn++ )
	{
		if ( pColumn.lParam == COL_TITLE )
			break;

		nTitleStarts += pColumn.cxy;
	}

	return nTitleStarts;
}

UINT CUploadsCtrl::OnGetDlgCode()
{
	return DLGC_WANTALLKEYS;
}
