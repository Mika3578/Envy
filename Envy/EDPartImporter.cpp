//
// EDPartImporter.cpp
//
// This file is part of Envy (getenvy.com) © 2016-2018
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
#include "EDPartImporter.h"
#include "EDPartFilename.h"
#include "EDPartPath.h"
#include "EDPartMetPolicy.h"
#include "EDPartMergePolicy.h"
#include "EDPacket.h"
#include "Transfers.h"
#include "Download.h"
#include "Downloads.h"
#include "DownloadGroups.h"
#include "DownloadTask.h"
#include "FragmentedFile.h"
#include "CtrlText.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif // Debug


namespace
{

// Strip a Win32 \\?\ / \\?\UNC\ prefix so folder and file paths compare equally.
CString EDPartStripExtendedPrefix(const CString& strPath)
{
	if (strPath.GetLength() >= 4 && strPath.Left(4) == L"\\\\?\\")
	{
		if (strPath.GetLength() >= 8 && strPath.Mid(4, 4).CompareNoCase(L"UNC\\") == 0)
			return L"\\\\" + strPath.Mid(8);
		return strPath.Mid(4);
	}
	return strPath;
}

BOOL EDPartNormalizeExistingPath(LPCTSTR pszPath, BOOL bDirectory, CString& strOut)
{
	TCHAR szFull[MAX_PATH];
	const DWORD nFull = GetFullPathName(pszPath, MAX_PATH, szFull, NULL);
	if (nFull == 0 || nFull >= MAX_PATH)
		return FALSE;

	HANDLE h = CreateFile(szFull, FILE_READ_ATTRIBUTES,
	                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
	                      NULL, OPEN_EXISTING,
	                      bDirectory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL,
	                      NULL);
	if (h == INVALID_HANDLE_VALUE)
	{
		strOut = szFull;
		return TRUE;
	}

	TCHAR szFinal[32768];
	const DWORD nGot = GetFinalPathNameByHandle(h, szFinal, 32768, FILE_NAME_NORMALIZED);
	CloseHandle(h);
	if (nGot == 0 || nGot >= 32768)
	{
		strOut = szFull;
		return TRUE;
	}

	strOut = EDPartStripExtendedPrefix(CString(szFinal, static_cast<int>(nGot)));
	return !strOut.IsEmpty();
}

// Lexical pre-open check: GetFullPathName for folder and file alike. Do not mix
// that with GetFinalPathNameByHandle here - a junctioned/subst import folder
// would expand while the still-unopened .part path would not, causing false
// rejects. Reparse escape is enforced after open in EDPartFinalPathUnderFolder.
BOOL EDPartResolvedPathUnderFolder(LPCTSTR pszFolder, CString& strPath)
{
	TCHAR szFolderFull[MAX_PATH];
	TCHAR szPathFull[MAX_PATH];

	const DWORD nFolder = GetFullPathName(pszFolder, MAX_PATH, szFolderFull, NULL);
	if (nFolder == 0 || nFolder >= MAX_PATH)
		return FALSE;

	const DWORD nPath = GetFullPathName(strPath, MAX_PATH, szPathFull, NULL);
	if (nPath == 0 || nPath >= MAX_PATH)
		return FALSE;

	if (!EDPartPathIsUnderFolder(szFolderFull, _tcslen(szFolderFull),
	                             szPathFull, _tcslen(szPathFull)))
		return FALSE;

	strPath = szPathFull;
	return TRUE;
}

// After open, use the kernel final path so reparse points cannot escape the folder.
// On success strFinalOut is the resolved path to read, so the worker never reopens
// the lexical path that was checked before open.
BOOL EDPartFinalPathUnderFolder(HANDLE hFile, LPCTSTR pszFolder, CString& strFinalOut)
{
	if (hFile == INVALID_HANDLE_VALUE || hFile == NULL)
		return FALSE;

	CString strFolderFull;
	if (!EDPartNormalizeExistingPath(pszFolder, TRUE, strFolderFull))
		return FALSE;

	TCHAR szFinal[32768];
	const DWORD nGot = GetFinalPathNameByHandle(hFile, szFinal, 32768, FILE_NAME_NORMALIZED);
	if (nGot == 0 || nGot >= 32768)
		return FALSE; // Fail closed: the lexical check alone does not rule out a reparse target.

	const CString strFinal = EDPartStripExtendedPrefix(CString(szFinal, static_cast<int>(nGot)));
	if (!EDPartPathIsUnderFolder(strFolderFull, static_cast<size_t>(strFolderFull.GetLength()),
	                             strFinal, static_cast<size_t>(strFinal.GetLength())))
		return FALSE;

	strFinalOut = strFinal;
	return TRUE;
}

} // namespace


/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter construction

CEDPartImporter::CEDPartImporter()
	: m_pTextCtrl ( NULL )
{
}

CEDPartImporter::~CEDPartImporter()
{
}

/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter operations

void CEDPartImporter::AddFolder(LPCTSTR pszFolder)
{
	m_pFolders.AddTail( pszFolder );
}

void CEDPartImporter::Start(CEdit* pCtrl)
{
	ASSERT( pCtrl != NULL );

	if ( IsThreadAlive() )
		return;

	m_pTextCtrl = pCtrl;

	BeginThread( "ED Part Importer" );
}

void CEDPartImporter::Stop()
{
	m_pTextCtrl = NULL;

	CloseThread();
}

/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter run

void CEDPartImporter::OnRun()
{
	Message( IDS_ED2K_EPI_START );
	m_nCount = 0;

	CreateDirectory( Settings.Downloads.IncompletePath );

	for ( POSITION pos = m_pFolders.GetHeadPosition(); pos && IsThreadEnabled(); )
	{
		ImportFolder( m_pFolders.GetNext( pos ) );
	}

	Message( IDS_ED2K_EPI_FINISHED, m_nCount );

	if ( m_nCount )
		Downloads.Save();
}

/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter import a folder

void CEDPartImporter::ImportFolder(LPCTSTR pszPath)
{
	WIN32_FIND_DATA pFind;
	CString strPath;
	HANDLE hSearch;

	Message( IDS_ED2K_EPI_FOLDER, pszPath );

	strPath.Format( L"%s\\*.part.met", pszPath );
	hSearch = FindFirstFile( strPath, &pFind );
	if ( hSearch == INVALID_HANDLE_VALUE ) return;

	do
	{
		if ( ! IsThreadEnabled() )
			break;

		if ( pFind.cFileName[0] == '.' ||
		   ( pFind.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ) )
			continue;

		strPath = pFind.cFileName;
		int nPos = strPath.Find( L".part.met" );
		if ( nPos < 1 ) continue;
		strPath = strPath.Left( nPos );

		if ( ImportFile( pszPath, strPath ) )
			m_nCount++;
		else
			Message( IDS_ED2K_EPI_FILE_FAILED );
	}
	while ( FindNextFile( hSearch, &pFind ) );

	FindClose( hSearch );
}

/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter import file

BOOL CEDPartImporter::ImportFile(LPCTSTR pszPath, LPCTSTR pszFile)
{
	Message( IDS_ED2K_EPI_FILE_START, pszFile );

	CString strPath;
	strPath.Format( L"%s\\%s.part.met", pszPath, pszFile );

	CFile pFile;
	if ( ! pFile.Open( strPath, CFile::modeRead ) )
	{
		Message( IDS_ED2K_EPI_CANT_OPEN_PART, (LPCTSTR)strPath );
		return FALSE;
	}

	BYTE nMagic;
	if ( pFile.Read( &nMagic, 1 ) != 1 )
		return FALSE;

	if ( nMagic != 0xE0 )
		return FALSE;

	LONG nDate;
	if ( pFile.Read( &nDate, 4 ) != 4 )
		return FALSE;

	Hashes::Ed2kHash oED2K;
	if ( pFile.Read( &*oED2K.begin(), oED2K.byteCount ) != oED2K.byteCount )
		return FALSE;
	oED2K.validate();

	WORD nParts;
	if ( pFile.Read( &nParts, 2 ) != 2 )
		return FALSE;

	// Do not reject on FindByED2K here: Phase 4 merges complementary bytes into
	// an existing compatible download under the create/merge lock below.

	UINT nHashsetBytes = 0;
	if (!EDPartHashsetByteLengthOk(nParts, &nHashsetBytes))
		return FALSE;

	auto_array<BYTE> pHashsetRaw;
	if (nHashsetBytes > 0)
	{
		pHashsetRaw.reset(new BYTE[nHashsetBytes]);
		if (pFile.Read(pHashsetRaw.get(), nHashsetBytes) != nHashsetBytes)
			return FALSE;
	}

	DWORD nCount;
	if (pFile.Read(&nCount, 4) != 4)
		return FALSE;
	if ( nCount > 2048 )
		return FALSE;

	CMap<int, int, QWORD, QWORD> pGapStart, pGapStop;
	CMap<int, int, bool, bool> pGapSeen;
	CArray<int> pGapIndex;
	BOOL bPaused = FALSE;
	CString strName, strPartName;
	QWORD nSize = 0;

	while ( nCount-- )
	{
		if ( ! IsThreadEnabled() )
			return FALSE;

		CEDTag pTag;
		if ( ! pTag.Read( &pFile ) )
			return FALSE;

		if ( pTag.Check( ED2K_FT_FILENAME, ED2K_TAG_STRING ) )
		{
			// The filename tag is untrusted metadata; drop BOM artifacts and
			// path characters before the value becomes the display name.
			strName = EDPartSanitizeFilename(pTag.m_sValue.GetString(),
			                                 static_cast<size_t>(pTag.m_sValue.GetLength()))
			              .c_str();
		}
		else if ( pTag.Check( ED2K_FT_PARTFILENAME, ED2K_TAG_STRING ) )
		{
			strPartName = pTag.m_sValue;
		}
		else if ( pTag.Check( ED2K_FT_FILESIZE, ED2K_TAG_INT ) )
		{
			nSize = pTag.m_nValue;
		}
		else if ( pTag.Check( ED2K_FT_STATUS, ED2K_TAG_INT ) )
		{
			bPaused = pTag.m_nValue != 0;
		}
		else if ( pTag.m_nType == ED2K_TAG_INT && pTag.m_sKey.GetLength() > 1 )
		{
			if ( pTag.m_sKey.GetAt( 0 ) == 0x09 )		// Start of gap
			{
				int nPart = 0;
				_stscanf((LPCTSTR)pTag.m_sKey + 1, L"%i", &nPart);
				bool bSeen = false;
				if (pGapSeen.Lookup(nPart, bSeen) && bSeen)
					return FALSE; // Duplicate gap index
				pGapSeen.SetAt(nPart, true);
				pGapStart.SetAt(nPart, pTag.m_nValue);
				pGapIndex.Add(nPart);
			}
			else if ( pTag.m_sKey.GetAt( 0 ) == 0x0A )	// End of gap
			{
				int nPart = 0;
				_stscanf((LPCTSTR)pTag.m_sKey + 1, L"%i", &nPart);
				QWORD nExisting = 0;
				if (pGapStop.Lookup(nPart, nExisting))
					return FALSE; // Duplicate gap-stop for the same index
				pGapStop.SetAt(nPart, pTag.m_nValue);
			}
		}
	}

	pFile.Close();

	if (strName.IsEmpty() || nSize == SIZE_UNKNOWN || nSize == 0 || pGapStart.IsEmpty())
		return FALSE;

	// Every gap-end tag needs a matching gap-start, and the reverse.
	{
		std::vector<int> oStarts, oStops;
		for (POSITION pos = pGapStart.GetStartPosition(); pos != NULL;)
		{
			int nPart = 0;
			QWORD nValue = 0;
			pGapStart.GetNextAssoc(pos, nPart, nValue);
			oStarts.push_back(nPart);
		}
		for (POSITION pos = pGapStop.GetStartPosition(); pos != NULL;)
		{
			int nPart = 0;
			QWORD nValue = 0;
			pGapStop.GetNextAssoc(pos, nPart, nValue);
			oStops.push_back(nPart);
		}
		if (!EDPartGapIndicesPaired(oStarts.data(), oStarts.size(), oStops.data(), oStops.size()))
			return FALSE;
	}

	if (!EDPartHashsetCountMatchesSize(nSize, nParts))
		return FALSE;

	CED2K pED2K;
	if (nParts == 0)
	{
		pED2K.FromRoot(&oED2K[0]);
	}
	else
	{
		if (!pED2K.FromBytes(pHashsetRaw.get(), nHashsetBytes, nSize))
			return FALSE;

		Hashes::Ed2kHash pCheck;
		pED2K.GetRoot(&pCheck[0]);
		pCheck.validate();
		if (validAndUnequal(pCheck, oED2K))
			return FALSE;
	}

	if (!pED2K.IsAvailable())
		return FALSE;

	// Test gap list: reject out-of-range, unpaired, and overlapping gaps.
	Fragments::List oGaps(nSize);
	for (int nGap = 0; nGap < pGapIndex.GetSize(); nGap++)
	{
		if ( ! IsThreadEnabled() )
			return FALSE;

		int nPart = pGapIndex.GetAt( nGap );
		QWORD nStart, nStop;
		if (!pGapStart.Lookup(nPart, nStart))
			return FALSE;
		if (!pGapStop.Lookup(nPart, nStop))
			return FALSE;
		if (!EDPartGapRangeValid(nSize, nStart, nStop))
			return FALSE;

		const Fragments::Fragment oFragment(nStart, nStop);
		if (oGaps.overlapping_sum(oFragment) != 0)
			return FALSE; // Overlapping or contradictory gap ranges

		if (oGaps.insert(oFragment) == 0)
			return FALSE;
	}

	Message(IDS_ED2K_EPI_DETECTED, strName, Settings.SmartVolume(nSize));

	const std::wstring sSource = EDPartBuildSourcePath(
	    pszPath, static_cast<size_t>(_tcslen(pszPath)),
	    pszFile, static_cast<size_t>(_tcslen(pszFile)),
	    strPartName.IsEmpty() ? NULL : static_cast<LPCTSTR>(strPartName),
	    strPartName.IsEmpty() ? 0 : static_cast<size_t>(strPartName.GetLength()));
	if (sSource.empty())
		return FALSE;

	strPath = sSource.c_str();
	if (!EDPartResolvedPathUnderFolder(pszPath, strPath))
		return FALSE;

	CFile pData;
	if (!pData.Open(strPath, CFile::modeRead))
		return FALSE;

	CString strVerified;
	if (!EDPartFinalPathUnderFolder(pData.m_hFile, pszPath, strVerified))
	{
		pData.Close();
		return FALSE;
	}

	CFileStatus pStatus;
	if (!pData.GetStatus(pStatus))
	{
		pData.Close();
		return FALSE;
	}

	pData.Close();
	strPath = strVerified;

	struct tm ptmTemp = {};
	if ( nDate > mktime( pStatus.m_mtime.GetLocalTm( &ptmTemp ) ) )
	{
		Message( IDS_ED2K_EPI_FILE_OLD );
		return FALSE;
	}

	Message( IDS_ED2K_EPI_COPY_FINISHED );

	bool bQueuedMerge = false;
	bool bWasPausedBeforeImport = false;
	bool bCreatedNew = false;
	QWORD nReportRemaining = 0;

	CSingleLock oTransfersLock(&Transfers.m_pSection, TRUE);

	CDownload* pExisting = Downloads.FindByED2K(oED2K);
	const bool bFoundExisting = (pExisting != NULL);
	const bool bSizeCompatible =
	    bFoundExisting &&
	    EDPartImportSizeCompatible(pExisting->m_nSize, nSize);
	const bool bTargetAcceptsMerge =
	    bFoundExisting &&
	    EDPartImportTargetAcceptsMerge(pExisting->IsCompleted(),
	                                   pExisting->IsMoving(),
	                                   pExisting->IsTasking());
	const EDPartImportDisposition nDisposition =
	    EDPartDecideImport(bFoundExisting, bSizeCompatible, bTargetAcceptsMerge);

	if (nDisposition == EDPartImportDisposition::RejectSizeMismatch)
	{
		Message(IDS_ED2K_EPI_SIZE_MISMATCH);
		return FALSE;
	}

	if (nDisposition == EDPartImportDisposition::RejectUnavailable)
	{
		// Distinguish a transient busy task from a completed/moving download so
		// successive imports can retry after the current merge finishes.
		if (pExisting != NULL && pExisting->IsTasking() &&
		    !pExisting->IsCompleted() && !pExisting->IsMoving())
			Message(IDS_ED2K_EPI_MERGE_BUSY);
		else
			Message(IDS_ED2K_EPI_ALREADY);
		return FALSE;
	}

	if (nDisposition == EDPartImportDisposition::MergeExisting)
	{
		ASSERT(pExisting != NULL);

		// Install a usable hashset when the existing download still needs one.
		// Do not rewrite name, priority, sources, or group links. Temporarily
		// pause an *active* download so live transfers cannot fill the same
		// holes while the asynchronous MergeFile task snapshots empty ranges.
		// Record effective pause (user pause, PauseAll, or disk/file temp-pause)
		// so Resume only undoes a pause we introduced -- never clears PauseAll /
		// I/O halt state. Restore after the merge task ends, not after queueing.
		// A later Pause/PauseAll cancels the armed restore, including Pause()
		// no-ops on downloads that already use a real pause.
		const bool bWasPaused = pExisting->IsPaused();
		bWasPausedBeforeImport = bWasPaused;
		if (!bWasPaused)
			pExisting->Pause(FALSE);

		BYTE* pHashset = NULL;
		DWORD nHashset = 0;
		if (pExisting->NeedHashset())
		{
			if (!pED2K.ToBytes(&pHashset, &nHashset) ||
			    !pExisting->SetHashset(pHashset, nHashset))
			{
				if (pHashset)
					GlobalFree(pHashset);
				if (!bWasPaused)
					pExisting->Resume();
				return FALSE;
			}
			if (pHashset)
				GlobalFree(pHashset);
			pExisting->m_bED2KTrusted = true;
		}

		const BOOL bMergeValidation = !pExisting->NeedHashset();

		// Persist hashset / metadata changes before queueing the async merge.
		if (!pExisting->Save())
		{
			if (!bWasPaused)
				pExisting->Resume();
			return FALSE;
		}

		Message(IDS_ED2K_EPI_COPY_START, (LPCTSTR)strPath, (LPCTSTR)pExisting->m_sPath);

		// RunMergeFile intersects destination empty ranges with source-present
		// bytes (gaps erased). SubmitData failures fail the merge task unless
		// the destination hole was filled concurrently (see RunMergeFile).
		pExisting->ArmImportMergePauseRestore(bWasPausedBeforeImport, false);
		pExisting->SetLastMergeSucceeded(false);
		pExisting->MergeFile(strPath, bMergeValidation, &oGaps);
		bQueuedMerge = true;
	}
	else
	{
		// Create a new download only when no compatible target exists.
		if (!Downloads.IsSpaceAvailable(nSize, Downloads.dlPathIncomplete))
		{
			Message(IDS_ED2K_EPI_DISK_SPACE);
			return FALSE;
		}

		CDownload* pDownload = Downloads.Add();
		if (!pDownload) return FALSE;

		pDownload->m_sName = strName;
		pDownload->m_nSize = nSize;
		pDownload->m_oED2K = oED2K;
		pDownload->m_bED2KTrusted = true; // .part use trusted hashes
		pDownload->Pause();

		BYTE* pHashset = NULL;
		DWORD nHashset = 0;
		if (!pED2K.ToBytes(&pHashset, &nHashset) ||
		    !pDownload->SetHashset(pHashset, nHashset))
		{
			if (pHashset)
				GlobalFree(pHashset);
			pDownload->Remove();
			return FALSE;
		}
		GlobalFree(pHashset);

		// Validate merged bytes when a usable ED2K hashset is installed. Without a
		// complete part hashset, keep the legacy non-validating merge rather than
		// inventing a new format path (RunMergeFile would otherwise no-op).
		const BOOL bMergeValidation = !pDownload->NeedHashset();

		if (!pDownload->Save())
		{
			pDownload->Remove();
			return FALSE;
		}

		DownloadGroups.Link(pDownload);

		Message(IDS_ED2K_EPI_COPY_START, (LPCTSTR)strPath, (LPCTSTR)pDownload->m_sPath);

		bCreatedNew = true;
		bWasPausedBeforeImport = bPaused != FALSE;
		pDownload->ArmImportMergePauseRestore(bWasPausedBeforeImport, true);
		pDownload->SetLastMergeSucceeded(false);
		pDownload->MergeFile(strPath, bMergeValidation, &oGaps);
		bQueuedMerge = true;
	}

	// MergeFile is asynchronous; wait without holding Transfers.
	oTransfersLock.Unlock();

	if (bQueuedMerge)
	{
		// Keep the importer-owned pause until RunMergeFile finishes. Resume
		// immediately after queueing would restart live transfers against the
		// same holes the merge is writing. The armed restore lives on the
		// download so cancel can return without leaving that pause forever.
		bool bCancelled = false;
		bool bMergeSucceeded = false;
		for (;;)
		{
			CSingleLock oWaitLock(&Transfers.m_pSection, TRUE);
			CDownload* pWait = Downloads.FindByED2K(oED2K);
			const bool bMergeRunning =
			    pWait != NULL && pWait->GetTaskType() == dtaskMergeFile;

			if (!IsThreadEnabled())
			{
				// Leave the merge running. AbortTask after dropping Transfers
				// can race Remove(); Resume while RunMergeFile still writes
				// reopens the live-fill hole. If the merge already finished,
				// restore now; otherwise CDownload::OnRun restores later.
				if (!bMergeRunning && pWait != NULL)
					pWait->FinishImportMergePauseRestore();
				bCancelled = true;
				break;
			}

			if (!bMergeRunning)
			{
				if (pWait != NULL)
				{
					pWait->FinishImportMergePauseRestore();
					nReportRemaining = pWait->GetVolumeRemaining();
					// Read the download-owned merge result. A completing merge can
					// start Copy(), which resets CDownloadTask::HasSucceeded().
					// A completed download is also a successful import outcome.
					bMergeSucceeded = pWait->LastMergeSucceeded() || pWait->IsCompleted();
				}
				break;
			}

			oWaitLock.Unlock();
			Sleep(50);
		}

		if (bCancelled)
			return FALSE;

		if (!bMergeSucceeded)
			return FALSE;

		if (bCreatedNew)
			Message(IDS_ED2K_EPI_FILE_CREATED,
			        (LPCTSTR)Settings.SmartVolume(nReportRemaining));
		else
			Message(IDS_ED2K_EPI_MERGED,
			        (LPCTSTR)Settings.SmartVolume(nReportRemaining));
	}

	return TRUE;
}

/////////////////////////////////////////////////////////////////////////////
// CEDPartImporter message

void CEDPartImporter::Message(UINT nMessageID, ...)
{
	CEdit* pCtrl = m_pTextCtrl;
	if ( pCtrl == NULL ) return;

	const DWORD nBufferLength = 2048;
	auto_array< TCHAR > szBuffer( new TCHAR[ nBufferLength ] );
	ZeroMemory( szBuffer.get(), nBufferLength * sizeof( TCHAR ) );
	CString strFormat;
	va_list pArgs;

	LoadString( strFormat, nMessageID );
	va_start( pArgs, nMessageID );
	_vsntprintf_s( szBuffer.get(), nBufferLength, nBufferLength - 8, strFormat, pArgs );
	_tcscat( szBuffer.get(), L"\r\n" );
	va_end( pArgs );

	int nLen = pCtrl->GetWindowTextLength();
	pCtrl->SetSel( nLen, nLen );
	pCtrl->ReplaceSel( szBuffer.get() );
	nLen += static_cast< int >( _tcslen( szBuffer.get() ) );
	pCtrl->SetSel( nLen, nLen );
}
