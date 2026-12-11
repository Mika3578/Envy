//
// QueryHashTableMutate.h
//
// Production QRP/QHT RESET mutation helper shared by CQueryHashTable::ApplyReset
// and EnvyTests. Invalid sizes and allocation failures must leave the bound
// table fields and neighbour-group membership unchanged.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include "PacketLengthValidate.h"

#include <cstring>
#include <memory>

// Reference view of CQueryHashTable fields (or EnvyTests locals). Mutations
// write through to the real object so QueryHashMaster.Add sees a live bitmap.
struct QhtMutableTable
{
	BYTE*& pHash;
	DWORD& nHash;
	DWORD& nBits;
	DWORD& nInfinity;
	DWORD& nCount;
	bool& bLive;
	DWORD& nCookie;
	DWORD& nPatchBufferLength; // stands in for CBuffer::m_nLength (Clear)
	bool bGrouped;             // latch: (m_pGroup != NULL) at call start
	int& nGroupMembership;     // 1 while registered with QueryHashMaster
};

using QhtAllocFn = BYTE* (*)(size_t nBytes);
using QhtGroupFn = void (*)(void* pCtx);

inline BYTE* QhtDefaultAlloc(size_t nBytes)
{
	return new BYTE[nBytes];
}

// Validate size, allocate the replacement buffer first, then mutate.
// On reject or alloc failure: no field changes (including group membership).
// Group leave/enter callbacks run only after acceptance, around the resize,
// matching QueryHashMaster.Remove/Add ordering in CQueryHashTable::OnReset.
inline bool QhtApplyReset(QhtMutableTable& table, DWORD nHashSize, BYTE nInfinity,
                          QhtAllocFn pfnAlloc = nullptr, QhtGroupFn pfnLeaveGroup = nullptr,
                          QhtGroupFn pfnEnterGroup = nullptr, void* pGroupCtx = nullptr)
{
	DWORD nBits = 0;
	if (!QhtResetTableSizeBits(nHashSize, nBits))
		return false;

	std::unique_ptr<BYTE[]> pNewHash;
	const bool bResize = (!table.pHash || nHashSize != table.nHash);
	if (bResize)
	{
		QhtAllocFn pfn = pfnAlloc ? pfnAlloc : &QhtDefaultAlloc;
		BYTE* const pRaw = pfn((nHashSize + 31u) / 8u);
		if (!pRaw)
			return false;
		pNewHash.reset(pRaw);
	}

	if (table.bGrouped && table.nGroupMembership != 0)
	{
		if (pfnLeaveGroup)
			pfnLeaveGroup(pGroupCtx);
		table.nGroupMembership = 0;
	}

	if (bResize)
	{
		delete[] table.pHash;
		table.pHash = pNewHash.release();
		table.nHash = nHashSize;
		table.nBits = nBits;
	}

	table.nInfinity = nInfinity;
	std::memset(table.pHash, 0xFF, (table.nHash + 31u) / 8u);

	if (table.bGrouped)
	{
		if (pfnEnterGroup)
			pfnEnterGroup(pGroupCtx);
		table.nGroupMembership = 1;
	}

	table.bLive = false;
	table.nCookie = 1;
	table.nCount = 0;
	table.nPatchBufferLength = 0;
	return true;
}

// Minimal uncompressed 1-bit PATCH for invariant sequences. Matches the
// CQueryHashTable::OnPatch null-hash gate and 1-bit apply loop when there is
// no QHT group (bGroup == false).
inline bool QhtApplyUncompressedPatch1Bit(QhtMutableTable& table, const BYTE* pPatch,
                                          DWORD nPatchLength)
{
	if (!table.pHash)
		return false;

	const DWORD nExpected = QhtPatchExpectedBytes(table.nHash, 1);
	if (nExpected == 0 || nPatchLength != nExpected)
		return false;

	const BYTE* pData = pPatch;
	BYTE* pHash = table.pHash;

	for (DWORD nPosition = (table.nHash >> 3); nPosition; --nPosition, ++pHash, ++pData)
	{
		for (BYTE nMask = 1;; nMask <<= 1)
		{
			if (*pData & nMask)
			{
				if (*pHash & nMask)
				{
					++table.nCount;
					*pHash = static_cast<BYTE>(*pHash & static_cast<BYTE>(~nMask));
				}
				else
				{
					--table.nCount;
					*pHash = static_cast<BYTE>(*pHash | nMask);
				}
			}
			if (nMask == 0x80)
				break;
		}
	}

	table.bLive = true;
	table.nCookie = 2;
	table.nPatchBufferLength = 0;
	return true;
}
