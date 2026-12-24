//
// Ed2kAichHash.cpp
//
// File-backed AICH hashing for complete shared files.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "StdAfx.h"
#include "Ed2kAichHash.h"

#include <vector>

namespace
{
constexpr int kEd2kAichCacheLimit = 32;

struct AichCacheEntry
{
	CString path;
	std::uint64_t size;
	__time64_t written;
	Ed2kAichDigest master;
	std::vector<Ed2kAichDigest> leaves;
};

CCriticalSection g_aichCacheSection;
AichCacheEntry g_aichCache[kEd2kAichCacheLimit];
int g_aichCacheCount = 0;
int g_aichCacheNext = 0;

bool LookupCachedFile(const CString& path, std::uint64_t size, __time64_t written, Ed2kAichDigest& master,
                      std::vector<Ed2kAichDigest>* pLeaves)
{
	CSingleLock lock(&g_aichCacheSection, TRUE);
	for (int i = 0; i < g_aichCacheCount; ++i)
	{
		const AichCacheEntry& entry = g_aichCache[i];
		if (entry.size == size && entry.written == written && entry.path.CompareNoCase(path) == 0)
		{
			master = entry.master;
			if (pLeaves != nullptr)
				*pLeaves = entry.leaves;
			return !entry.leaves.empty();
		}
	}
	return false;
}

void StoreCachedFile(const CString& path, std::uint64_t size, __time64_t written, const Ed2kAichDigest& master,
                     const std::vector<Ed2kAichDigest>& leaves)
{
	CSingleLock lock(&g_aichCacheSection, TRUE);
	for (int i = 0; i < g_aichCacheCount; ++i)
	{
		AichCacheEntry& entry = g_aichCache[i];
		if (entry.path.CompareNoCase(path) == 0)
		{
			entry.size = size;
			entry.written = written;
			entry.master = master;
			entry.leaves = leaves;
			return;
		}
	}

	AichCacheEntry* pSlot = nullptr;
	if (g_aichCacheCount < kEd2kAichCacheLimit)
		pSlot = &g_aichCache[g_aichCacheCount++];
	else
	{
		pSlot = &g_aichCache[g_aichCacheNext];
		g_aichCacheNext = (g_aichCacheNext + 1) % kEd2kAichCacheLimit;
	}
	AichCacheEntry& slot = *pSlot;
	slot.path = path;
	slot.size = size;
	slot.written = written;
	slot.master = master;
	slot.leaves = leaves;
}
}

bool Ed2kAichHashFile(const wchar_t* pszPath, std::uint64_t nExpectedSize, Ed2kAichDigest& master,
                      std::vector<Ed2kAichDigest>* pLeaves)
{
	if (pszPath == nullptr || *pszPath == 0)
		return false;
	if (nExpectedSize > kEd2kAichMaxOnDemandBytes)
		return false;

	CFileStatus status;
	if (!CFile::GetStatus(pszPath, status))
		return false;

	CFile file;
	if (!file.Open(pszPath, CFile::modeRead | CFile::shareDenyNone))
		return false;

	const ULONGLONG nSize = file.GetLength();
	if (nSize != nExpectedSize || nSize > kEd2kAichMaxOnDemandBytes)
		return false;

	const __time64_t tWritten = status.m_mtime.GetTime();
	std::vector<Ed2kAichDigest> leaves;
	if (LookupCachedFile(pszPath, nSize, tWritten, master, pLeaves != nullptr ? pLeaves : &leaves))
	{
		file.Close();
		return true;
	}

	const std::uint32_t nLeaves = Ed2kAichLeafCount(nSize);
	leaves.resize(nLeaves);
	std::vector<std::uint8_t> block(kEd2kAichBlockSize);

	if (nSize == 0)
	{
		Ed2kAichSha1(nullptr, 0, leaves[0]);
	}
	else
	{
		std::uint32_t nLeaf = 0;
		std::uint64_t nPartStart = 0;
		while (nPartStart < nSize)
		{
			const std::uint64_t nPartSize = (nSize - nPartStart < kEd2kAichPartSize)
			                                    ? (nSize - nPartStart)
			                                    : kEd2kAichPartSize;
			std::uint64_t nPartPos = 0;
			while (nPartPos < nPartSize)
			{
				const std::uint32_t nWant = static_cast<std::uint32_t>(
				    (nPartSize - nPartPos < kEd2kAichBlockSize) ? (nPartSize - nPartPos) : kEd2kAichBlockSize);
				const UINT nRead = file.Read(block.data(), nWant);
				if (nRead != nWant || nLeaf >= nLeaves)
					return false;
				Ed2kAichSha1(block.data(), nWant, leaves[nLeaf++]);
				nPartPos += nWant;
			}
			nPartStart += nPartSize;
		}
		if (nLeaf != nLeaves)
			return false;
	}
	file.Close();
	if (!Ed2kAichHashFromLeaves(leaves.data(), nLeaves, 0, nSize, true, Ed2kAichBaseSize(nSize), master, 0))
		return false;

	CFileStatus after;
	if (CFile::GetStatus(pszPath, after) && after.m_size == nSize && after.m_mtime.GetTime() == tWritten)
		StoreCachedFile(pszPath, nSize, tWritten, master, leaves);
	if (pLeaves != nullptr)
		*pLeaves = leaves;
	return true;
}
