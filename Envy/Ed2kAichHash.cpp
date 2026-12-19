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
constexpr std::uint64_t kEd2kAichMaxResidentBytes = 64ull * 1024ull * 1024ull;
}

bool Ed2kAichHashFile(const wchar_t* pszPath, std::uint64_t nExpectedSize, Ed2kAichDigest& master,
                      std::vector<std::uint8_t>* pFileBytes)
{
	if (pszPath == nullptr || *pszPath == 0)
		return false;

	CFile file;
	if (!file.Open(pszPath, CFile::modeRead | CFile::shareDenyNone))
		return false;

	const ULONGLONG nSize = file.GetLength();
	if (nSize != nExpectedSize)
		return false;

	if (pFileBytes != nullptr)
	{
		if (nSize > kEd2kAichMaxResidentBytes)
			return false;
		pFileBytes->assign(static_cast<std::size_t>(nSize), 0);
		if (nSize != 0)
		{
			const UINT nRead = file.Read(pFileBytes->data(), static_cast<UINT>(nSize));
			if (nRead != nSize)
				return false;
		}
		file.Close();
		return Ed2kAichMasterHash(nSize ? pFileBytes->data() : nullptr, nSize, master);
	}

	const std::uint32_t nLeaves = static_cast<std::uint32_t>(
	    nSize == 0 ? 1ull : Ed2kAichBlockCount(nSize, kEd2kAichBlockSize));
	std::vector<Ed2kAichDigest> leaves(nLeaves);
	std::vector<std::uint8_t> block(kEd2kAichBlockSize);

	if (nSize == 0)
	{
		Ed2kAichSha1(nullptr, 0, leaves[0]);
	}
	else
	{
		std::uint64_t nDone = 0;
		for (std::uint32_t i = 0; i < nLeaves; ++i)
		{
			const std::uint32_t nWant = static_cast<std::uint32_t>(
			    (nSize - nDone < kEd2kAichBlockSize) ? (nSize - nDone) : kEd2kAichBlockSize);
			const UINT nRead = file.Read(block.data(), nWant);
			if (nRead != nWant)
				return false;
			Ed2kAichSha1(block.data(), nWant, leaves[i]);
			nDone += nWant;
		}
	}
	file.Close();
	return Ed2kAichHashFromLeaves(leaves.data(), nLeaves, 0, nSize, true, Ed2kAichBaseSize(nSize), master, 0);
}
