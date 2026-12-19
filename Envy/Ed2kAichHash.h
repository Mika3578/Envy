//
// Ed2kAichHash.h
//
// eMule/aMule-compatible AICH (SHA-1 Merkle tree over 180 KiB blocks).
// Pure helpers: no MFC, no sockets. HashLib CSHA supplies SHA-1.
//
// The unused HashLib MD4 AICH and the unused CAICHManager pairwise tree
// are not this algorithm and must not be used on the ED2K wire.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include "../HashLib/HashLib.h"

#include <cstdint>
#include <cstring>
#include <vector>

constexpr std::uint32_t kEd2kAichHashBytes = 20;
constexpr std::uint32_t kEd2kAichBlockSize = 184320;    // 180 KiB
constexpr std::uint64_t kEd2kAichPartSize = 9728000ull; // ED2K part
constexpr std::uint64_t kEd2kAichOldMaxFileSize = 4290048000ull;
constexpr std::uint32_t kEd2kAichMaxLevel = 22;
constexpr std::uint32_t kEd2kAichMaxRecoveryHashes = 256;

struct Ed2kAichDigest
{
	std::uint8_t bytes[kEd2kAichHashBytes];
};

inline bool Ed2kAichDigestEqual(const Ed2kAichDigest& a, const Ed2kAichDigest& b) noexcept
{
	return std::memcmp(a.bytes, b.bytes, kEd2kAichHashBytes) == 0;
}

inline void Ed2kAichSha1(const void* pData, std::size_t nLength, Ed2kAichDigest& out)
{
	CSHA sha;
	sha.Reset();
	if (pData != nullptr && nLength != 0)
		sha.Add(pData, nLength);
	sha.Finish();
	sha.GetHash(out.bytes);
}

inline void Ed2kAichSha1Pair(const Ed2kAichDigest& left, const Ed2kAichDigest& right, Ed2kAichDigest& out)
{
	CSHA sha;
	sha.Reset();
	sha.Add(left.bytes, kEd2kAichHashBytes);
	sha.Add(right.bytes, kEd2kAichHashBytes);
	sha.Finish();
	sha.GetHash(out.bytes);
}

inline std::uint64_t Ed2kAichBlockCount(std::uint64_t nSize, std::uint64_t nBase) noexcept
{
	if (nBase == 0)
		return 0;
	return nSize / nBase + ((nSize % nBase) != 0 ? 1ull : 0ull);
}

// Left branch takes one extra base unit when the unit count is odd.
inline std::uint64_t Ed2kAichLeftSize(std::uint64_t nSize, std::uint64_t nBase, bool bLeft) noexcept
{
	const std::uint64_t nBlocks = Ed2kAichBlockCount(nSize, nBase);
	return (((bLeft ? nBlocks + 1ull : nBlocks) / 2ull) * nBase);
}

inline std::uint64_t Ed2kAichBaseSize(std::uint64_t nSize) noexcept
{
	return (nSize <= kEd2kAichPartSize) ? kEd2kAichBlockSize : kEd2kAichPartSize;
}

// aMule counts lowest-level hashes per ED2K part because PARTSIZE is not a
// multiple of EMBLOCKSIZE. Leaves restart at each 9728000-byte boundary.
inline std::uint32_t Ed2kAichLeafCount(std::uint64_t nSize) noexcept
{
	if (nSize == 0)
		return 1;
	const std::uint64_t nFullParts = nSize / kEd2kAichPartSize;
	const std::uint64_t nRemain = nSize % kEd2kAichPartSize;
	std::uint64_t nLeaves = nFullParts * Ed2kAichBlockCount(kEd2kAichPartSize, kEd2kAichBlockSize);
	if (nRemain != 0)
		nLeaves += Ed2kAichBlockCount(nRemain, kEd2kAichBlockSize);
	return static_cast<std::uint32_t>(nLeaves);
}

inline bool Ed2kAichUse32BitIdent(std::uint64_t nFileSize) noexcept
{
	return nFileSize > kEd2kAichOldMaxFileSize;
}

// Hash one tree node covering pData[0..nSize).
inline bool Ed2kAichHashNode(
    const std::uint8_t* pData,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    Ed2kAichDigest& out,
    std::uint32_t nLevel)
{
	if (nLevel > kEd2kAichMaxLevel)
		return false;
	if (nSize == 0)
	{
		Ed2kAichSha1(nullptr, 0, out);
		return true;
	}
	if (pData == nullptr)
		return false;
	if (nSize <= nBase)
	{
		Ed2kAichSha1(pData, static_cast<std::size_t>(nSize), out);
		return true;
	}

	const std::uint64_t nLeft = Ed2kAichLeftSize(nSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nSize)
		return false;
	const std::uint64_t nRight = nSize - nLeft;

	Ed2kAichDigest leftHash;
	Ed2kAichDigest rightHash;
	if (!Ed2kAichHashNode(pData, nLeft, true, Ed2kAichBaseSize(nLeft), leftHash, nLevel + 1))
		return false;
	if (!Ed2kAichHashNode(pData + nLeft, nRight, false, Ed2kAichBaseSize(nRight), rightHash, nLevel + 1))
		return false;
	Ed2kAichSha1Pair(leftHash, rightHash, out);
	return true;
}

inline bool Ed2kAichMasterHash(const std::uint8_t* pData, std::uint64_t nSize, Ed2kAichDigest& out)
{
	return Ed2kAichHashNode(pData, nSize, true, Ed2kAichBaseSize(nSize), out, 0);
}

// Rebuild a node hash from part-scoped 180 KiB leaf digests. nLeafIndex is the
// first leaf covered by this node. Partial last leaves are already hashed.
inline bool Ed2kAichHashFromLeaves(
    const Ed2kAichDigest* pLeaves,
    std::uint32_t nLeafCount,
    std::uint32_t nLeafIndex,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    Ed2kAichDigest& out,
    std::uint32_t nLevel)
{
	if (nLevel > kEd2kAichMaxLevel || pLeaves == nullptr)
		return false;
	if (nSize <= nBase)
	{
		if (nLeafIndex >= nLeafCount)
			return false;
		out = pLeaves[nLeafIndex];
		return true;
	}
	const std::uint64_t nLeft = Ed2kAichLeftSize(nSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nSize)
		return false;
	const std::uint32_t nLeftLeaves = Ed2kAichLeafCount(nLeft);
	Ed2kAichDigest leftHash;
	Ed2kAichDigest rightHash;
	if (!Ed2kAichHashFromLeaves(pLeaves, nLeafCount, nLeafIndex, nLeft, true,
	                            Ed2kAichBaseSize(nLeft), leftHash, nLevel + 1))
		return false;
	if (!Ed2kAichHashFromLeaves(pLeaves, nLeafCount, nLeafIndex + nLeftLeaves, nSize - nLeft, false,
	                            Ed2kAichBaseSize(nSize - nLeft), rightHash, nLevel + 1))
		return false;
	Ed2kAichSha1Pair(leftHash, rightHash, out);
	return true;
}

struct Ed2kAichRecoveryHash
{
	std::uint32_t ident;
	Ed2kAichDigest hash;
};

// Emit every 180 KiB leaf under this node, left to right. nIdent is the path
// that already includes this node (eMule WriteLowestLevelHashs).
inline bool Ed2kAichEmitLowest(
    const std::uint8_t* pData,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    std::uint32_t nIdent,
    std::uint32_t nLevel,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	if (nLevel > kEd2kAichMaxLevel || out.size() >= kEd2kAichMaxRecoveryHashes)
		return false;
	const std::uint32_t nHere = (nIdent << 1) | (bLeft ? 1u : 0u);
	if (nSize <= nBase)
	{
		Ed2kAichRecoveryHash item;
		item.ident = nHere;
		if (!Ed2kAichHashNode(pData, nSize, bLeft, nBase, item.hash, nLevel))
			return false;
		out.push_back(item);
		return true;
	}
	if (pData == nullptr && nSize != 0)
		return false;
	const std::uint64_t nLeft = Ed2kAichLeftSize(nSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nSize)
		return false;
	if (!Ed2kAichEmitLowest(pData, nLeft, true, Ed2kAichBaseSize(nLeft), nHere, nLevel + 1, out))
		return false;
	return Ed2kAichEmitLowest(pData + nLeft, nSize - nLeft, false, Ed2kAichBaseSize(nSize - nLeft),
	                          nHere, nLevel + 1, out);
}

// Walk from this node to the requested range, writing the sibling hash at
// each branch, then the range's leaf hashes. Matches eMule/aMule recovery.
inline bool Ed2kAichCollectRecovery(
    const std::uint8_t* pData,
    std::uint64_t nNodeSize,
    std::uint64_t nStart,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    std::uint32_t nIdent,
    std::uint32_t nLevel,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	if (nLevel > kEd2kAichMaxLevel || nSize == 0 || nStart + nSize > nNodeSize)
		return false;
	if (nStart == 0 && nSize == nNodeSize)
		return Ed2kAichEmitLowest(pData, nNodeSize, bLeft, nBase, nIdent, nLevel, out);
	if (nNodeSize <= nBase || pData == nullptr)
		return false;

	const std::uint64_t nLeft = Ed2kAichLeftSize(nNodeSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nNodeSize)
		return false;
	const std::uint32_t nHere = (nIdent << 1) | (bLeft ? 1u : 0u);

	if (nStart < nLeft)
	{
		if (nStart + nSize > nLeft)
			return false;
		Ed2kAichRecoveryHash sibling;
		sibling.ident = (nHere << 1) | 0u;
		if (!Ed2kAichHashNode(pData + nLeft, nNodeSize - nLeft, false,
		                      Ed2kAichBaseSize(nNodeSize - nLeft), sibling.hash, nLevel + 1))
			return false;
		if (out.size() >= kEd2kAichMaxRecoveryHashes)
			return false;
		out.push_back(sibling);
		return Ed2kAichCollectRecovery(pData, nLeft, nStart, nSize, true, Ed2kAichBaseSize(nLeft),
		                               nHere, nLevel + 1, out);
	}

	nStart -= nLeft;
	if (nStart + nSize > nNodeSize - nLeft)
		return false;
	Ed2kAichRecoveryHash sibling;
	sibling.ident = (nHere << 1) | 1u;
	if (!Ed2kAichHashNode(pData, nLeft, true, Ed2kAichBaseSize(nLeft), sibling.hash, nLevel + 1))
		return false;
	if (out.size() >= kEd2kAichMaxRecoveryHashes)
		return false;
	out.push_back(sibling);
	return Ed2kAichCollectRecovery(pData + nLeft, nNodeSize - nLeft, nStart, nSize, false,
	                               Ed2kAichBaseSize(nNodeSize - nLeft), nHere, nLevel + 1, out);
}

inline bool Ed2kAichCreatePartRecovery(
    const std::uint8_t* pData,
    std::uint64_t nFileSize,
    std::uint16_t nPart,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	out.clear();
	if (nFileSize <= kEd2kAichBlockSize)
		return false;
	const std::uint64_t nPartStart = static_cast<std::uint64_t>(nPart) * kEd2kAichPartSize;
	if (nPartStart >= nFileSize || (nPartStart % kEd2kAichPartSize) != 0)
		return false;
	const std::uint64_t nPartSize = (nFileSize - nPartStart < kEd2kAichPartSize)
	                                    ? (nFileSize - nPartStart)
	                                    : kEd2kAichPartSize;
	if (nPartSize <= kEd2kAichBlockSize)
		return false;
	return Ed2kAichCollectRecovery(pData, nFileSize, nPartStart, nPartSize, true,
	                               Ed2kAichBaseSize(nFileSize), 0, 0, out) &&
	       !out.empty() && out.size() <= kEd2kAichMaxRecoveryHashes;
}

inline bool Ed2kAichEmitLowestFromLeaves(
    const Ed2kAichDigest* pLeaves,
    std::uint32_t nLeafCount,
    std::uint32_t nLeafIndex,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    std::uint32_t nIdent,
    std::uint32_t nLevel,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	if (nLevel > kEd2kAichMaxLevel || pLeaves == nullptr || out.size() >= kEd2kAichMaxRecoveryHashes)
		return false;
	const std::uint32_t nHere = (nIdent << 1) | (bLeft ? 1u : 0u);
	if (nSize <= nBase)
	{
		if (nLeafIndex >= nLeafCount)
			return false;
		Ed2kAichRecoveryHash item;
		item.ident = nHere;
		item.hash = pLeaves[nLeafIndex];
		out.push_back(item);
		return true;
	}
	const std::uint64_t nLeft = Ed2kAichLeftSize(nSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nSize)
		return false;
	const std::uint32_t nLeftLeaves = Ed2kAichLeafCount(nLeft);
	if (!Ed2kAichEmitLowestFromLeaves(pLeaves, nLeafCount, nLeafIndex, nLeft, true,
	                                  Ed2kAichBaseSize(nLeft), nHere, nLevel + 1, out))
		return false;
	return Ed2kAichEmitLowestFromLeaves(pLeaves, nLeafCount, nLeafIndex + nLeftLeaves, nSize - nLeft, false,
	                                    Ed2kAichBaseSize(nSize - nLeft), nHere, nLevel + 1, out);
}

inline bool Ed2kAichCollectRecoveryFromLeaves(
    const Ed2kAichDigest* pLeaves,
    std::uint32_t nLeafCount,
    std::uint32_t nLeafIndex,
    std::uint64_t nNodeSize,
    std::uint64_t nStart,
    std::uint64_t nSize,
    bool bLeft,
    std::uint64_t nBase,
    std::uint32_t nIdent,
    std::uint32_t nLevel,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	if (nLevel > kEd2kAichMaxLevel || pLeaves == nullptr || nSize == 0 || nStart + nSize > nNodeSize)
		return false;
	if (nStart == 0 && nSize == nNodeSize)
		return Ed2kAichEmitLowestFromLeaves(pLeaves, nLeafCount, nLeafIndex, nNodeSize, bLeft, nBase, nIdent, nLevel, out);
	if (nNodeSize <= nBase)
		return false;

	const std::uint64_t nLeft = Ed2kAichLeftSize(nNodeSize, nBase, bLeft);
	if (nLeft == 0 || nLeft >= nNodeSize)
		return false;
	const std::uint32_t nHere = (nIdent << 1) | (bLeft ? 1u : 0u);
	const std::uint32_t nLeftLeaves = Ed2kAichLeafCount(nLeft);

	if (nStart < nLeft)
	{
		if (nStart + nSize > nLeft)
			return false;
		Ed2kAichRecoveryHash sibling;
		sibling.ident = (nHere << 1) | 0u;
		if (!Ed2kAichHashFromLeaves(pLeaves, nLeafCount, nLeafIndex + nLeftLeaves, nNodeSize - nLeft, false,
		                            Ed2kAichBaseSize(nNodeSize - nLeft), sibling.hash, nLevel + 1))
			return false;
		if (out.size() >= kEd2kAichMaxRecoveryHashes)
			return false;
		out.push_back(sibling);
		return Ed2kAichCollectRecoveryFromLeaves(pLeaves, nLeafCount, nLeafIndex, nLeft, nStart, nSize, true,
		                                         Ed2kAichBaseSize(nLeft), nHere, nLevel + 1, out);
	}

	nStart -= nLeft;
	if (nStart + nSize > nNodeSize - nLeft)
		return false;
	Ed2kAichRecoveryHash sibling;
	sibling.ident = (nHere << 1) | 1u;
	if (!Ed2kAichHashFromLeaves(pLeaves, nLeafCount, nLeafIndex, nLeft, true, Ed2kAichBaseSize(nLeft),
	                            sibling.hash, nLevel + 1))
		return false;
	if (out.size() >= kEd2kAichMaxRecoveryHashes)
		return false;
	out.push_back(sibling);
	return Ed2kAichCollectRecoveryFromLeaves(pLeaves, nLeafCount, nLeafIndex + nLeftLeaves, nNodeSize - nLeft,
	                                         nStart, nSize, false, Ed2kAichBaseSize(nNodeSize - nLeft), nHere,
	                                         nLevel + 1, out);
}

inline bool Ed2kAichCreatePartRecoveryFromLeaves(
    const Ed2kAichDigest* pLeaves,
    std::uint32_t nLeafCount,
    std::uint64_t nFileSize,
    std::uint16_t nPart,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	out.clear();
	if (pLeaves == nullptr || nFileSize <= kEd2kAichBlockSize)
		return false;
	if (nLeafCount != Ed2kAichLeafCount(nFileSize))
		return false;
	const std::uint64_t nPartStart = static_cast<std::uint64_t>(nPart) * kEd2kAichPartSize;
	if (nPartStart >= nFileSize || (nPartStart % kEd2kAichPartSize) != 0)
		return false;
	const std::uint64_t nPartSize = (nFileSize - nPartStart < kEd2kAichPartSize)
	                                    ? (nFileSize - nPartStart)
	                                    : kEd2kAichPartSize;
	if (nPartSize <= kEd2kAichBlockSize)
		return false;
	return Ed2kAichCollectRecoveryFromLeaves(pLeaves, nLeafCount, 0, nFileSize, nPartStart, nPartSize, true,
	                                         Ed2kAichBaseSize(nFileSize), 0, 0, out) &&
	       !out.empty() && out.size() <= kEd2kAichMaxRecoveryHashes;
}

inline void Ed2kAichWriteU16(std::vector<std::uint8_t>& out, std::uint16_t v)
{
	out.push_back(static_cast<std::uint8_t>(v & 0xff));
	out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
}

inline void Ed2kAichWriteU32(std::vector<std::uint8_t>& out, std::uint32_t v)
{
	out.push_back(static_cast<std::uint8_t>(v & 0xff));
	out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
	out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
	out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
}

inline bool Ed2kAichEncodeRecovery(
    const std::vector<Ed2kAichRecoveryHash>& hashes,
    bool b32BitIdent,
    std::vector<std::uint8_t>& out)
{
	if (hashes.empty() || hashes.size() > kEd2kAichMaxRecoveryHashes)
		return false;
	out.clear();
	if (b32BitIdent)
	{
		Ed2kAichWriteU16(out, 0);
		Ed2kAichWriteU16(out, static_cast<std::uint16_t>(hashes.size()));
		for (const auto& item : hashes)
		{
			Ed2kAichWriteU32(out, item.ident);
			out.insert(out.end(), item.hash.bytes, item.hash.bytes + kEd2kAichHashBytes);
		}
	}
	else
	{
		Ed2kAichWriteU16(out, static_cast<std::uint16_t>(hashes.size()));
		for (const auto& item : hashes)
		{
			if (item.ident > 0xffffu)
				return false;
			Ed2kAichWriteU16(out, static_cast<std::uint16_t>(item.ident));
			out.insert(out.end(), item.hash.bytes, item.hash.bytes + kEd2kAichHashBytes);
		}
		Ed2kAichWriteU16(out, 0);
	}
	return true;
}

inline bool Ed2kAichReadU16(const std::uint8_t*& p, const std::uint8_t* end, std::uint16_t& v)
{
	if (end - p < 2)
		return false;
	v = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
	p += 2;
	return true;
}

inline bool Ed2kAichReadU32(const std::uint8_t*& p, const std::uint8_t* end, std::uint32_t& v)
{
	if (end - p < 4)
		return false;
	v = static_cast<std::uint32_t>(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
	p += 4;
	return true;
}

// Parse recovery bytes and require every hash identifier to be non-master.
// Full tree verification against a trusted master is a later slice.
inline bool Ed2kAichParseRecovery(
    const std::uint8_t* pData,
    std::size_t nLength,
    std::vector<Ed2kAichRecoveryHash>& out)
{
	out.clear();
	if (pData == nullptr || nLength < 2)
		return false;
	const std::uint8_t* p = pData;
	const std::uint8_t* end = pData + nLength;
	std::uint16_t nCount16 = 0;
	if (!Ed2kAichReadU16(p, end, nCount16))
		return false;

	auto readHashes = [&](std::uint16_t nCount, bool b32) -> bool
	{
		if (nCount == 0 || nCount > kEd2kAichMaxRecoveryHashes)
			return false;
		for (std::uint16_t i = 0; i < nCount; ++i)
		{
			Ed2kAichRecoveryHash item;
			if (b32)
			{
				if (!Ed2kAichReadU32(p, end, item.ident))
					return false;
			}
			else
			{
				std::uint16_t ident16 = 0;
				if (!Ed2kAichReadU16(p, end, ident16))
					return false;
				item.ident = ident16;
			}
			if (item.ident == 1 || (end - p) < static_cast<std::ptrdiff_t>(kEd2kAichHashBytes))
				return false;
			std::memcpy(item.hash.bytes, p, kEd2kAichHashBytes);
			p += kEd2kAichHashBytes;
			out.push_back(item);
		}
		return true;
	};

	if (nCount16 != 0)
	{
		if (!readHashes(nCount16, false))
			return false;
		std::uint16_t nCount32 = 0;
		if (!Ed2kAichReadU16(p, end, nCount32) || nCount32 != 0)
			return false;
	}
	else
	{
		std::uint16_t nCount32 = 0;
		if (!Ed2kAichReadU16(p, end, nCount32) || !readHashes(nCount32, true))
			return false;
	}
	return p == end && !out.empty();
}

// Packet layouts (eMule OP_EMULEPROT):
//   AICHFILEHASHREQ  <HASH 16>
//   AICHFILEHASHANS  <HASH 16><AICH 20>
//   AICHREQUEST      <HASH 16><PART 2><AICH 20>
//   AICHANSWER fail  <HASH 16>
//   AICHANSWER ok    <HASH 16><PART 2><AICH 20><recovery>
constexpr std::size_t kEd2kAichFileHashReqBytes = 16;
constexpr std::size_t kEd2kAichFileHashAnsBytes = 36;
constexpr std::size_t kEd2kAichRequestBytes = 38;
constexpr std::size_t kEd2kAichAnswerFailBytes = 16;
constexpr std::size_t kEd2kAichAnswerMinOkBytes = 38;

// On-demand AICH hashing runs on the transfers thread while that lock is held.
// Refuse larger files until a persisted hashset exists.
constexpr std::uint64_t kEd2kAichMaxOnDemandBytes = 64ull * 1024ull * 1024ull;

// Reads a complete local file and returns its AICH master hash.
// pLeaves, when non-null, receives the 180 KiB leaf digests for recovery proofs.
// Files larger than 64 MiB are refused until a persisted AICH hashset exists.
// Repeated requests reuse a small path/size/mtime cache.
bool Ed2kAichHashFile(const wchar_t* pszPath, std::uint64_t nExpectedSize, Ed2kAichDigest& master,
                      std::vector<Ed2kAichDigest>* pLeaves);
