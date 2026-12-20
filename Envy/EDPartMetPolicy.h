//
// EDPartMetPolicy.h
//
// Pure checks for malformed eMule .part.met gap and hashset metadata used by
// the ED2K part importer. Header-only so EnvyTests can exercise rejects without
// the MFC importer.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include "Ed2kHashsetPolicy.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

// Reject gap endpoints that are out of range or inverted for a file of nSize.
constexpr bool EDPartGapRangeValid(std::uint64_t nSize, std::uint64_t nStart,
                                   std::uint64_t nStop) noexcept
{
	return nSize != 0 && nSize != kEd2kHashsetSizeUnknown && nStart < nSize &&
	       nStop > nStart && nStop <= nSize;
}

// True when the met hashset part count matches the file size (eMule layout).
// nParts == 0 means "root only" and is allowed only below one ED2K part.
constexpr bool EDPartHashsetCountMatchesSize(std::uint64_t nSize, std::uint32_t nParts) noexcept
{
	if (nSize == 0 || nSize == kEd2kHashsetSizeUnknown)
		return false;
	if (nParts == 0)
		return !Ed2kSizeNeedsPartHashset(nSize);
	return nParts == Ed2kExpectedPartHashCount(nSize);
}

// Bound the hashset byte length so sizeof(digest) * nParts cannot wrap a 32-bit
// read length used by the importer.
constexpr bool EDPartHashsetByteLengthOk(std::uint32_t nParts, std::uint32_t* pnBytes) noexcept
{
	if (pnBytes == nullptr)
		return false;
	*pnBytes = 0;
	if (nParts == 0)
		return true;
	constexpr std::uint32_t nDigest = static_cast<std::uint32_t>(kEd2kHashsetDigestBytes);
	if (nParts > (0xffffffffu / nDigest))
		return false;
	*pnBytes = nParts * nDigest;
	return true;
}

// True when gap-start and gap-end tags name exactly the same indices, each once.
// A stop-only, start-only, or duplicated index makes the gap list unusable.
inline bool EDPartGapIndicesPaired(const int* pStarts, size_t nStarts,
                                   const int* pStops, size_t nStops)
{
	if (nStarts != nStops || (nStarts > 0 && (pStarts == nullptr || pStops == nullptr)))
		return false;
	if (nStarts == 0)
		return true;

	std::vector<int> oStarts(pStarts, pStarts + nStarts);
	std::vector<int> oStops(pStops, pStops + nStops);
	std::sort(oStarts.begin(), oStarts.end());
	std::sort(oStops.begin(), oStops.end());
	if (std::adjacent_find(oStarts.begin(), oStarts.end()) != oStarts.end())
		return false;
	return oStarts == oStops;
}
