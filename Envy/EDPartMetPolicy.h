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

#include <cstdint>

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
