//
// Ed2kSearchResultMeta.h
//
// Validation and aggregation for ED2K server search-result metadata.
// Remote tags are untrusted: a bad value is ignored and the hit is kept.
//
// Complete-source counts are stored exactly, including zero. A missing tag
// stays unknown. Duplicate hits keep the highest known complete-source
// count, matching Envy's existing maximum source-count aggregation rather
// than eMule's per-server sum.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// CEDTag::Read normalizes UINT8/UINT16/UINT64 to ED2K_TAG_INT (0x03).
static const unsigned kEd2kSearchTagInt = 0x03u;
static const unsigned kEd2kSearchTagString = 0x02u;
static const unsigned kEd2kSearchCodecMax = 64u;

inline bool Ed2kSearchAcceptUint32(unsigned nType, std::uint64_t nValue, std::uint32_t* pnOut)
{
	if (nType != kEd2kSearchTagInt || nValue > 0xffffffffull)
		return false;
	if (pnOut)
		*pnOut = static_cast<std::uint32_t>(nValue);
	return true;
}

inline bool Ed2kSearchAcceptCompleteSources(unsigned nType, std::uint64_t nValue, std::uint32_t* pnOut)
{
	// Zero is a known count, not "unknown".
	return Ed2kSearchAcceptUint32(nType, nValue, pnOut);
}

inline bool Ed2kSearchAcceptBitrate(unsigned nType, std::uint64_t nValue, std::uint32_t* pnOut)
{
	if (!Ed2kSearchAcceptUint32(nType, nValue, pnOut))
		return false;
	return pnOut == nullptr || *pnOut != 0;
}

inline bool Ed2kSearchAcceptLength(unsigned nType, std::uint64_t nValue, std::uint32_t* pnOut)
{
	if (!Ed2kSearchAcceptUint32(nType, nValue, pnOut))
		return false;
	return pnOut == nullptr || *pnOut != 0;
}

inline bool Ed2kSearchAcceptLastSeenComplete(unsigned nType, std::uint64_t nValue, std::uint32_t* pnOut)
{
	// eMule stores this tag as a time_t. Zero means a complete source is
	// currently available. The value is retained, not rendered, until a
	// search column consumes it.
	return Ed2kSearchAcceptUint32(nType, nValue, pnOut);
}

inline bool Ed2kSearchAcceptText(unsigned nType, unsigned nLength, unsigned nMax)
{
	return nType == kEd2kSearchTagString && nLength > 0 && nLength <= nMax;
}

inline bool Ed2kSearchAcceptCodec(unsigned nType, unsigned nLength)
{
	return Ed2kSearchAcceptText(nType, nLength, kEd2kSearchCodecMax);
}

inline bool Ed2kSearchWarnNoCompleteSources(bool bKnown, std::uint32_t nComplete, bool bHasSize)
{
	return bKnown && nComplete == 0 && bHasSize;
}

// Match-list version 2 added the search-result metadata fields.
// Shareaza-era caches use version 1000 and do not contain them.
// Version 1 is the previous Envy cache.
inline bool Ed2kSearchMetaArchiveHasFields(int nVersion)
{
	return nVersion == 2;
}

// Merge policy for one ED2K hash: unknown stays unknown until a hit supplies
// a count; later known counts replace a lower known count. Counts are not
// summed, because CMatchFile already reports the maximum source count.
inline void Ed2kSearchMergeCompleteSources(bool& bKnown, std::uint32_t& nCount,
                                           bool bIncomingKnown, std::uint32_t nIncoming)
{
	if (!bIncomingKnown)
		return;
	if (!bKnown || nIncoming > nCount)
	{
		bKnown = true;
		nCount = nIncoming;
	}
}
