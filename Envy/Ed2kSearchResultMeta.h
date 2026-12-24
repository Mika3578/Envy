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

// A native UINT64 FILESIZE is complete, even when its value fits in
// 32 bits. Only a narrow FILESIZE can be paired with FILESIZE_HI.
// Tag order must not affect the result. Zero denotes an unknown size.
class Ed2kSearchFileSize
{
public:
	void SetSize(unsigned type, std::uint64_t value, bool wide) noexcept
	{
		if (type != kEd2kSearchTagInt)
			return;
		if ((!wide && value > UINT32_MAX) || (m_hasSize && (value != m_size || wide != m_wide)))
			m_conflict = true;
		m_size = value;
		m_wide = wide;
		m_hasSize = true;
	}

	void SetHigh(unsigned type, std::uint64_t value, bool wide) noexcept
	{
		if (type != kEd2kSearchTagInt)
			return;
		if (wide || value > UINT32_MAX || (m_hasHigh && value != m_high))
			m_badHigh = true;
		m_high = value;
		m_hasHigh = true;
	}

	std::uint64_t Value() const noexcept
	{
		if (!m_hasSize || m_conflict || (!m_wide && m_badHigh))
			return 0;
		const auto size = m_wide ? m_size : (m_high << 32) | m_size;
		return size == UINT64_MAX ? 0 : size;
	}

private:
	std::uint64_t m_size = 0;
	std::uint64_t m_high = 0;
	bool m_hasSize = false;
	bool m_hasHigh = false;
	bool m_wide = false;
	bool m_conflict = false;
	bool m_badHigh = false;
};

// Keep the legacy partial warning in its 32-bit cache field. Narrowing
// before scaling loses the warning at exact multiples of 4 GiB.
inline std::uint32_t Ed2kSearchPartialWarning(std::uint64_t size) noexcept
{
	const auto partial = size >> 2;
	if (size && !partial)
		return 1;
	return partial > UINT32_MAX ? UINT32_MAX : static_cast<std::uint32_t>(partial);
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
