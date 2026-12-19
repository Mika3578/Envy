//
// UnknownUdpPacketLog.h
//
// Pure helpers for rate-limited unknown-UDP DEBUG aggregation. No MFC /
// network / client objects — shared by Datagrams.cpp and EnvyTests.
//
// TryRead used to log every unhandled datagram with the remote IP and an
// ASCII scrub of up to 80 payload bytes. That flooded Debug logs and put
// peer endpoints plus payload fragments into exported traces. Aggregate
// counts, a size class, and an optional coarse first-byte family hint
// only. Packet admission and validation stay unchanged.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

// Five size classes cover the common unknown-UDP buckets (including the
// 19-byte replies timed with ED2K server UDP walks) without logging an
// exact length that could fingerprint a single peer exchange.
enum class UnknownUdpSizeClass : std::uint8_t
{
	Bytes1To16 = 0,
	Bytes17To32 = 1,
	Bytes33To64 = 2,
	Bytes65To256 = 3,
	Bytes257Plus = 4,
	Count = 5
};

// Coarse first-byte family only — never a payload dump or endpoint.
enum class UnknownUdpHint : std::uint8_t
{
	Empty = 0,
	Ed2kKadMarker = 1,
	BtBencodeLike = 2,
	Gnutella2TagLike = 3,
	Unclassified = 4,
	Count = 5
};

struct UnknownUdpPacketLogState
{
	bool bHasEmitted = false;
	std::uint32_t tLastEmit = 0;
	std::uint32_t nCount = 0;
	std::uint32_t nBySize[static_cast<std::size_t>(UnknownUdpSizeClass::Count)] = {};
	std::uint32_t nByHint[static_cast<std::size_t>(UnknownUdpHint::Count)] = {};
};

struct UnknownUdpPacketLogSnapshot
{
	std::uint32_t nCount = 0;
	UnknownUdpSizeClass nSizeClass = UnknownUdpSizeClass::Bytes1To16;
	UnknownUdpHint nHint = UnknownUdpHint::Unclassified;
};

inline UnknownUdpSizeClass UnknownUdpPacketSizeClass(std::uint32_t nLength)
{
	if (nLength <= 16u)
		return UnknownUdpSizeClass::Bytes1To16;
	if (nLength <= 32u)
		return UnknownUdpSizeClass::Bytes17To32;
	if (nLength <= 64u)
		return UnknownUdpSizeClass::Bytes33To64;
	if (nLength <= 256u)
		return UnknownUdpSizeClass::Bytes65To256;
	return UnknownUdpSizeClass::Bytes257Plus;
}

inline const wchar_t* UnknownUdpPacketSizeClassName(UnknownUdpSizeClass nClass)
{
	switch (nClass)
	{
	case UnknownUdpSizeClass::Bytes1To16:
		return L"1-16";
	case UnknownUdpSizeClass::Bytes17To32:
		return L"17-32";
	case UnknownUdpSizeClass::Bytes33To64:
		return L"33-64";
	case UnknownUdpSizeClass::Bytes65To256:
		return L"65-256";
	default:
		return L"257+";
	}
}

// Map the first byte to a protocol family. Clear ED2K/Kad/G2/BT markers
// that already failed OnDatagram still get a family label; random or
// obfuscated lead bytes stay unclassified. No payload bytes are copied.
inline UnknownUdpHint UnknownUdpPacketHint(std::uint32_t nLength, std::uint8_t nFirstByte)
{
	if (nLength == 0u)
		return UnknownUdpHint::Empty;

	switch (nFirstByte)
	{
	case 0xE3:
	case 0xE4:
	case 0xE5:
	case 0xD4:
	case 0xC5:
		return UnknownUdpHint::Ed2kKadMarker;
	case 'd':
		return UnknownUdpHint::BtBencodeLike;
	case 'G':
		return UnknownUdpHint::Gnutella2TagLike;
	default:
		return UnknownUdpHint::Unclassified;
	}
}

inline const wchar_t* UnknownUdpPacketHintName(UnknownUdpHint nHint)
{
	switch (nHint)
	{
	case UnknownUdpHint::Empty:
		return L"empty";
	case UnknownUdpHint::Ed2kKadMarker:
		return L"ed2k-kad-marker";
	case UnknownUdpHint::BtBencodeLike:
		return L"bt-bencode-like";
	case UnknownUdpHint::Gnutella2TagLike:
		return L"g2-tag-like";
	default:
		return L"unclassified";
	}
}

inline void UnknownUdpPacketLogNote(
    UnknownUdpPacketLogState& state, std::uint32_t nLength, std::uint8_t nFirstByte)
{
	++state.nCount;
	const UnknownUdpSizeClass nSize = UnknownUdpPacketSizeClass(nLength);
	const UnknownUdpHint nHint = UnknownUdpPacketHint(nLength, nFirstByte);
	++state.nBySize[static_cast<std::size_t>(nSize)];
	++state.nByHint[static_cast<std::size_t>(nHint)];
}

template<std::size_t N>
inline std::size_t UnknownUdpPacketLogDominantIndex(const std::uint32_t (&counts)[N])
{
	std::size_t nBest = 0;
	for (std::size_t i = 1; i < N; ++i)
	{
		if (counts[i] > counts[nBest])
			nBest = i;
	}
	return nBest;
}

// Emit at most once per nWindowMs when there is pending traffic. Uses
// unsigned tick wrap (GetTickCount-compatible). On success, clears the
// pending counters into outSnapshot and advances tLastEmit.
//
// Callers must also invoke this on a timer / OnRun after the window, not
// only after Note: a short burst that already emitted the first packet
// otherwise leaves the remaining counts pending until another unknown
// datagram arrives (or forever if traffic goes quiet).
inline bool UnknownUdpPacketLogTryEmit(
    UnknownUdpPacketLogState& state, std::uint32_t tNow, std::uint32_t nWindowMs,
    UnknownUdpPacketLogSnapshot& outSnapshot)
{
	if (state.nCount == 0u)
		return false;

	if (state.bHasEmitted && (tNow - state.tLastEmit) < nWindowMs)
		return false;

	outSnapshot.nCount = state.nCount;
	outSnapshot.nSizeClass = static_cast<UnknownUdpSizeClass>(
	    UnknownUdpPacketLogDominantIndex(state.nBySize));
	outSnapshot.nHint = static_cast<UnknownUdpHint>(
	    UnknownUdpPacketLogDominantIndex(state.nByHint));

	state.nCount = 0;
	std::memset(state.nBySize, 0, sizeof(state.nBySize));
	std::memset(state.nByHint, 0, sizeof(state.nByHint));
	state.tLastEmit = tNow;
	state.bHasEmitted = true;
	return true;
}

inline std::size_t UnknownUdpPacketLogCopy(
    wchar_t* pszOut, std::size_t nOutChars, std::size_t nPos, const wchar_t* pszSrc)
{
	if (pszOut == nullptr || nOutChars == 0u || pszSrc == nullptr)
		return nPos;

	while (pszSrc[0] != 0)
	{
		if (nPos + 1u >= nOutChars)
		{
			pszOut[nOutChars - 1u] = 0;
			return nOutChars;
		}
		pszOut[nPos++] = *pszSrc++;
	}
	pszOut[nPos] = 0;
	return nPos;
}

inline std::size_t UnknownUdpPacketLogCopyUint(
    wchar_t* pszOut, std::size_t nOutChars, std::size_t nPos, std::uint32_t nValue)
{
	wchar_t szDigits[16] = {};
	std::size_t nDigits = 0;
	do
	{
		szDigits[nDigits++] = static_cast<wchar_t>(L'0' + (nValue % 10u));
		nValue /= 10u;
	} while (nValue != 0u && nDigits < 16u);

	while (nDigits > 0u)
	{
		--nDigits;
		if (nPos + 1u >= nOutChars)
		{
			pszOut[nOutChars - 1u] = 0;
			return nOutChars;
		}
		pszOut[nPos++] = szDigits[nDigits];
	}
	pszOut[nPos] = 0;
	return nPos;
}

// Format the aggregate DEBUG line. The API accepts only count / size class /
// hint — never an endpoint or payload — so the formatted result cannot
// contain those fields by construction. Built without CRT wide printf so
// the same helper runs under MSVC EnvyTests and a Linux g++ smoke harness.
inline bool UnknownUdpPacketLogFormat(
    wchar_t* pszOut, std::size_t nOutChars, std::uint32_t nCount,
    UnknownUdpSizeClass nSizeClass, UnknownUdpHint nHint)
{
	if (pszOut == nullptr || nOutChars == 0u)
		return false;

	pszOut[0] = 0;
	std::size_t nPos = 0;
	nPos = UnknownUdpPacketLogCopy(pszOut, nOutChars, nPos, L"UDP: Unknown datagrams: count=");
	nPos = UnknownUdpPacketLogCopyUint(pszOut, nOutChars, nPos, nCount);
	nPos = UnknownUdpPacketLogCopy(pszOut, nOutChars, nPos, L" size_class=");
	nPos = UnknownUdpPacketLogCopy(
	    pszOut, nOutChars, nPos, UnknownUdpPacketSizeClassName(nSizeClass));
	nPos = UnknownUdpPacketLogCopy(pszOut, nOutChars, nPos, L" hint=");
	nPos = UnknownUdpPacketLogCopy(pszOut, nOutChars, nPos, UnknownUdpPacketHintName(nHint));
	return nPos > 0u && nPos < nOutChars;
}
