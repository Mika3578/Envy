//
// Ed2kHashsetPolicy.h
//
// Pure ED2K part-hashset gate (no network / MFC), shared by the ED2K download
// transfer and EnvyTests.
//
// The ED2K root of a file smaller than one part is the MD4 of the data, so a
// part can be checked against the root alone. From one full part upwards the
// root is the MD4 of the part hashes (a file whose size is an exact multiple
// of the part size also carries the hash of an empty trailing part), so a
// downloaded part cannot be verified until the part hashset is known. Block
// data for such a file must neither be requested nor accepted before then:
// unverified parts could otherwise complete the download. eMule and aMule
// request the hashset before any block request and never mark a multi-part
// file complete without it.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// Same value as HashLib ED2K_PART_SIZE (9500 KiB).
constexpr std::uint64_t kEd2kHashsetPartSize = 9500ull * 1024ull;

// Same value as SIZE_UNKNOWN (StdAfx.h).
constexpr std::uint64_t kEd2kHashsetSizeUnknown = ~0ull;

// True when a file of this size can only be verified part by part with its
// ED2K part hashset. Unknown sizes are left to the existing size checks.
constexpr bool Ed2kSizeNeedsPartHashset(std::uint64_t nSize) noexcept
{
	return nSize != kEd2kHashsetSizeUnknown && nSize >= kEd2kHashsetPartSize;
}

// True when ED2K block data may be requested from, or accepted from, a source.
constexpr bool Ed2kMayTransferBlocks(std::uint64_t nSize, bool bHashsetAvailable) noexcept
{
	return bHashsetAvailable || !Ed2kSizeNeedsPartHashset(nSize);
}

// Size of one MD4 part hash on the wire and in HashLib (CMD4::Digest).
constexpr std::uint64_t kEd2kHashsetDigestBytes = 16;

// Number of part hashes a complete hashset holds for a file of known size.
// Below one part the list is the root alone; from one part upwards it holds
// one hash per started part, plus the empty trailing part when the size is an
// exact multiple of the part size (same rule as HashLib CED2K::FromBytes).
constexpr std::uint64_t Ed2kExpectedPartHashCount(std::uint64_t nSize) noexcept
{
	return nSize < kEd2kHashsetPartSize ? 1 : nSize / kEd2kHashsetPartSize + 1;
}

// True when a hashset of nCount part hashes can verify a file of this size
// part by part. A root-only list (one hash) is not enough once the file
// spans a full part, so it must not open the block gate.
constexpr bool Ed2kPartHashsetComplete(std::uint64_t nSize, std::uint64_t nCount) noexcept
{
	return Ed2kSizeNeedsPartHashset(nSize) ? nCount == Ed2kExpectedPartHashCount(nSize) : nCount != 0;
}

// HASHSETANSWER and HASHSETANSWER2 carry a 16-bit part count. A saved
// root-only hashset for a multipart file cannot be sent as an empty list.
constexpr bool Ed2kHashsetCanAnswer(std::uint64_t nSize, std::uint64_t nCount) noexcept
{
	return nSize != 0 && nSize != kEd2kHashsetSizeUnknown &&
	       nCount <= UINT16_MAX && nCount == Ed2kExpectedPartHashCount(nSize);
}

// True when a hashset payload of nBytes has the exact size of a complete
// hashset for a file of this size. Sizes that need no part hashset accept
// any payload, as before (an empty one installs the root alone).
constexpr bool Ed2kPartHashsetPayloadComplete(std::uint64_t nSize, std::uint64_t nBytes) noexcept
{
	return !Ed2kSizeNeedsPartHashset(nSize) ||
	       nBytes == Ed2kExpectedPartHashCount(nSize) * kEd2kHashsetDigestBytes;
}
