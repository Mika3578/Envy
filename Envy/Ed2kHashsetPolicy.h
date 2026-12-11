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
