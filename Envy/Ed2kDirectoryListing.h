//
// Ed2kDirectoryListing.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// The last whole ED2K part that fits below 4 GiB ends before UINT32_MAX.
constexpr bool Ed2kDirectorySizeAllowed(std::uint64_t size, bool largeFiles) noexcept
{
	constexpr std::uint64_t legacyLimit = 4290048000ull;
	return size != UINT64_MAX && (largeFiles || size <= legacyLimit);
}

struct Ed2kOfferedSize
{
	std::uint64_t primary;
	std::uint32_t high;
};

// Large-file support alone does not guarantee a native UINT64 reader.
// Keep split words for unrecognized clients and for the shared 0x50
// family, which includes older Envy readers that narrow FILESIZE.
constexpr bool Ed2kNativeDirectorySize(std::uint32_t client, std::uint32_t version) noexcept
{
	constexpr std::uint32_t emule = 0, amule = 3, shareaza = 40;
	return version != 0 && (client == emule || client == amule || client == shareaza);
}

constexpr Ed2kOfferedSize Ed2kFileSizeTags(std::uint64_t size, bool nativeSize) noexcept
{
	if (nativeSize)
		return { size, 0 };
	return { static_cast<std::uint32_t>(size), static_cast<std::uint32_t>(size >> 32) };
}
