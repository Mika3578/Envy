//
// Ed2kDirectoryListing.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// The last whole ED2K part below 4 GiB ends before UINT32_MAX.
inline constexpr std::uint64_t ED2K_LEGACY_FILE_LIMIT = 441ull * 9728000;

constexpr bool Ed2kSharedSizeAllowed(std::uint64_t size, bool largeFiles) noexcept
{
	return size != 0 && size != UINT64_MAX && (largeFiles || size <= ED2K_LEGACY_FILE_LIMIT);
}

constexpr bool Ed2kServerSizeAllowed(std::uint64_t size, std::uint32_t minimumMiB, bool localLarge, bool serverLarge) noexcept
{
	return Ed2kSharedSizeAllowed(size, localLarge && serverLarge) && size >= minimumMiB * 1048576ull;
}

enum class Ed2kSizeEncoding
{
	Server,
	NativePeer,
	SplitPeer
};

struct Ed2kOfferedSize
{
	std::uint64_t primary;
	std::uint32_t high;
	bool writeHigh;
};

// Large-file support alone does not guarantee a native UINT64 reader.
// Keep split words for unrecognized clients and for the shared 0x50
// family, which includes older Envy readers that narrow FILESIZE.
constexpr bool Ed2kNativeDirectorySize(std::uint32_t client, std::uint32_t version) noexcept
{
	constexpr std::uint32_t emule = 0, amule = 3;
	return version != 0 && (client == emule || client == amule);
}

constexpr Ed2kOfferedSize Ed2kFileSizeTags(std::uint64_t size, Ed2kSizeEncoding encoding) noexcept
{
	if (encoding == Ed2kSizeEncoding::NativePeer)
		return { size, 0, false };

	// Servers expect the high word even when it is zero in the partial part below 4 GiB.
	const auto high = static_cast<std::uint32_t>(size >> 32);
	const bool writeHigh = high != 0 || (encoding == Ed2kSizeEncoding::Server && size > ED2K_LEGACY_FILE_LIMIT);
	return { static_cast<std::uint32_t>(size), high, writeHigh };
}
