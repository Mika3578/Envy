//
// packet_framing.hpp
//
// Portable inbound packet length / framing predicates (no network / Win32 / MFC).
// Characterization twin of Envy/PacketLengthValidate.h for the EnvyCore seam (#91).
// Wire-format impact: none — predicates only; no encode/decode changes.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <cstdint>

namespace envy::core::framing
{

// ED2K TCP framing: nLength counts the type byte, so valid packets need
// nLength >= 1. Reject before callers do "nLength - 1" arithmetic.
inline bool Ed2kTcpPacketLengthOk(
	std::uint32_t nBufferLength,
	std::uint32_t nHeaderSize,
	std::uint32_t nLength) noexcept
{
	if (nBufferLength < nHeaderSize)
		return false;

	if (nLength < 1u)
		return false;

	return (nLength - 1u) <= (nBufferLength - nHeaderSize);
}

// BitTorrent wire framing helpers (length-prefix semantics).
inline bool BtExtensionPayloadLengthOk(std::uint32_t nLength) noexcept
{
	return nLength >= 2u;
}

inline bool BtIsKeepAliveLength(std::uint32_t nLength) noexcept
{
	return nLength == 0u;
}

// Cap for BitTorrent TCP message length-prefix (#81).
inline constexpr std::uint32_t kBtPacketLengthMax = 16u * 1024u * 1024u;

inline bool BtPacketLengthOk(std::uint32_t nLength) noexcept
{
	return nLength >= 1u && nLength <= kBtPacketLengthMax;
}

inline bool BtShouldRemoveSizeMarkerAfterPeek(
	bool bReturningKeepAlive,
	std::uint32_t nLength) noexcept
{
	return !bReturningKeepAlive || BtIsKeepAliveLength(nLength);
}

// Decode a big-endian BitTorrent length-prefix from the first four bytes.
// Returns false when fewer than 4 bytes are available (corrupt / truncated).
inline bool BtReadLengthPrefix(
	const std::uint8_t* pData,
	std::size_t nAvailable,
	std::uint32_t& nLengthOut) noexcept
{
	if (pData == nullptr || nAvailable < 4u)
		return false;

	nLengthOut =
		(static_cast<std::uint32_t>(pData[0]) << 24) |
		(static_cast<std::uint32_t>(pData[1]) << 16) |
		(static_cast<std::uint32_t>(pData[2]) << 8) |
		static_cast<std::uint32_t>(pData[3]);
	return true;
}

// True when a BT frame with the given length-prefix cannot yet be consumed
// from nAvailable bytes (header + optional body), or when the length is
// corrupt (non-keep-alive outside [1, max]).
inline bool BtFrameIsCorruptOrIncomplete(
	std::uint32_t nLengthPrefix,
	std::size_t nAvailableAfterPrefix) noexcept
{
	if (BtIsKeepAliveLength(nLengthPrefix))
		return false;

	if (!BtPacketLengthOk(nLengthPrefix))
		return true;

	return nAvailableAfterPrefix < static_cast<std::size_t>(nLengthPrefix);
}

} // namespace envy::core::framing
