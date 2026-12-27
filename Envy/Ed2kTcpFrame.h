//
// Ed2kTcpFrame.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>
#include <cstring>

// The length field counts the opcode and payload, excluding the protocol and length itself.
inline constexpr std::uint32_t ED2K_TCP_FRAME_HEADER_SIZE = 6;

template<typename Buffer>
bool Ed2kAppendTcpFrame(Buffer& output, std::uint8_t protocol, std::uint8_t opcode, const void* payload, std::uint32_t length) noexcept
{
	if ((length && !payload) || length > UINT32_MAX - ED2K_TCP_FRAME_HEADER_SIZE)
		return false;

	// Reserve once before publishing any bytes. Growth can move the backing store.
	const std::uint32_t total = ED2K_TCP_FRAME_HEADER_SIZE + length;
	if (output.m_nLength > UINT32_MAX - total || !output.EnsureBuffer(total))
		return false;

	const std::uint32_t wireLength = length + 1;
	auto* frame = output.GetDataEnd();
	frame[0] = protocol;
	frame[1] = static_cast<std::uint8_t>(wireLength);
	frame[2] = static_cast<std::uint8_t>(wireLength >> 8);
	frame[3] = static_cast<std::uint8_t>(wireLength >> 16);
	frame[4] = static_cast<std::uint8_t>(wireLength >> 24);
	frame[5] = opcode;
	if (length)
		std::memcpy(frame + ED2K_TCP_FRAME_HEADER_SIZE, payload, length);
	output.m_nLength += total;
	return true;
}
