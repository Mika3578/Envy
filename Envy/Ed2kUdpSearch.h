//
// Ed2kUdpSearch.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

constexpr std::uint16_t Ed2kSearchUdpPort(std::uint16_t tcpPort) noexcept
{
	return tcpPort && tcpPort <= UINT16_MAX - 4 ? static_cast<std::uint16_t>(tcpPort + 4) : 0;
}

// Send takes ownership and can recycle the packet before returning. Only
// a complete socket send can establish a new request for this server.
template<typename Packet, typename Send>
std::uint8_t Ed2kSendUdpSearch(Packet* packet, Send send)
{
	if (!packet)
		return 0;

	const std::uint8_t opcode = packet->m_nType;
	return send(packet) ? opcode : 0;
}
