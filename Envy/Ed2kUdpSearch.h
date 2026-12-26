//
// Ed2kUdpSearch.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>
#include <vector>

// The transfer lock is released before the socket call. Retain only values
// and recheck the download identity and timestamp under the lock after send.
template<typename Hash>
struct Ed2kUdpSourceBatch
{
	struct Entry
	{
		std::uint32_t serial;
		Hash hash;
		std::uint32_t previous;
	};
	std::vector<Entry> entries;
	std::uint32_t sentAt = 0;

	template<typename Find>
	void Apply(Find find)
	{
		for (const auto& entry : entries)
		{
			auto* download = find(entry.serial);
			if (download && download->m_tLastED2KGlobal == entry.previous &&
			    validAndEqual(download->m_oED2K, entry.hash))
				download->m_tLastED2KGlobal = sentAt;
		}
		entries.clear();
	}
};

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
