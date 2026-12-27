// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include <cstdint>

enum class Ed2kServerImport
{
	Skip,
	MetadataOnly,
	Full
};

// A server status request is scoped to one host cache entry and is never
// serialized. Other UDP traffic can clear the host's general ACK timer.
struct Ed2kUdpStatusRequest
{
	static constexpr std::uint32_t MinimumReplyBytes = 12;

	static constexpr std::uint16_t UdpPort(std::uint16_t tcp) noexcept
	{
		return tcp != 0 && tcp <= 65531u ? static_cast<std::uint16_t>(tcp + 4u) : 0;
	}

	bool Consume(std::uint32_t key, std::uint16_t tcp, std::uint16_t udp, std::uint64_t now) noexcept
	{
		if (!challenge || challenge != key || !udp || udp != port || udp != UdpPort(tcp) || now > deadline)
			return false;
		*this = {};
		return true;
	}

	// Late datagrams cannot clear a timeout before host pruning accounts for it.
	bool Expire(std::uint64_t now) noexcept
	{
		if (!challenge || now <= deadline)
			return false;
		*this = {};
		return true;
	}

	Ed2kServerImport ImportPolicy(std::uint16_t tcp, std::uint16_t incoming, std::uint64_t statusUntil,
	                              std::uint64_t now) const noexcept
	{
		const bool fresh = statusUntil && now <= statusUntil;
		if (tcp != incoming && (fresh || (challenge && now <= deadline)))
			return Ed2kServerImport::Skip;
		return fresh ? Ed2kServerImport::MetadataOnly : Ed2kServerImport::Full;
	}

	std::uint64_t deadline = 0;
	std::uint32_t challenge = 0;
	std::uint16_t port = 0;
};
