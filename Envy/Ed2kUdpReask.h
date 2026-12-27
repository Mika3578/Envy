//
// Ed2kUdpReask.h
//
// This file is part of Envy.
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <cstdint>

inline bool Ed2kIsBodylessQueueReply(const std::uint8_t* data, std::size_t length) noexcept
{
	return length == 2 && data && data[0] == 0xc5 && (data[1] == 0x92 || data[1] == 0x93);
}

// A legacy UDP queue reply carries neither a file hash nor a request ID.
class Ed2kUdpReask
{
public:
	static constexpr std::uint32_t Window = 20000;

	bool Due(std::uint32_t elapsed, std::uint32_t interval) const noexcept
	{
		return !m_attempted && elapsed < interval && interval - elapsed <= Window;
	}

	void Record(std::uint32_t address, std::uint16_t port, std::uint32_t now, std::uint32_t remaining, bool sent) noexcept
	{
		// A failed socket write still uses this cycle's one UDP attempt.
		m_attempted = true;
		m_address = address;
		m_port = sent ? port : 0;
		m_sentAt = now;
		m_timeout = remaining;
	}

	bool Consume(std::uint32_t address, std::uint16_t port, std::uint32_t now) noexcept
	{
		if (!port || port != m_port || address != m_address || now - m_sentAt >= m_timeout)
			return false;

		m_port = 0;
		return true;
	}

	void Reset() noexcept
	{
		m_attempted = false;
		m_port = 0;
	}

private:
	bool m_attempted = false;
	std::uint32_t m_address = 0;
	std::uint16_t m_port = 0;
	std::uint32_t m_sentAt = 0;
	std::uint32_t m_timeout = 0;
};
