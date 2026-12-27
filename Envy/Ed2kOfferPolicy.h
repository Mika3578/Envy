//
// Ed2kOfferPolicy.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// Classic server policy. Continuing a scan must never shorten the delay after
// a successful publication, even when the previous batch filled the packet.
class Ed2kOfferSchedule
{
public:
	enum class Outcome
	{
		Busy,
		MoreCandidates,
		Published
	};

	static constexpr std::uint32_t Capacity(std::uint32_t limit, std::uint32_t sent) noexcept
	{
		if (sent >= limit)
			return 0;
		const auto remaining = limit - sent;
		return remaining < 200 ? remaining : 200;
	}

	bool Due(std::uint32_t now) const noexcept
	{
		return now - m_last >= m_delay;
	}

	void Record(std::uint32_t now, Outcome outcome) noexcept
	{
		m_last = now;
		m_delay = outcome == Outcome::Published ? 60000u : (outcome == Outcome::MoreCandidates ? 1000u : 15000u);
	}

private:
	std::uint32_t m_last = 0;
	std::uint32_t m_delay = 0;
};

enum class Ed2kOfferSource
{
	Partial,
	Complete,
	Defer
};

// The upload path always selects a matching shared library entry first.
// A blocked or inconsistent match cannot be replaced with a partial offer.
template<typename File, typename Accept>
Ed2kOfferSource Ed2kResolvePartialOffer(std::uint64_t size, const File* complete, Accept accept)
{
	if (!complete)
		return Ed2kOfferSource::Partial;
	if (complete->GetSize() != size || !accept(complete))
		return Ed2kOfferSource::Defer;
	return Ed2kOfferSource::Complete;
}
