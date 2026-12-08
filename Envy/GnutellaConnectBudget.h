//
// GnutellaConnectBudget.h
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Dial budget helpers for G1/G2 hub neighbour selection. Kept header-only so
// EnvyTests can cover the policy without the MFC neighbour stack.
//

#pragma once

#include <algorithm>
#include <cstdint>

// Settings.Gnutella.ConnectFactor is "hosts simultaneously tried when connecting
// to a single hub". Multiplying it by every free hub slot opens a large burst
// of sockets on a cold cache (many leaves), which floods the log with
// NEEDAPEER / "not a hub" closes without improving hub acquisition.
inline std::uint32_t GnutellaHubDialAttempts(std::uint32_t nFreeHubSlots,
                                             std::uint32_t nConnectFactor, std::uint32_t nMaxConnectingSources) noexcept
{
	if (nFreeHubSlots == 0)
		return 0;
	const std::uint32_t nFactor = (std::max)(nConnectFactor, 1u);
	// One Maintain tick: at most ConnectFactor simultaneous dials, never more
	// than the remaining hub demand or the global connecting-source budget.
	std::uint32_t nAttempt = (std::min)(nFreeHubSlots, nFactor);
	if (nMaxConnectingSources > 1)
		nAttempt = (std::min)(nAttempt, nMaxConnectingSources - 1u);
	return nAttempt;
}

// Prefer cache entries that already advertised hub/ultrapeer leaf capacity.
// Unknown topology (both zero) stays eligible in a later pass; never ban a host
// solely for being a leaf.
inline bool GnutellaHostLooksLikeHub(std::uint32_t nUserCount,
                                     std::uint32_t nUserLimit) noexcept
{
	return nUserLimit > 0 || nUserCount > 0;
}
