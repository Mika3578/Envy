//
// PortMappingConnectPolicy.h
//
// Whether an ED2K server login waits for the UPnP port mapping of the current
// listen port. Shared by CNetwork and EnvyTests.
//
// eMule defers its server and Kad connections while its UPnP timeout timer
// (40 s) runs, "in order to not get a LowID by connecting to the servers / kad
// before the ports are opened", and connects once UPnP reports a result or the
// timer fires (emulebb/emulebb srchybrid/EmuleDlg.cpp, StartConnection and
// OnUPnPResult). Envy keeps binding and listening before NAT (D-011) and only
// defers the ED2K server login, the step that hands out the LowID/HighID.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <algorithm>
#include <cstdint>
#include <string_view>
#include <vector>

constexpr std::uint32_t PORT_MAPPING_LOGIN_WAIT_MS = 40u * 1000u;

enum class PortMappingProgress
{
	Pending, // discovery or a fallback method is still running
	Mapped,  // the listen port is mapped
	GaveUp   // every mapping method failed
};

// TRI_TRUE -> Mapped. TRI_FALSE after the last UPnP tier -> GaveUp. A failure
// that still has a fallback tier left stays Pending so the login keeps waiting.
inline PortMappingProgress PortMappingProgressFromUPnP(bool bMapped, bool bFailedFinalTier, bool bMappingQueued = false)
{
	if (bMappingQueued)
		return PortMappingProgress::Pending;
	if (bMapped)
		return PortMappingProgress::Mapped;
	if (bFailedFinalTier)
		return PortMappingProgress::GaveUp;
	return PortMappingProgress::Pending;
}

// Remapping or a late result for another port cannot make this listener reachable.
inline bool PortMappingMatchesListener(std::uint16_t activePort, std::uint16_t mappedPort) noexcept
{
	return activePort != 0 && activePort == mappedPort;
}

// Distinct control URLs can address the same NAT table. Keep rules for the
// active external port until the listener changes or shuts down.
template<typename Mapping, typename Remove>
void CleanOwnedPortMappings(std::vector<Mapping>& mappings, std::uint16_t activePort, Remove remove)
{
	const auto stale = std::remove_if(mappings.begin(), mappings.end(), [&](const Mapping& mapping)
	                                  { return !PortMappingMatchesListener(activePort, mapping.port) && remove(mapping); });
	mappings.erase(stale, mappings.end());
}

inline bool PortMappingEndpointMatches(std::uint16_t requestedPort, long internalPort,
                                       bool sameClient, bool enabled) noexcept
{
	return requestedPort != 0 && internalPort == requestedPort && sameClient && enabled;
}

template<typename Char>
inline bool PortMappingIsOwned(std::basic_string_view<Char> owner, std::basic_string_view<Char> description) noexcept
{
	return !owner.empty() && owner == description;
}

enum class PortMappingProtocol
{
	Tcp,
	Udp
};

struct PortMappingStep
{
	bool usable;
	bool created;
};

// A successful Add followed by a failed read-back still needs rollback.
// Each backend checks ownership again before removing a created entry.
template<typename Map, typename Remove, typename IsCurrent, typename Accept>
bool TryPortMappingPair(PortMappingProtocol first, Map map, Remove remove, IsCurrent isCurrent, Accept accept)
{
	if (!isCurrent())
		return false;

	const auto second = first == PortMappingProtocol::Tcp ? PortMappingProtocol::Udp : PortMappingProtocol::Tcp;
	const auto firstStep = map(first);
	if (firstStep.usable && isCurrent())
	{
		const auto secondStep = map(second);
		if (secondStep.usable && isCurrent() && accept())
			return true;
		if (secondStep.created)
			remove(second);
	}
	if (firstStep.created)
		remove(first);
	return false;
}

// tWaitStart is the tick at which mapping started for the current listen port,
// 0 when no mapping attempt belongs to it. Use the full uptime so a later
// refresh cannot restart this wait when the low 32 bits wrap.
inline bool PortMappingDefersServerLogin(bool bMappingEnabled, std::uint64_t tWaitStart, std::uint64_t tNow,
                                         PortMappingProgress eProgress)
{
	if (!bMappingEnabled || tWaitStart == 0 || eProgress != PortMappingProgress::Pending)
		return false;
	return tNow - tWaitStart < PORT_MAPPING_LOGIN_WAIT_MS;
}
