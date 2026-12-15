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

#include <cstdint>

constexpr std::uint32_t PORT_MAPPING_LOGIN_WAIT_MS = 40u * 1000u;

enum class PortMappingProgress
{
	Pending, // discovery or a fallback method is still running
	Mapped,  // the listen port is mapped
	GaveUp   // every mapping method failed
};

// TRI_TRUE -> Mapped. TRI_FALSE after the last UPnP tier -> GaveUp. A failure
// that still has a fallback tier left stays Pending so the login keeps waiting.
inline PortMappingProgress PortMappingProgressFromUPnP(bool bMapped, bool bFailedFinalTier)
{
	if (bMapped)
		return PortMappingProgress::Mapped;
	if (bFailedFinalTier)
		return PortMappingProgress::GaveUp;
	return PortMappingProgress::Pending;
}

// tWaitStart is the tick at which mapping started for the current listen port,
// 0 when no mapping attempt belongs to it. Tick wrap-around is handled by the
// unsigned difference.
inline bool PortMappingDefersServerLogin(bool bMappingEnabled, std::uint32_t tWaitStart, std::uint32_t tNow,
                                         PortMappingProgress eProgress)
{
	if (!bMappingEnabled || tWaitStart == 0 || eProgress != PortMappingProgress::Pending)
		return false;
	return static_cast<std::uint32_t>(tNow - tWaitStart) < PORT_MAPPING_LOGIN_WAIT_MS;
}
