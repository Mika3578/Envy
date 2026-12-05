//
// ConnectionPortPolicy.h
//
// Pure decision for the listen port the Connection settings page stores.
// Shared by CConnectionSettingsPage and EnvyTests.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

// Settings.Connection.InPort == 0 means "pick a random port when the network
// starts" (CNetwork::PreRun). While random mode is on, the running session
// holds the port PreRun picked and the settings page shows 0. Storing that 0
// back would read as a port change: the page restarts the network core, which
// picks another random port, on every Apply and OK. The current port is
// therefore kept while random mode stays on; switching random mode on or off,
// or entering a fixed port, stores the requested value.
inline std::uint32_t ConnectionSettingsInPortToStore(bool bWasRandom, bool bRandom, std::uint32_t nCurrentPort,
                                                     std::uint32_t nRequestedPort)
{
	return (bWasRandom && bRandom) ? nCurrentPort : nRequestedPort;
}
