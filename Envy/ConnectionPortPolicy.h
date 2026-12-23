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

// The network worker can choose a port after this page opens or after Apply.
// Keep that port until the user changes the displayed port or its selection mode.
inline std::uint32_t ConnectionSettingsInPortToStore(bool bWasRandom, bool bRandom, std::uint32_t nCurrentPort,
                                                     std::uint32_t nAppliedPort, std::uint32_t nRequestedPort)
{
	return (bWasRandom == bRandom && nAppliedPort == nRequestedPort) ? nCurrentPort : nRequestedPort;
}

// Decide from the settings page snapshot. The network worker can select the
// session port between Apply and OK, even while the dialog is still open.
inline bool ConnectionListenerChanged(std::uint32_t currentPort, std::uint32_t requestedPort,
                                      bool addressChanged, bool bindingChanged) noexcept
{
	return currentPort != requestedPort || addressChanged || bindingChanged;
}
