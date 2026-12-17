//
// core.hpp
//
// Minimal EnvyCore lifecycle surface (no Win32 / MFC).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include "envycore/version.hpp"

namespace envy::core
{

// Process-local init flag for the portable slice. Not thread-safe by design:
// callers must serialize Initialize/Shutdown (MFC app still owns threading).
bool Initialize() noexcept;
void Shutdown() noexcept;
bool IsInitialized() noexcept;

} // namespace envy::core
