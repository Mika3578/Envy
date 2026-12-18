//
// version.hpp
//
// Portable EnvyCore version identifiers (no Win32 / MFC).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

namespace envy::core
{

inline constexpr int kVersionMajor = 0;
inline constexpr int kVersionMinor = 1;
inline constexpr int kVersionPatch = 0;

// Human-readable scaffold version for diagnostics / ctest.
inline constexpr char kVersionString[] = "0.1.0";

} // namespace envy::core
