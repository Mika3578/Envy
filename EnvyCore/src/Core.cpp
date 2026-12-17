//
// Core.cpp
//
// EnvyCore lifecycle implementation (portable C++20).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "envycore/core.hpp"

namespace envy::core
{
namespace
{
bool g_bInitialized = false;
} // namespace

bool Initialize() noexcept
{
	g_bInitialized = true;
	return true;
}

void Shutdown() noexcept
{
	g_bInitialized = false;
}

bool IsInitialized() noexcept
{
	return g_bInitialized;
}

} // namespace envy::core
