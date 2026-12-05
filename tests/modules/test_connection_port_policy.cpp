//
// test_connection_port_policy.cpp
//
// Listen-port decision of the Connection settings page (ConnectionPortPolicy.h).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/ConnectionPortPolicy.h"

/// Random mode kept on: the port the session picked is kept, so Apply/OK do
/// not restart the network core with a new random port.
static bool test_random_kept_keeps_current_port()
{
	if (ConnectionSettingsInPortToStore(true, true, 44537u, 0u) != 44537u)
		return false;
	// Network not started yet: no port was picked, 0 stays.
	return ConnectionSettingsInPortToStore(true, true, 0u, 0u) == 0u;
}

/// Random mode switched on: 0 is stored, the restart picks a random port.
static bool test_random_switched_on_stores_zero()
{
	return ConnectionSettingsInPortToStore(false, true, 6480u, 0u) == 0u;
}

/// Random mode switched off: the fixed port is stored; the session's random
/// port typed back in leaves the port unchanged.
static bool test_random_switched_off_stores_fixed_port()
{
	if (ConnectionSettingsInPortToStore(true, false, 44537u, 6480u) != 6480u)
		return false;
	return ConnectionSettingsInPortToStore(true, false, 44537u, 44537u) == 44537u;
}

/// Fixed port kept or changed: the requested port is stored.

/// Numeric port unchanged while the random/fixed mode flips: the store still
/// follows mode rules (keep current while random stays on; store 0 when random
/// turns on; store the typed fixed port when random turns off).
static bool test_mode_flip_same_numeric_port()
{
	if (ConnectionSettingsInPortToStore(true, false, 44537u, 44537u) != 44537u)
		return false;
	if (ConnectionSettingsInPortToStore(false, true, 44537u, 0u) != 0u)
		return false;
	return ConnectionSettingsInPortToStore(true, true, 44537u, 44537u) == 44537u;
}

static bool test_fixed_port_stores_request()
{
	if (ConnectionSettingsInPortToStore(false, false, 6480u, 6480u) != 6480u)
		return false;
	return ConnectionSettingsInPortToStore(false, false, 6480u, 6346u) == 6346u;
}

void register_connection_port_policy_tests(TestSuite& suite)
{
	suite.add_test("ConnectionPortPolicy: random kept keeps current port", test_random_kept_keeps_current_port);
	suite.add_test("ConnectionPortPolicy: random switched on stores zero", test_random_switched_on_stores_zero);
	suite.add_test("ConnectionPortPolicy: random switched off stores fixed port", test_random_switched_off_stores_fixed_port);
	suite.add_test("ConnectionPortPolicy: mode flip keeps numeric-port rules", test_mode_flip_same_numeric_port);
	suite.add_test("ConnectionPortPolicy: fixed port stores request", test_fixed_port_stores_request);
}

ENVY_REGISTER_TEST_MODULE(register_connection_port_policy_tests);
