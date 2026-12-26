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
	if (ConnectionSettingsInPortToStore(true, true, 44537u, 0u, 0u) != 44537u)
		return false;
	// Network not started yet: no port was picked, 0 stays.
	return ConnectionSettingsInPortToStore(true, true, 0u, 0u, 0u) == 0u;
}

/// Random mode switched on: 0 is stored, the restart picks a random port.
static bool test_random_switched_on_stores_zero()
{
	return ConnectionSettingsInPortToStore(false, true, 6480u, 6480u, 0u) == 0u;
}

/// Random mode switched off: the fixed port is stored; the session's random
/// port typed back in leaves the port unchanged.
static bool test_random_switched_off_stores_fixed_port()
{
	if (ConnectionSettingsInPortToStore(true, false, 44537u, 0u, 6480u) != 6480u)
		return false;
	return ConnectionSettingsInPortToStore(true, false, 44537u, 0u, 44537u) == 44537u;
}

/// Numeric port unchanged while the random/fixed mode flips: the store still
/// follows mode rules (keep current while random stays on; store 0 when random
/// turns on; store the typed fixed port when random turns off).
static bool test_mode_flip_same_numeric_port()
{
	if (ConnectionSettingsInPortToStore(true, false, 44537u, 0u, 44537u) != 44537u)
		return false;
	if (ConnectionSettingsInPortToStore(false, true, 44537u, 44537u, 0u) != 0u)
		return false;
	return ConnectionSettingsInPortToStore(true, true, 44537u, 0u, 0u) == 44537u;
}

/// Fixed port kept or changed: the requested port is stored.
static bool test_fixed_port_stores_request()
{
	if (ConnectionSettingsInPortToStore(false, false, 6480u, 6480u, 6480u) != 6480u)
		return false;
	return ConnectionSettingsInPortToStore(false, false, 6480u, 6480u, 6346u) == 6346u;
}

// Apply turns on random mode. Whether PreRun has picked a port yet or not,
// OK must leave the session alone.
static bool test_apply_then_ok_restarts_once()
{
	const auto applied = ConnectionSettingsInPortToStore(false, true, 6480u, 6480u, 0u);
	if (!ConnectionListenerChanged(6480u, applied, false, false))
		return false;
	for (const auto current : { 0u, 44537u })
	{
		const auto saved = ConnectionSettingsInPortToStore(true, true, current, 0u, 0u);
		if (ConnectionListenerChanged(current, saved, false, false))
			return false;
	}
	return true;
}

static bool test_random_port_does_not_mask_listener_changes()
{
	const auto port = ConnectionSettingsInPortToStore(true, true, 44537u, 0u, 0u);
	return ConnectionListenerChanged(44537u, port, true, false) &&
	       ConnectionListenerChanged(44537u, port, false, true) &&
	       !ConnectionListenerChanged(44537u, port, false, false);
}

// Apply requests a fixed port. If the bind fails and the network picks a
// fallback, OK on the same settings page must keep that running session.
static bool test_fixed_port_fallback_survives_apply_then_ok()
{
	const auto fallback = 44537u;
	const auto requested = 6480u;
	const auto saved = ConnectionSettingsInPortToStore(false, false, fallback, requested, requested);
	return !ConnectionListenerChanged(fallback, saved, false, false) &&
	       ConnectionSettingsInPortToStore(false, false, fallback, requested, 6346u) == 6346u;
}

void register_connection_port_policy_tests(TestSuite& suite)
{
	suite.add_test("ConnectionPortPolicy: fixed port fallback survives Apply and OK", test_fixed_port_fallback_survives_apply_then_ok);
	suite.add_test("ConnectionPortPolicy: Apply then OK restarts once", test_apply_then_ok_restarts_once);
	suite.add_test("ConnectionPortPolicy: host or binding change restarts", test_random_port_does_not_mask_listener_changes);
	suite.add_test("ConnectionPortPolicy: random kept keeps current port", test_random_kept_keeps_current_port);
	suite.add_test("ConnectionPortPolicy: random switched on stores zero", test_random_switched_on_stores_zero);
	suite.add_test("ConnectionPortPolicy: random switched off stores fixed port", test_random_switched_off_stores_fixed_port);
	suite.add_test("ConnectionPortPolicy: mode flip keeps numeric-port rules", test_mode_flip_same_numeric_port);
	suite.add_test("ConnectionPortPolicy: fixed port stores request", test_fixed_port_stores_request);
}

ENVY_REGISTER_TEST_MODULE(register_connection_port_policy_tests);
