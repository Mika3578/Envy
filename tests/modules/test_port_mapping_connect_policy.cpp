//
// test_port_mapping_connect_policy.cpp
//
// ED2K server login deferral while UPnP maps the listen port
// (PortMappingConnectPolicy.h).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/PortMappingConnectPolicy.h"

/// Live run: the login started at bind time and got a LowID at +4 s; the
/// mapping succeeded at +13 s. The login now waits while mapping is pending.
static bool test_pending_mapping_defers_login()
{
	const std::uint32_t tStart = 1000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart, PortMappingProgress::Pending))
		return false;
	return PortMappingDefersServerLogin(true, tStart, tStart + 13000u, PortMappingProgress::Pending);
}

/// A mapping result releases the login at once, success or final failure.
static bool test_result_releases_login()
{
	if (PortMappingDefersServerLogin(true, 1000u, 2000u, PortMappingProgress::Mapped))
		return false;
	return !PortMappingDefersServerLogin(true, 1000u, 2000u, PortMappingProgress::GaveUp);
}

/// The wait is bounded, so a mapping that never answers cannot block ED2K.
static bool test_wait_is_bounded()
{
	const std::uint32_t tStart = 5000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS - 1u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS, PortMappingProgress::Pending);
}

/// UPnP disabled, or no mapping attempt for this listen port: no wait.
static bool test_no_mapping_no_wait()
{
	if (PortMappingDefersServerLogin(false, 1000u, 1000u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, 0u, 1000u, PortMappingProgress::Pending);
}

/// A failed UPnP method with a remaining fallback tier stays Pending so the
/// login keeps waiting; only the last-tier failure releases it.
static bool test_fallback_tier_keeps_pending()
{
	if (PortMappingProgressFromUPnP(false, false) != PortMappingProgress::Pending)
		return false;
	if (PortMappingProgressFromUPnP(true, false) != PortMappingProgress::Mapped)
		return false;
	if (PortMappingProgressFromUPnP(false, true) != PortMappingProgress::GaveUp)
		return false;
	return PortMappingDefersServerLogin(true, 1000u, 5000u, PortMappingProgressFromUPnP(false, false));
}

/// GetTickCount wraps after about 49.7 days; the elapsed time still counts.
static bool test_tick_wrap()
{
	const std::uint64_t tStart = 0xFFFFF000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart + 0x2000u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS + 1u, PortMappingProgress::Pending);
}

// A later refresh must not reopen the startup wait when the low 32 bits
// of uptime return to the value recorded at bind time.
static bool test_refresh_after_tick_wrap_does_not_defer_login()
{
	const std::uint64_t now = (std::uint64_t{ 1 } << 32) + 1500u;
	return !PortMappingDefersServerLogin(true, 1000u, now, PortMappingProgress::Pending);
}

static bool test_mapping_result_matches_the_bound_port()
{
	return PortMappingMatchesListener(4662u, 4662u)
	    && !PortMappingMatchesListener(4662u, 4663u)
	    && !PortMappingMatchesListener(4662u, 0u)
	    && !PortMappingMatchesListener(0u, 4662u)
	    && !PortMappingMatchesListener(0u, 0u);
}

static bool test_queued_mapping_ignores_previous_discovery_result()
{
	return PortMappingProgressFromUPnP(true, false, true) == PortMappingProgress::Pending
	    && PortMappingProgressFromUPnP(false, true, true) == PortMappingProgress::Pending;
}

void register_port_mapping_connect_policy_tests(TestSuite& suite)
{
	suite.add_test("PortMappingConnectPolicy: queued mapping waits for its own discovery", test_queued_mapping_ignores_previous_discovery_result);
	suite.add_test("PortMappingConnectPolicy: result belongs to active listener", test_mapping_result_matches_the_bound_port);
	suite.add_test("PortMappingConnectPolicy: no second wait after wrap", test_refresh_after_tick_wrap_does_not_defer_login);
	suite.add_test("PortMappingConnectPolicy: pending mapping defers login", test_pending_mapping_defers_login);
	suite.add_test("PortMappingConnectPolicy: result releases login", test_result_releases_login);
	suite.add_test("PortMappingConnectPolicy: wait is bounded", test_wait_is_bounded);
	suite.add_test("PortMappingConnectPolicy: no mapping no wait", test_no_mapping_no_wait);
	suite.add_test("PortMappingConnectPolicy: fallback tier keeps pending", test_fallback_tier_keeps_pending);
	suite.add_test("PortMappingConnectPolicy: tick wrap", test_tick_wrap);
}

ENVY_REGISTER_TEST_MODULE(register_port_mapping_connect_policy_tests);
