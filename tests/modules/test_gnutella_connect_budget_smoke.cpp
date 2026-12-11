// SPDX-License-Identifier: AGPL-3.0-or-later
#include "../test_framework.h"
#include "../../Envy/GnutellaConnectBudget.h"

static bool test_gnutella_hub_dial_attempts_caps_burst()
{
	// Historical: freeSlots(3) * ConnectFactor(4) = 12. Policy: min(3, 4) = 3.
	if (GnutellaHubDialAttempts(3, 4, 100) != 3)
		return false;
	if (GnutellaHubDialAttempts(8, 4, 100) != 4)
		return false;
	if (GnutellaHubDialAttempts(0, 4, 100) != 0)
		return false;
	if (GnutellaHubDialAttempts(5, 4, 3) != 2) // MaxConnectingSources-1
		return false;
	if (GnutellaHubDialAttempts(2, 0, 100) != 1) // factor clamped to 1
		return false;
	return true;
}

static bool test_gnutella_host_looks_like_hub()
{
	if (!GnutellaHostLooksLikeHub(0, 300))
		return false;
	if (!GnutellaHostLooksLikeHub(12, 0))
		return false;
	if (GnutellaHostLooksLikeHub(0, 0))
		return false;
	return true;
}

void register_gnutella_connect_budget_smoke_tests(TestSuite& suite)
{
	suite.add_test("gnutella_hub_dial_attempts_caps_burst", test_gnutella_hub_dial_attempts_caps_burst);
	suite.add_test("gnutella_host_looks_like_hub", test_gnutella_host_looks_like_hub);
}

ENVY_REGISTER_TEST_MODULE(register_gnutella_connect_budget_smoke_tests);
