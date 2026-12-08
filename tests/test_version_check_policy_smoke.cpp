// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Smoke tests for VersionCheckPolicy (#535). No network / MFC.
//
#include "test_framework.h"
#include "../Envy/VersionCheckPolicy.h"

static bool test_automatic_updates_disabled_by_default()
{
	return VersionCheckAutomaticUpdatesEnabledByDefault() == false;
}

static bool test_network_requests_blocked()
{
	return VersionCheckNetworkRequestsAllowed() == false;
}

static bool test_sha1_upgrade_authenticity_untrusted()
{
	return VersionCheckSha1UpgradeAuthenticityTrusted() == false;
}

static bool test_stored_auto_check_force_disabled()
{
	return VersionCheckForceDisableStoredAutoCheck() == true;
}

void register_version_check_policy_tests(TestSuite& suite)
{
	suite.add_test("version_check_automatic_updates_disabled_by_default", test_automatic_updates_disabled_by_default);
	suite.add_test("version_check_network_requests_blocked", test_network_requests_blocked);
	suite.add_test("version_check_sha1_upgrade_authenticity_untrusted", test_sha1_upgrade_authenticity_untrusted);
	suite.add_test("version_check_stored_auto_check_force_disabled", test_stored_auto_check_force_disabled);
}

ENVY_REGISTER_TEST_MODULE(register_version_check_policy_tests);
