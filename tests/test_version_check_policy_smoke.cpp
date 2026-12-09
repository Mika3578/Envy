// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Smoke tests for VersionCheckPolicy (#535). No network / MFC.
//
#include "test_framework.h"
#include "../Envy/VersionCheckPolicy.h"

struct ProfileText
{
	std::wstring value = L"cached";

	void Empty() { value.clear(); }
};

static bool test_legacy_update_profile_migration()
{
	struct
	{
		bool UpdateCheck = true;
		unsigned int NextCheck = 123;
		ProfileText Quote;
		ProfileText UpgradeVersion, UpgradeFile, UpgradeSize, UpgradeDate;
		ProfileText UpgradeSHA1, UpgradeTiger, UpgradePrompt, UpgradeSources;
	} profile;

	// A repeated migration must also leave unrelated profile data intact.
	for (int run = 0; run < 2; ++run)
	{
		DisableLegacyVersionCheck(profile);
		if (profile.UpdateCheck || profile.NextCheck != 123 || profile.Quote.value != L"cached" ||
			!profile.UpgradeVersion.value.empty() || !profile.UpgradeFile.value.empty() ||
			!profile.UpgradeSize.value.empty() || !profile.UpgradeDate.value.empty() ||
			!profile.UpgradeSHA1.value.empty() || !profile.UpgradeTiger.value.empty() ||
			!profile.UpgradePrompt.value.empty() || !profile.UpgradeSources.value.empty())
			return false;
	}
	return true;
}

void register_version_check_policy_tests(TestSuite& suite)
{
	suite.add_test("legacy_update_profile_migration", test_legacy_update_profile_migration);
}

ENVY_REGISTER_TEST_MODULE(register_version_check_policy_tests);
