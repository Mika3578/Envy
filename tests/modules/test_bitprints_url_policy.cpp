// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/BitprintsUrlPolicy.h"

static bool test_retired_bitprints_hosts()
{
	using BitprintsUrlPolicy::Allows;
	return !Allows(L"https://getenvy.com/(URN)") &&
		   !Allows(L"HTTPS://Bitprints.GETENVY.CoM:8080/(SHA1)") &&
		   !Allows(L"https://deep.lookup.getenvy.com./(NAME)") &&
		   !Allows(L"https://getenvy.com?hash=(TTH)");
}

static bool test_bitprints_host_boundaries()
{
	using BitprintsUrlPolicy::Allows;
	return Allows(L"https://notgetenvy.com/(URN)") &&
		   Allows(L"https://bitprints.getenvy.com.example.org/(SHA1)") &&
		   Allows(L"https://example.org/getenvy.com?ref=bitprints.getenvy.com&name=(NAME)") &&
		   Allows(L"https://xn--bcher-kva.example./(URN)") &&
		   Allows(L"HTTP://127.0.0.1:8080/(SHA1)") &&
		   Allows(L"https://[2001:db8::1]:8443/(URN)");
}

static bool test_bitprints_ambiguous_authorities()
{
	using BitprintsUrlPolicy::Allows;
	return !Allows(L"") &&
		   !Allows(L"//example.org/(URN)") &&
		   !Allows(L"https:///example.org/(URN)") &&
		   !Allows(L"https://user@example.org/(URN)") &&
		   !Allows(L"https://%65xample.org/(URN)") &&
		   !Allows(L"https://example.org\\path") &&
		   !Allows(L"https://exa\tmple.org/(URN)") &&
		   !Allows(L"https://example\u3002org/(URN)") &&
		   !Allows(L"https://(NAME).example.org/(URN)") &&
		   !Allows(L"https://example.org:65536/(URN)");
}

void register_bitprints_url_policy_tests(TestSuite& suite)
{
	suite.add_test("bitprints_retired_hosts", test_retired_bitprints_hosts);
	suite.add_test("bitprints_host_boundaries", test_bitprints_host_boundaries);
	suite.add_test("bitprints_ambiguous_authorities", test_bitprints_ambiguous_authorities);
}

ENVY_REGISTER_TEST_MODULE(register_bitprints_url_policy_tests);
