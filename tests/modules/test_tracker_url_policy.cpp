// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/TrackerUrlPolicy.h"

static bool test_lan_and_public_trackers_allowed()
{
	using TrackerUrlPolicy::IsLoopbackHttpTracker;
	return !IsLoopbackHttpTracker(L"http://tracker.example.org:6969/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLoopbackHttpTracker(L"http://192.168.1.10:8080/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLoopbackHttpTracker(L"http://10.0.0.2/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLoopbackHttpTracker(L"https://203.0.113.4/announce") &&
	       !IsLoopbackHttpTracker(L"http://1270.0.0.1.example.org/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLoopbackHttpTracker(L"http://127.example.org/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLoopbackHttpTracker(L"http://0.example.org/announce"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

static bool test_loopback_trackers_rejected()
{
	using TrackerUrlPolicy::IsLoopbackHttpTracker;
	return IsLoopbackHttpTracker(L"http://127.0.0.1:6969/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"http://127.8.9.10/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"HTTP://LOCALHOST:6969/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"http://0.0.0.0/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"http://[::1]:6969/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"http://user@203.0.113.4/announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLoopbackHttpTracker(L"http://127.1/announce"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

void register_tracker_url_policy_tests(TestSuite& suite)
{
	suite.add_test("tracker_lan_and_public_allowed", test_lan_and_public_trackers_allowed);
	suite.add_test("tracker_loopback_rejected", test_loopback_trackers_rejected);
}

ENVY_REGISTER_TEST_MODULE(register_tracker_url_policy_tests);
