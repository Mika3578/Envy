// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/WebCacheUrlPolicy.h"

static bool test_public_cache_urls_allowed()
{
	using WebCacheUrlPolicy::IsLocalOrPrivateTarget;
	return !IsLocalOrPrivateTarget(L"http://gwc.example.org/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://203.0.113.9:8080/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://172.32.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://192.169.1.1/gwc.php"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

static bool test_local_and_private_cache_urls_rejected()
{
	using WebCacheUrlPolicy::IsLocalOrPrivateTarget;
	return IsLocalOrPrivateTarget(L"http://127.0.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://127.1.2.3:8080/") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://10.0.0.5/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://172.16.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://172.31.255.255/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://192.168.1.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://169.254.10.10/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://0.0.0.0/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"HTTP://LocalHost/gwc.php"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

static bool test_malformed_cache_urls_rejected()
{
	using WebCacheUrlPolicy::IsLocalOrPrivateTarget;
	return IsLocalOrPrivateTarget(L"") &&
	       IsLocalOrPrivateTarget(L"http://") && // NOSONAR cpp:S5332 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://user@203.0.113.9/") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://192.168.1.1@203.0.113.9/") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://[::1]/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://192.168.1.256/") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://192.168.1/") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://192.168.1.1 /"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

static bool test_trailing_dot_and_non_ascii_hosts_rejected()
{
	using WebCacheUrlPolicy::IsLocalOrPrivateTarget;
	return IsLocalOrPrivateTarget(L"http://localhost./announce") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://LOCALHOST.:80/x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://127.0.0.1./x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://10.0.0.1../x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://localhost../x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://10.0.0.1./x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://\uff11\uff10.0.0.1/x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://127\u30020\u30020\u30021/x") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://cache.example.org./x"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

static bool test_ambiguous_numeric_hosts_and_ports_rejected()
{
	using WebCacheUrlPolicy::IsLocalOrPrivateTarget;
	return IsLocalOrPrivateTarget(L"http://203.0.113.9:80:127.0.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://203.0.113.9:/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://203.0.113.9:0/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://203.0.113.9:65536/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://0127.0.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://012.0.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://0x7f.0.0.1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://0x7f000001/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       IsLocalOrPrivateTarget(L"http://1..2.3/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://203.0.113.9:8080/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://203.0.113.9:1/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://203.0.113.9:65535/gwc.php") && // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
	       !IsLocalOrPrivateTarget(L"http://0x.example.org/gwc.php"); // NOSONAR cpp:S5332 cpp:S1313 - test input, no request is made
}

void register_webcache_url_policy_tests(TestSuite& suite)
{
	suite.add_test("webcache_public_urls_allowed", test_public_cache_urls_allowed);
	suite.add_test("webcache_local_private_urls_rejected", test_local_and_private_cache_urls_rejected);
	suite.add_test("webcache_malformed_urls_rejected", test_malformed_cache_urls_rejected);
	suite.add_test("webcache_trailing_dot_non_ascii_rejected", test_trailing_dot_and_non_ascii_hosts_rejected);
	suite.add_test("webcache_ambiguous_numeric_and_port_rejected", test_ambiguous_numeric_hosts_and_ports_rejected);
}

ENVY_REGISTER_TEST_MODULE(register_webcache_url_policy_tests);
