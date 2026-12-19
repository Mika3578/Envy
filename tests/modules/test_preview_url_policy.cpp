// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/PreviewUrlPolicy.h"

#include <cstring>
#include <string>

static std::uint32_t Ipv4(unsigned char a, unsigned char b, unsigned char c, unsigned char d)
{
	const unsigned char octets[4] = { a, b, c, d };
	std::uint32_t n = 0;
	std::memcpy(&n, octets, sizeof(n));
	return n;
}

// G2 preview URLs are plain HTTP by protocol; build them from one scheme
// constant instead of repeating the literal in every case.
static const std::wstring kHttp = L"http://"; // NOSONAR cpp:S5332 - G2 preview URLs are HTTP

static std::wstring Http(const wchar_t* pszRest)
{
	return kHttp + pszRest;
}

static bool test_preview_url_same_host_accepted()
{
	using PreviewUrlPolicy::TargetsHost;
	const std::uint32_t nHit = Ipv4(203, 0, 113, 7);
	return TargetsHost(Http(L"203.0.113.7:6346/gnutella/preview/v1?urn:sha1:ABCD"), nHit) &&
	       TargetsHost(L"HTTP://203.0.113.7/preview.jpg", nHit) /* NOSONAR cpp:S5332 */ &&
	       TargetsHost(Http(L"203.0.113.7:80"), nHit) &&
	       TargetsHost(Http(L"203.0.113.7?x"), nHit);
}

static bool test_preview_url_other_host_rejected()
{
	using PreviewUrlPolicy::TargetsHost;
	const std::uint32_t nHit = Ipv4(203, 0, 113, 7);
	return !TargetsHost(Http(L"127.0.0.1:8080/admin"), nHit) &&
	       !TargetsHost(Http(L"192.168.1.1/cgi-bin/reboot"), nHit) /* NOSONAR cpp:S1313 - LAN target the policy must reject */ &&
	       !TargetsHost(Http(L"203.0.113.8/preview.jpg"), nHit) &&
	       !TargetsHost(Http(L"localhost/"), nHit) &&
	       !TargetsHost(Http(L"example.org/preview.jpg"), nHit);
}

static bool test_preview_url_ambiguous_forms_rejected()
{
	using PreviewUrlPolicy::TargetsHost;
	const std::uint32_t nHit = Ipv4(203, 0, 113, 7);
	return !TargetsHost(L"", nHit) &&
	       !TargetsHost(kHttp, nHit) &&
	       !TargetsHost(L"https://203.0.113.7/p.jpg", nHit) &&
	       !TargetsHost(L"ftp://203.0.113.7/p.jpg", nHit) /* NOSONAR cpp:S5332 - rejected scheme */ &&
	       !TargetsHost(L"//203.0.113.7/p.jpg", nHit) &&
	       !TargetsHost(Http(L"203.0.113.7@127.0.0.1/"), nHit) &&
	       !TargetsHost(Http(L"127.0.0.1@203.0.113.7/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7\\@127.0.0.1/"), nHit) &&
	       !TargetsHost(Http(L"%32%30%33.0.113.7/"), nHit) &&
	       !TargetsHost(Http(L"[::ffff:203.0.113.7]/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.007/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7./"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.256/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7:/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7:0/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7:65536/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7:80x/"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7 /"), nHit) &&
	       !TargetsHost(Http(L"203.0.113.7/a b"), nHit);
}

static bool test_preview_url_keep_matching_helper()
{
	using PreviewUrlPolicy::KeepMatchingPreview;
	const std::uint32_t nHit = Ipv4(203, 0, 113, 7);
	const std::wstring sMatch = Http(L"203.0.113.7:6346/p.jpg");
	return KeepMatchingPreview(sMatch, nHit) == sMatch &&
	       KeepMatchingPreview(Http(L"127.0.0.1/admin"), nHit).empty() &&
	       KeepMatchingPreview(L"", nHit).empty();
}

void register_preview_url_policy_tests(TestSuite& suite)
{
	suite.add_test("preview_url_same_host_accepted", test_preview_url_same_host_accepted);
	suite.add_test("preview_url_other_host_rejected", test_preview_url_other_host_rejected);
	suite.add_test("preview_url_ambiguous_forms_rejected", test_preview_url_ambiguous_forms_rejected);
	suite.add_test("preview_url_keep_matching_helper", test_preview_url_keep_matching_helper);
}

ENVY_REGISTER_TEST_MODULE(register_preview_url_policy_tests);
