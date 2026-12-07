//
// test_ed2k_endpoint_label.cpp
//
// Checks that ED2K LowIDs are labelled by ID and callback server, never as a
// pseudo IPv4 address.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kEndpointLabel.h"

static bool test_lowid_range_matches_edpacket()
{
	return !Ed2kClientIdIsLowId(0) && Ed2kClientIdIsLowId(1) && Ed2kClientIdIsLowId(16777215u) &&
	       !Ed2kClientIdIsLowId(16777216u) && !Ed2kClientIdIsLowId(0xFFFFFFFFu);
}

static bool test_lowid_label_names_server()
{
	const unsigned char pServer[4] = { 203, 0, 113, 7 };
	return Ed2kLowIdLabel(3486138u, pServer, 4661) == L"LowID 3486138 via 203.0.113.7:4661" &&
	       Ed2kLowIdLabel(1u, pServer, 65535) == L"LowID 1 via 203.0.113.7:65535" &&
	       Ed2kLowIdLabel(16777215u, pServer, 1) == L"LowID 16777215 via 203.0.113.7:1";
}

static bool test_lowid_label_without_server()
{
	const unsigned char pZero[4] = { 0, 0, 0, 0 };
	const unsigned char pServer[4] = { 203, 0, 113, 7 };
	return Ed2kLowIdLabel(42u, nullptr, 4661) == L"LowID 42" && Ed2kLowIdLabel(42u, pZero, 4661) == L"LowID 42" &&
	       Ed2kLowIdLabel(42u, pServer, 0) == L"LowID 42";
}

static bool test_lowid_label_is_not_pseudo_ipv4()
{
	// inet_ntoa of LowID 0x0035315A on a little-endian host printed its bytes
	// 90, 49, 53, 0 as a dotted address. The label must carry the decimal ID
	// and the server only, so the whole string is pinned.
	const unsigned char pServer[4] = { 198, 51, 100, 1 };
	const std::wstring sLabel = Ed2kLowIdLabel(0x0035315Au, pServer, 4242);
	return sLabel == L"LowID 3486042 via 198.51.100.1:4242" && sLabel.find(L"90.49") == std::wstring::npos;
}

void register_ed2k_endpoint_label_tests(TestSuite& suite)
{
	suite.add_test("ed2k_endpoint_lowid_range", test_lowid_range_matches_edpacket);
	suite.add_test("ed2k_endpoint_lowid_label_names_server", test_lowid_label_names_server);
	suite.add_test("ed2k_endpoint_lowid_label_without_server", test_lowid_label_without_server);
	suite.add_test("ed2k_endpoint_lowid_label_not_pseudo_ipv4", test_lowid_label_is_not_pseudo_ipv4);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_endpoint_label_tests);
