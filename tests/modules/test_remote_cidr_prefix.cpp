//
// test_remote_cidr_prefix.cpp
//
// Checks the strict CIDR prefix parse used by Remote access lists.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/RemoteCidrPrefix.h"

static bool test_cidr_prefix_valid_range()
{
	return ParseRemoteCidrPrefix(L"0") == 0 && ParseRemoteCidrPrefix(L"8") == 8 &&
	       ParseRemoteCidrPrefix(L"24") == 24 && ParseRemoteCidrPrefix(L"32") == 32;
}

static bool test_cidr_prefix_rejects_empty_and_null()
{
	return ParseRemoteCidrPrefix(L"") == -1 && ParseRemoteCidrPrefix(nullptr) == -1;
}

static bool test_cidr_prefix_rejects_out_of_range()
{
	return ParseRemoteCidrPrefix(L"33") == -1 && ParseRemoteCidrPrefix(L"99") == -1 &&
	       ParseRemoteCidrPrefix(L"100") == -1 && ParseRemoteCidrPrefix(L"4294967304") == -1;
}

static bool test_cidr_prefix_rejects_junk()
{
	return ParseRemoteCidrPrefix(L"not-a-number") == -1 && ParseRemoteCidrPrefix(L"24x") == -1 &&
	       ParseRemoteCidrPrefix(L"-1") == -1 && ParseRemoteCidrPrefix(L"+8") == -1 &&
	       ParseRemoteCidrPrefix(L" 8") == -1 && ParseRemoteCidrPrefix(L"8 ") == -1 &&
	       ParseRemoteCidrPrefix(L"08") == -1 && ParseRemoteCidrPrefix(L"032") == -1;
}

void register_remote_cidr_prefix_tests(TestSuite& suite)
{
	suite.add_test("remote_cidr_prefix_valid_range", test_cidr_prefix_valid_range);
	suite.add_test("remote_cidr_prefix_rejects_empty_and_null", test_cidr_prefix_rejects_empty_and_null);
	suite.add_test("remote_cidr_prefix_rejects_out_of_range", test_cidr_prefix_rejects_out_of_range);
	suite.add_test("remote_cidr_prefix_rejects_junk", test_cidr_prefix_rejects_junk);
}

ENVY_REGISTER_TEST_MODULE(register_remote_cidr_prefix_tests);
