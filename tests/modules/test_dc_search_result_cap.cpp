//
// test_dc_search_result_cap.cpp
//
// Checks the NMDC responder result cap (10 active / 5 passive).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/DCSearchResultCap.h"

static bool test_dc_cap_default_gnutella_limit()
{
	// Settings.Gnutella.MaxHits defaults to 64; NMDC still caps at 10 / 5.
	return DcSearchResultCap(true, 64) == 10 && DcSearchResultCap(false, 64) == 5;
}

static bool test_dc_cap_unlimited_local_setting()
{
	// MaxHits 0 means unlimited locally, never unlimited on NMDC.
	return DcSearchResultCap(true, 0) == 10 && DcSearchResultCap(false, 0) == 5;
}

static bool test_dc_cap_smaller_local_setting_wins()
{
	return DcSearchResultCap(true, 3) == 3 && DcSearchResultCap(false, 3) == 3 &&
	       DcSearchResultCap(false, 5) == 5 && DcSearchResultCap(false, 6) == 5 &&
	       DcSearchResultCap(true, 10) == 10 && DcSearchResultCap(true, 11) == 10;
}

static bool test_dc_cap_never_zero()
{
	// CLocalSearch::Execute treats 0 as unlimited, so the cap must stay positive.
	return DcSearchResultCap(true, -1) == 10 && DcSearchResultCap(false, -1) == 5 &&
	       DcSearchResultCap(true, 1) == 1;
}

void register_dc_search_result_cap_tests(TestSuite& suite)
{
	suite.add_test("dc_search_cap_default_gnutella_limit", test_dc_cap_default_gnutella_limit);
	suite.add_test("dc_search_cap_unlimited_local_setting", test_dc_cap_unlimited_local_setting);
	suite.add_test("dc_search_cap_smaller_local_setting_wins", test_dc_cap_smaller_local_setting_wins);
	suite.add_test("dc_search_cap_never_zero", test_dc_cap_never_zero);
}

ENVY_REGISTER_TEST_MODULE(register_dc_search_result_cap_tests);
