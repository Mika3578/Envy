//
// test_transfer_capacity_parse.cpp
//
// Regression coverage for connection-capacity text parsing, including
// rejection of trailing characters that are not a unit or parenthetical hint.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/TransferConnectionCapacity.h"

static bool test_capacity_parse_valid()
{
	const auto oBare = TransferConnectionCapacityParseKilobitsText(L"102400");
	const auto oUnit = TransferConnectionCapacityParseKilobitsText(L"  100 mbps");
	const auto oWizard = TransferConnectionCapacityParseKilobitsText(L"102400 kbps    (12.50 MB/s)");
	return oBare.eStatus == TransferConnectionCapacityParseStatus::Ok &&
	       oBare.nKilobitsPerSecond == 102400ull &&
	       oUnit.eStatus == TransferConnectionCapacityParseStatus::Ok &&
	       oUnit.nKilobitsPerSecond == 102400ull &&
	       oWizard.eStatus == TransferConnectionCapacityParseStatus::Ok &&
	       oWizard.nKilobitsPerSecond == 102400ull;
}

static bool test_capacity_parse_empty()
{
	const auto oEmpty = TransferConnectionCapacityParseKilobitsText(L"");
	const auto oSpace = TransferConnectionCapacityParseKilobitsText(L"   ");
	const auto oNull = TransferConnectionCapacityParseKilobitsText(NULL);
	return oEmpty.eStatus == TransferConnectionCapacityParseStatus::Malformed &&
	       oSpace.eStatus == TransferConnectionCapacityParseStatus::Malformed &&
	       oNull.eStatus == TransferConnectionCapacityParseStatus::Malformed;
}

static bool test_capacity_parse_rejects_trailing_characters()
{
	const auto oJunk = TransferConnectionCapacityParseKilobitsText(L"100xyz");
	const auto oWord = TransferConnectionCapacityParseKilobitsText(L"100 garbage");
	const auto oTail = TransferConnectionCapacityParseKilobitsText(L"100 kbps extra");
	const auto oOk = TransferConnectionCapacityParseKilobitsText(L"100 kbps");
	return oJunk.eStatus == TransferConnectionCapacityParseStatus::Malformed &&
	       oWord.eStatus == TransferConnectionCapacityParseStatus::Malformed &&
	       oTail.eStatus == TransferConnectionCapacityParseStatus::Malformed &&
	       oOk.eStatus == TransferConnectionCapacityParseStatus::Ok &&
	       oOk.nKilobitsPerSecond == 100ull;
}

void register_transfer_capacity_parse_tests(TestSuite& suite)
{
	suite.add_test("transfer_capacity_parse_valid", test_capacity_parse_valid);
	suite.add_test("transfer_capacity_parse_empty", test_capacity_parse_empty);
	suite.add_test("transfer_capacity_parse_rejects_trailing_characters",
	               test_capacity_parse_rejects_trailing_characters);
}

ENVY_REGISTER_TEST_MODULE(register_transfer_capacity_parse_tests);
