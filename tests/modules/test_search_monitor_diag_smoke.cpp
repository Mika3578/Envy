//
// test_search_monitor_diag_smoke.cpp
//
// Deterministic checks for ED2K/Kad Search Monitor diagnostic helpers.
// No live network and no CQuerySearch fabrication.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/SearchMonitorDiag.h"
#include "../test_envy_rc_fixture.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

static bool test_ed2k_search_opcodes_are_classified()
{
	if (!SearchMonitorDiagIsEd2kSearchOpcode(SMD_ED2K_C2S_SEARCHREQUEST))
		return false;
	if (!SearchMonitorDiagIsEd2kSearchOpcode(SMD_ED2K_S2C_SEARCHRESULTS))
		return false;
	if (SearchMonitorDiagIsEd2kSearchOpcode(0x01))
		return false;
	return std::strcmp(SearchMonitorDiagEd2kTypeName(SMD_ED2K_C2SG_GETSOURCES), "GetSources") == 0;
}

static bool test_truncated_ed2k_payloads_are_rejected()
{
	if (SearchMonitorDiagEd2kMinLengthOk(SMD_ED2K_C2S_GETSOURCES, 15))
		return false;
	if (SearchMonitorDiagEd2kMinLengthOk(SMD_ED2K_S2C_SEARCHRESULTS, 3))
		return false;
	if (SearchMonitorDiagEd2kMinLengthOk(SMD_ED2K_S2CG_SEARCHRESULT, 8))
		return false;
	if (SearchMonitorDiagEd2kMinLengthOk(0x01, 32))
		return false;
	return SearchMonitorDiagEd2kMinLengthOk(SMD_ED2K_C2S_GETSOURCES, 16) && SearchMonitorDiagEd2kMinLengthOk(SMD_ED2K_S2C_SEARCHRESULTS, 4);
}

static bool test_kad_request_lengths()
{
	if (SearchMonitorDiagKadKeyReqOk(15))
		return false;
	if (!SearchMonitorDiagKadKeyReqOk(16))
		return false;
	if (SearchMonitorDiagKadSourceReqOk(17))
		return false;
	if (!SearchMonitorDiagKadSourceReqOk(16))
		return false;
	if (!SearchMonitorDiagKadSourceReqOk(26))
		return false;
	return SearchMonitorDiagKadSearchResOk(34) && !SearchMonitorDiagKadSearchResOk(33);
}

static bool test_hash_format_does_not_invent_keywords()
{
	std::uint8_t hash[SMD_HASH_SIZE] = {};
	hash[0] = 0xab;
	hash[15] = 0xcd;
	char text[SMD_HASH_SIZE * 2 + 1] = {};
	SearchMonitorDiagFormatHash(hash, text, sizeof(text));
	// Measure only inside the buffer. A missing terminator is a failed format.
	std::size_t nLen = 0;
	while (nLen < sizeof(text) && text[nLen] != '\0')
		++nLen;
	if (nLen != SMD_HASH_SIZE * 2 || nLen >= sizeof(text) || text[nLen] != '\0')
		return false;
	if (std::strncmp(text, "AB", 2) != 0)
		return false;
	if (std::strcmp(text + 30, "CD") != 0)
		return false;
	// The helper only formats hex. It never returns a keyword.
	return std::strstr(text, " ") == nullptr;
}

static bool test_requery_refuses_hash_only_telemetry()
{
	if (!SearchMonitorDiagAllowsRequery("linux iso"))
		return false;
	if (!SearchMonitorDiagAllowsRequery("[OUT] SearchRequest: linux iso"))
		return false;
	if (SearchMonitorDiagAllowsRequery("[IN] KeywordSearchRequest: id=AABB"))
		return false;
	if (SearchMonitorDiagAllowsRequery("[IN] SearchResults (correlated)"))
		return false;
	return !SearchMonitorDiagAllowsRequery("[OUT] SourceSearch: id=AABB");
}

static bool test_filter_dialog_keeps_ed2k_checkbox()
{
	std::string rc;
	if (!TestReadEnvyRc(rc, "search_monitor_diag: Envy/Envy.rc not found from cwd\n"))
		return false;
	if (rc.find("IDD_SEARCHMONITOR_FILTER") == std::string::npos)
		return false;
	if (rc.find("IDC_FILTER_PROTOCOL_ED2K") == std::string::npos)
		return false;
	return rc.find("eDonkey2000 (ED2K)") != std::string::npos;
}

void register_search_monitor_diag_smoke_tests(TestSuite& suite)
{
	suite.add_test("Search Monitor ED2K diagnostic opcodes", test_ed2k_search_opcodes_are_classified);
	suite.add_test("Search Monitor truncated ED2K payloads", test_truncated_ed2k_payloads_are_rejected);
	suite.add_test("Search Monitor Kad request lengths", test_kad_request_lengths);
	suite.add_test("Search Monitor hash format stays hex", test_hash_format_does_not_invent_keywords);
	suite.add_test("Search Monitor requery refuses hash-only telemetry", test_requery_refuses_hash_only_telemetry);
	suite.add_test("Search Monitor filter keeps ED2K checkbox", test_filter_dialog_keeps_ed2k_checkbox);
}

ENVY_REGISTER_TEST_MODULE(register_search_monitor_diag_smoke_tests);
