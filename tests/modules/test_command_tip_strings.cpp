//
// test_command_tip_strings.cpp
//
// Menu commands need a STRINGTABLE tip in Envy.rc: CSkin::LoadString falls
// back to it when the active language file has none, and a Debug build logs
// "Failed to load string <id>" otherwise.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../test_envy_rc_fixture.h"

#include <string>

static bool rc_has_tip(const char* id)
{
	std::string rc;
	if (!TestReadEnvyRc(rc, "command_tip_strings: Envy/Envy.rc not found from cwd\n"))
		return false;
	std::string value;
	return TestExtractRcQuotedString(rc, id, value) && !value.empty();
}

/// Live Debug run logged "Failed to load string 40100." for this command.
static bool test_open_downloads_folder_has_tip()
{
	return rc_has_tip("ID_OPEN_DOWNLOADS_FOLDER");
}

/// Live Debug run logged "Failed to load string 40408." for this command.
static bool test_create_torrent_has_tip()
{
	return rc_has_tip("ID_TOOLS_CREATETORRENT");
}

void register_command_tip_strings_tests(TestSuite& suite)
{
	suite.add_test("CommandTipStrings: ID_OPEN_DOWNLOADS_FOLDER", test_open_downloads_folder_has_tip);
	suite.add_test("CommandTipStrings: ID_TOOLS_CREATETORRENT", test_create_torrent_has_tip);
}

ENVY_REGISTER_TEST_MODULE(register_command_tip_strings_tests);
