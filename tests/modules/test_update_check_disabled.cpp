// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The monthly update checkbox stays disabled while network update checks
// are off, and saving the General settings page must not store an opt-in.
//

#include "../test_framework.h"
#include "../../Envy/VersionCheckPolicy.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

static bool read_text_file(const std::filesystem::path& path, std::string& text)
{
	std::ifstream input(path, std::ios::binary);
	if (!input)
		return false;
	std::ostringstream buffer;
	buffer << input.rdbuf();
	text = buffer.str();
	return true;
}

static std::string load_page_settings_source()
{
	std::string text;
	const std::filesystem::path from_source =
	    std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() / "Envy" / "PageSettingsGeneral.cpp";
	if (read_text_file(from_source, text))
		return text;

	const std::filesystem::path candidates[] = {
		std::filesystem::path("Envy") / "PageSettingsGeneral.cpp",
		std::filesystem::path("..") / "Envy" / "PageSettingsGeneral.cpp",
		std::filesystem::path("..") / ".." / "Envy" / "PageSettingsGeneral.cpp",
		std::filesystem::path("..") / ".." / ".." / "Envy" / "PageSettingsGeneral.cpp",
	};
	for (const std::filesystem::path& candidate : candidates)
	{
		if (read_text_file(candidate, text))
			return text;
	}
	return {};
}

static bool test_update_control_disabled_while_checks_are_off()
{
	return !VersionCheckNetworkRequestsAllowed() &&
	       !VersionCheckUpdateControlEnabled();
}

static bool test_disabled_control_stays_unchecked()
{
	return !VersionCheckUpdateControlChecked(true) &&
	       !VersionCheckUpdateControlChecked(false);
}

static bool test_saving_does_not_reenable_update_requests()
{
	return !VersionCheckSavedUpdateCheck(true) &&
	       !VersionCheckSavedUpdateCheck(false);
}

static bool test_general_page_disables_control_and_ignores_saved_opt_in()
{
	const std::string source = load_page_settings_source();
	if (source.empty())
		return false;

	return source.find("EnableWindow( VersionCheckUpdateControlEnabled()") != std::string::npos &&
	       source.find("VersionCheckUpdateControlChecked( Settings.VersionCheck.UpdateCheck )") != std::string::npos &&
	       source.find("VersionCheckSavedUpdateCheck( m_bUpdateCheck != FALSE )") != std::string::npos &&
	       source.find("Settings.VersionCheck.UpdateCheck	= m_bUpdateCheck != FALSE;") == std::string::npos;
}

void register_update_check_disabled_tests(TestSuite& suite)
{
	suite.add_test("Update checkbox: control stays disabled while network checks are off",
	               test_update_control_disabled_while_checks_are_off);
	suite.add_test("Update checkbox: disabled control stays unchecked",
	               test_disabled_control_stays_unchecked);
	suite.add_test("Update checkbox: saving settings does not re-enable update requests",
	               test_saving_does_not_reenable_update_requests);
	suite.add_test("Update checkbox: General settings page disables the control and does not store an opt-in",
	               test_general_page_disables_control_and_ignores_saved_opt_in);
}

ENVY_REGISTER_TEST_MODULE(register_update_check_disabled_tests);
