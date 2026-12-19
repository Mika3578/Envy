//
// test_profile_nick_policy.cpp
//
// Checks the default profile nickname and its NMDC form.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/ProfileNickPolicy.h"

static bool test_default_nick_format()
{
	return DefaultProfileNick(L"4.2") == L"Envy 4.2 - https://github.com/GetEnvy/Envy" &&
	       DefaultProfileNick(L"") == L"Envy - https://github.com/GetEnvy/Envy";
}

static bool test_default_nick_has_no_legacy_word()
{
	return DefaultProfileNick(L"4.2").find(L"Legacy") == std::wstring::npos;
}

static bool test_default_nick_detection()
{
	return IsDefaultProfileNick(DefaultProfileNick(L"4.2")) && IsDefaultProfileNick(DefaultProfileNick(L"")) &&
	       !IsDefaultProfileNick(L"Mika") && !IsDefaultProfileNick(L"Envy") &&
	       !IsDefaultProfileNick(L"Envy 4.2") && !IsDefaultProfileNick(L"") &&
	       !IsDefaultProfileNick(L"xEnvy 4.2 - https://github.com/GetEnvy/Envy");
}

static bool test_nmdc_nick_drops_url_only_for_default()
{
	return NmdcNickBase(DefaultProfileNick(L"4.2")) == L"Envy 4.2" &&
	       NmdcNickBase(DefaultProfileNick(L"")) == L"Envy" && NmdcNickBase(L"Mika") == L"Mika" &&
	       NmdcNickBase(L"my nick - https://example.org") == L"my nick - https://example.org" &&
	       NmdcNickBase(L"") == L"";
}

static bool test_irc_nick_sanitizes_default_only()
{
	return IrcNickBase(DefaultProfileNick(L"4.2")) == L"Envy_4_2" &&
	       IrcNickBase(DefaultProfileNick(L"")) == L"Envy" && IrcNickBase(L"Mika") == L"Mika" &&
	       IrcNickBase(L"my nick") == L"my nick" && IrcNickBase(L"") == L"";
}

void register_profile_nick_policy_tests(TestSuite& suite)
{
	suite.add_test("profile_nick_default_format", test_default_nick_format);
	suite.add_test("profile_nick_default_no_legacy_word", test_default_nick_has_no_legacy_word);
	suite.add_test("profile_nick_default_detection", test_default_nick_detection);
	suite.add_test("profile_nick_nmdc_base", test_nmdc_nick_drops_url_only_for_default);
	suite.add_test("profile_nick_irc_base", test_irc_nick_sanitizes_default_only);
}

ENVY_REGISTER_TEST_MODULE(register_profile_nick_policy_tests);
