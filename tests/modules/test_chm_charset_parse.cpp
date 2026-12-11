//
// test_chm_charset_parse.cpp
//
// Regression for CHM metadata charset parsing. ReadCHM reads the ANSI code
// page of the file LCID and must store the scanned decimal value.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/ChmCharsetParse.h"

namespace
{

// Locale ANSI code pages that GetLocaleInfo returns for LOCALE_IDEFAULTANSICODEPAGE.
struct KnownLcidCodePage
{
	unsigned nLcid;
	const wchar_t* pszCodePage;
	DWORD nExpected;
};

const KnownLcidCodePage kKnown[] = {
	{ 1033, L"1252", 1252 }, // en-US
	{ 1036, L"1252", 1252 }, // fr-FR
	{ 1041, L"932", 932 },   // ja-JP
	{ 1042, L"949", 949 },   // ko-KR
	{ 2052, L"936", 936 },   // zh-CN
	{ 1028, L"950", 950 },   // zh-TW
	{ 1049, L"1251", 1251 }, // ru-RU
};

} // namespace

static bool test_known_lcid_code_pages_are_stored()
{
	for (const KnownLcidCodePage& item : kKnown)
	{
		DWORD nStored = DEFAULT_CHARSET;
		if (!ParseChmCharset(item.pszCodePage, nStored))
			return false;
		if (nStored != item.nExpected)
			return false;
		if (item.nLcid == 0)
			return false;
	}
	return true;
}

static bool test_failed_parse_keeps_stored_value()
{
	DWORD nStored = DEFAULT_CHARSET;
	if (ParseChmCharset(L"", nStored))
		return false;
	if (nStored != DEFAULT_CHARSET)
		return false;
	if (ParseChmCharset(L"not-a-code-page", nStored))
		return false;
	if (nStored != DEFAULT_CHARSET)
		return false;
	if (ParseChmCharset(NULL, nStored))
		return false;
	if (nStored != DEFAULT_CHARSET)
		return false;
	return true;
}

static bool test_successful_parse_replaces_default()
{
	DWORD nStored = DEFAULT_CHARSET;
	if (!ParseChmCharset(L"1252", nStored))
		return false;
	return nStored == 1252 && nStored != DEFAULT_CHARSET;
}

void register_chm_charset_parse_tests(TestSuite& suite)
{
	suite.add_test("CHM charset parse: known LCID code pages store the scanned value",
	               test_known_lcid_code_pages_are_stored);
	suite.add_test("CHM charset parse: failed parse keeps the stored value",
	               test_failed_parse_keeps_stored_value);
	suite.add_test("CHM charset parse: successful parse replaces the default charset",
	               test_successful_parse_replaces_default);
}

ENVY_REGISTER_TEST_MODULE(register_chm_charset_parse_tests);
