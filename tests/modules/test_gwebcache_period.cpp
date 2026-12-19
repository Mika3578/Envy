//
// test_gwebcache_period.cpp
//
// Regression tests for GWebCache access/update period sscanf checks
// (code scanning alerts #2751 / #2752).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/GWebCachePeriod.h"

#include <cwchar>

static bool parse_after_prefix(const wchar_t* pszLine, const wchar_t* pszPrefix, unsigned long* pnPeriod)
{
	if (pszLine == nullptr || pszPrefix == nullptr)
		return false;
	if (std::wcsncmp(pszLine, pszPrefix, GWebCachePeriodPrefixLen) != 0)
		return false;
	return GWebCacheParsePeriodValue(pszLine + GWebCachePeriodPrefixLen, pnPeriod);
}

static bool test_gwebcache_period_valid_access_and_update()
{
	unsigned long nAccess = 0;
	unsigned long nUpdate = 0;
	return parse_after_prefix(L"i|access|period|1800", GWebCacheAccessPeriodPrefix, &nAccess) &&
	       nAccess == 1800ul &&
	       parse_after_prefix(L"i|update|period|3600", GWebCacheUpdatePeriodPrefix, &nUpdate) &&
	       nUpdate == 3600ul;
}

static bool test_gwebcache_period_token_field()
{
	unsigned long nPeriod = 0;
	return GWebCacheParsePeriodValue(L"7200", &nPeriod) && nPeriod == 7200ul;
}

static bool test_gwebcache_period_rejects_empty_suffix()
{
	unsigned long nSentinel = 0xFFFFFFFFul;
	unsigned long nAccess = nSentinel;
	unsigned long nBare = nSentinel;
	return !parse_after_prefix(L"i|access|period|", GWebCacheAccessPeriodPrefix, &nAccess) &&
	       nAccess == nSentinel &&
	       !GWebCacheParsePeriodValue(L"", &nBare) &&
	       nBare == nSentinel;
}

static bool test_gwebcache_period_rejects_non_numeric()
{
	const unsigned long nSentinel = 0xFFFFFFFFul;
	unsigned long nWords = nSentinel;
	unsigned long nLeadingLetters = nSentinel;
	const bool bWordsRejected =
	    !GWebCacheParsePeriodValue(L"not-a-number", &nWords) && nWords == nSentinel;
	const bool bLeadingLettersRejected =
	    !GWebCacheParsePeriodValue(L"abc1800", &nLeadingLetters) && nLeadingLetters == nSentinel;
	return bWordsRejected && bLeadingLettersRejected;
}

static bool test_gwebcache_period_rejects_nulls()
{
	unsigned long nPeriod = 0;
	return !GWebCacheParsePeriodValue(nullptr, &nPeriod) &&
	       !GWebCacheParsePeriodValue(L"1800", nullptr);
}

static bool test_gwebcache_period_zero_is_numeric_success()
{
	unsigned long nPeriod = 1;
	return GWebCacheParsePeriodValue(L"0", &nPeriod) && nPeriod == 0ul;
}

void register_gwebcache_period_tests(TestSuite& suite)
{
	suite.add_test("gwebcache_period_valid_access_and_update", test_gwebcache_period_valid_access_and_update);
	suite.add_test("gwebcache_period_token_field", test_gwebcache_period_token_field);
	suite.add_test("gwebcache_period_rejects_empty_suffix", test_gwebcache_period_rejects_empty_suffix);
	suite.add_test("gwebcache_period_rejects_non_numeric", test_gwebcache_period_rejects_non_numeric);
	suite.add_test("gwebcache_period_rejects_nulls", test_gwebcache_period_rejects_nulls);
	suite.add_test("gwebcache_period_zero_is_numeric_success", test_gwebcache_period_zero_is_numeric_success);
}

ENVY_REGISTER_TEST_MODULE(register_gwebcache_period_tests);
