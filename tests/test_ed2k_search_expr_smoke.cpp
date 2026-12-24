//
// test_ed2k_search_expr_smoke.cpp
//
// Deterministic tests for classic ED2K Boolean search-tree encoding (#433).
// Kad keyword search is out of scope.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/Ed2kSearchExpr.h"

#include <string>
#include <vector>

static bool encode_expr(const char* psz, std::vector<uint8_t>& out)
{
	Ed2kSearchExpr expr;
	const size_t nLen = std::char_traits<char>::length(psz);
	if (!Ed2kParseSearchExpr(psz, nLen, expr))
		return false;
	return Ed2kEncodeSearchExprUtf8(expr, out);
}

static bool bytes_eq(const std::vector<uint8_t>& got, const std::vector<uint8_t>& expect)
{
	return got == expect;
}

static void append_term(std::vector<uint8_t>& out, const char* psz)
{
	const size_t nLen = std::char_traits<char>::length(psz);
	out.push_back(1);
	out.push_back(static_cast<uint8_t>(nLen & 0xFF));
	out.push_back(static_cast<uint8_t>((nLen >> 8) & 0xFF));
	out.insert(out.end(), psz, psz + nLen);
}

static bool test_single_term_matches_legacy_string_node()
{
	std::vector<uint8_t> got;
	std::vector<uint8_t> expect;
	if (!encode_expr("ubuntu", got))
		return false;
	append_term(expect, "ubuntu");
	return bytes_eq(got, expect);
}

static bool test_quoted_phrase_is_one_term()
{
	std::vector<uint8_t> got;
	std::vector<uint8_t> expect;
	if (!encode_expr("\"ubuntu iso\"", got))
		return false;
	append_term(expect, "ubuntu iso");
	return bytes_eq(got, expect);
}

static bool test_implicit_and()
{
	std::vector<uint8_t> got;
	std::vector<uint8_t> expect;
	if (!encode_expr("ubuntu iso", got))
		return false;
	expect.push_back(0);
	expect.push_back(0);
	append_term(expect, "ubuntu");
	append_term(expect, "iso");
	return bytes_eq(got, expect);
}

static bool test_explicit_and_or_not()
{
	std::vector<uint8_t> got;
	std::vector<uint8_t> expect;

	if (!encode_expr("a AND b", got))
		return false;
	expect = { 0, 0 };
	append_term(expect, "a");
	append_term(expect, "b");
	if (!bytes_eq(got, expect))
		return false;

	if (!encode_expr("a OR b", got))
		return false;
	expect = { 0, 1 };
	append_term(expect, "a");
	append_term(expect, "b");
	if (!bytes_eq(got, expect))
		return false;

	if (!encode_expr("a NOT b", got))
		return false;
	expect = { 0, 2 };
	append_term(expect, "a");
	append_term(expect, "b");
	if (!bytes_eq(got, expect))
		return false;

	if (!encode_expr("a -b", got))
		return false;
	return bytes_eq(got, expect);
}

static bool test_emule_precedence_and_is_lowest()
{
	// eMule binds OR tighter than AND, so "a OR b AND c" is "(a OR b) AND c".
	std::vector<uint8_t> got;
	if (!encode_expr("a OR b AND c", got))
		return false;
	std::vector<uint8_t> expect = { 0, 0, 0, 1 };
	append_term(expect, "a");
	append_term(expect, "b");
	append_term(expect, "c");
	if (!bytes_eq(got, expect))
		return false;

	// Implicit AND matches explicit AND. With AND lowest, "a AND b OR c"
	// is "a AND (b OR c)".
	std::vector<uint8_t> implicit;
	std::vector<uint8_t> explicitAnd;
	if (!encode_expr("a b OR c", implicit) || !encode_expr("a AND b OR c", explicitAnd))
		return false;
	if (!bytes_eq(implicit, explicitAnd))
		return false;
	expect = { 0, 0 };
	append_term(expect, "a");
	expect.push_back(0);
	expect.push_back(1);
	append_term(expect, "b");
	append_term(expect, "c");
	return bytes_eq(implicit, expect);
}

static bool test_parentheses_override_precedence()
{
	std::vector<uint8_t> got;
	if (!encode_expr("a AND (b OR c)", got))
		return false;
	std::vector<uint8_t> expect = { 0, 0 };
	append_term(expect, "a");
	expect.push_back(0);
	expect.push_back(1);
	append_term(expect, "b");
	append_term(expect, "c");
	return bytes_eq(got, expect);
}

static bool test_malformed_rejected()
{
	Ed2kSearchExpr expr;
	const char* bad[] = {
		"",
		"AND a",
		"a AND",
		"a OR",
		"(a OR b",
		"a OR b)",
		"\"unterminated",
		"\"\"",
		"@",
		"@size",
		"a @@ b"
	};
	for (const char* psz : bad)
	{
		if (Ed2kParseSearchExpr(psz, std::char_traits<char>::length(psz), expr))
			return false;
	}
	return true;
}

static bool test_limits_rejected()
{
	Ed2kSearchExpr expr;
	std::string deep = "a";
	for (int i = 0; i < ED2K_SEARCH_EXPR_MAX_DEPTH + 2; ++i)
		deep = "(" + deep + ")";
	if (Ed2kParseSearchExpr(deep.c_str(), deep.size(), expr))
		return false;

	std::string many = "t0";
	for (int i = 1; i < static_cast<int>(ED2K_SEARCH_EXPR_MAX_NODES); ++i)
		many += " t" + std::to_string(i);
	if (Ed2kParseSearchExpr(many.c_str(), many.size(), expr))
		return false;

	std::string oversized(ED2K_SEARCH_EXPR_MAX_TERM + 1, 'x');
	if (Ed2kParseSearchExpr(oversized.c_str(), oversized.size(), expr))
		return false;

	std::string huge(ED2K_SEARCH_EXPR_MAX_INPUT + 1, 'y');
	return !Ed2kParseSearchExpr(huge.c_str(), huge.size(), expr);
}

static bool test_unicode_term_kept()
{
	const char* psz = "caf\xC3\xA9 OR th\xC3\xA9";
	std::vector<uint8_t> got;
	if (!encode_expr(psz, got))
		return false;
	std::vector<uint8_t> expect = { 0, 1 };
	append_term(expect, "caf\xC3\xA9");
	append_term(expect, "th\xC3\xA9");
	return bytes_eq(got, expect);
}

static bool test_lowercase_operators_after_query_fold()
{
	// BuildWordList lowercases m_sSearch before ToEDPacket.
	std::vector<uint8_t> got;
	std::vector<uint8_t> expect = { 0, 1 };
	if (!encode_expr("ubuntu or iso", got))
		return false;
	append_term(expect, "ubuntu");
	append_term(expect, "iso");
	if (!bytes_eq(got, expect))
		return false;

	if (!encode_expr("\"and\"", got))
		return false;
	expect.clear();
	append_term(expect, "and");
	return bytes_eq(got, expect);
}

static bool test_long_implicit_and_encodes()
{
	std::string query = "t0";
	for (int i = 1; i < 17; ++i)
		query += " t" + std::to_string(i);
	std::vector<uint8_t> got;
	return encode_expr(query.c_str(), got) && !got.empty();
}

static bool test_search_tree_envelope_uses_server_capabilities()
{
	// eMule server.h and aMule Client2Server/UDP.h. UTF-8, GetSources,
	// large files and unknown flags alone do not enable extended search.
	for (const auto flags : { 0u, 1u, 0x10u, 0x20u, 0x100u, 0x80000000u })
	{
		if (Ed2kSearchTreeOpcode(true, flags) != 0x98 ||
		    Ed2kSearchTreeOpcode(true, flags | 2u) != 0x92 ||
		    Ed2kSearchTreeOpcode(false, flags | 2u) != 0x16)
			return false;
	}
	return true;
}

static bool test_size_filter_exact_and_open_bounds()
{
	std::vector<uint8_t> got;
	Ed2kSearchByteWriter writer{ got };
	if (!Ed2kWriteSizePrefix(writer, 0, UINT64_MAX, true) || !got.empty())
		return false;
	// AND (> 6) (AND (< 8) "x") must include a seven-byte file.
	if (!Ed2kWriteSizePrefix(writer, 7, 7, false))
		return false;
	writer.WriteTerm("x");
	if (!bytes_eq(got, { 0, 0, 3, 6, 0, 0, 0, 1, 1, 0, 2, 0, 0, 3, 8, 0, 0, 0, 2, 1, 0, 2, 1, 1, 0, 'x' }))
		return false;
	got.clear();
	return Ed2kWriteSizePrefix(writer, 1, UINT64_MAX, true) &&
	       bytes_eq(got, { 0, 0, 3, 0, 0, 0, 0, 1, 1, 0, 2 });
}

static bool test_size_filter_large_values()
{
	std::vector<uint8_t> got;
	Ed2kSearchByteWriter writer{ got };
	constexpr uint64_t fourGiB = uint64_t{ 1 } << 32;
	if (!Ed2kWriteSizePrefix(writer, fourGiB + 1, UINT64_MAX, true) ||
	    !bytes_eq(got, { 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 2 }))
		return false;
	got.clear();
	if (!Ed2kWriteSizePrefix(writer, 0, UINT32_MAX, true) ||
	    !bytes_eq(got, { 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0, 2 }))
		return false;
	got.clear();
	return Ed2kWriteSizePrefix(writer, fourGiB, fourGiB, true) &&
	       bytes_eq(got, { 0, 0, 3, 255, 255, 255, 255, 1, 1, 0, 2, 0, 0, 8, 1, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0, 2 });
}

static bool test_size_filter_legacy_and_invalid()
{
	std::vector<uint8_t> got;
	Ed2kSearchByteWriter writer{ got };
	return !Ed2kWriteSizePrefix(writer, 8, 7, true) &&
	       !Ed2kWriteSizePrefix(writer, UINT64_MAX, UINT64_MAX, true) &&
	       !Ed2kWriteSizePrefix(writer, uint64_t{ 1 } << 32, UINT64_MAX, false) &&
	       Ed2kWriteSizePrefix(writer, 0, UINT32_MAX, false) && got.empty() &&
	       Ed2kWriteSizePrefix(writer, 0, UINT32_MAX - 1, false) &&
	       bytes_eq(got, { 0, 0, 3, 255, 255, 255, 255, 2, 1, 0, 2 });
}

void register_ed2k_search_expr_smoke_tests(TestSuite& suite)
{
	suite.add_test("ed2k_search_size_exact", test_size_filter_exact_and_open_bounds);
	suite.add_test("ed2k_search_size_large", test_size_filter_large_values);
	suite.add_test("ed2k_search_size_legacy", test_size_filter_legacy_and_invalid);
	suite.add_test("ed2k_search_server_capabilities", test_search_tree_envelope_uses_server_capabilities);
	suite.add_test("ed2k_search_single_term", test_single_term_matches_legacy_string_node);
	suite.add_test("ed2k_search_quoted_phrase", test_quoted_phrase_is_one_term);
	suite.add_test("ed2k_search_implicit_and", test_implicit_and);
	suite.add_test("ed2k_search_and_or_not", test_explicit_and_or_not);
	suite.add_test("ed2k_search_emule_precedence", test_emule_precedence_and_is_lowest);
	suite.add_test("ed2k_search_parentheses", test_parentheses_override_precedence);
	suite.add_test("ed2k_search_malformed", test_malformed_rejected);
	suite.add_test("ed2k_search_limits", test_limits_rejected);
	suite.add_test("ed2k_search_unicode", test_unicode_term_kept);
	suite.add_test("ed2k_search_lowercase_operators", test_lowercase_operators_after_query_fold);
	suite.add_test("ed2k_search_long_implicit_and", test_long_implicit_and_encodes);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_search_expr_smoke_tests);
