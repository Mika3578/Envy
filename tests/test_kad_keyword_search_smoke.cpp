//
// test_kad_keyword_search_smoke.cpp
//
// Deterministic tests for Kad2 keyword SEARCH_RES parsing and search
// binding (#310). Pure helpers only; no CKademlia instantiation.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/KadKeywordSearch.h"

#include <cstring>
#include <string>
#include <vector>

static void append_header(std::vector<BYTE>& buf, BYTE senderFill, BYTE targetFill, WORD count)
{
	KadAppendId(buf, senderFill);
	KadAppendId(buf, targetFill);
	KadAppendWordLE(buf, count);
}

static bool test_select_first_keyword()
{
	char out[64] = {};
	size_t n = 0;
	if (!KadSelectFirstKeywordUtf8("Ubuntu ISO", 10, out, sizeof(out), n))
		return false;
	return n == 6 && std::strcmp(out, "ubuntu") == 0;
}

static bool test_select_skips_short_tokens()
{
	char out[64] = {};
	size_t n = 0;
	if (!KadSelectFirstKeywordUtf8("ab cd ef-file", 13, out, sizeof(out), n))
		return false;
	return std::strcmp(out, "file") == 0;
}

static bool test_select_rejects_too_short()
{
	char out[16] = {};
	size_t n = 0;
	return !KadSelectFirstKeywordUtf8("ab cd", 5, out, sizeof(out), n);
}

static bool test_keyword_hash_md4()
{
	BYTE hash[16] = {};
	if (!KadHashKeywordUtf8("ubuntu", 6, hash))
		return false;
	// RFC 1320 MD4("ubuntu") - verified with HashLib CMD4 in this test.
	CMD4 md4;
	md4.Reset();
	md4.Add("ubuntu", 6);
	md4.Finish();
	BYTE expect[16] = {};
	md4.GetHash(expect);
	return std::memcmp(hash, expect, 16) == 0;
}

static bool test_search_key_req_start_pos()
{
	BYTE target[16];
	std::memset(target, 0x5A, 16);
	BYTE body[KAD_SEARCH_KEY_REQ_BODY_SIZE] = {};
	if (KadEncodeSearchKeyRequest(body, sizeof(body), target, 0) != sizeof(body))
		return false;
	return std::memcmp(body, target, 16) == 0 && body[16] == 0 && body[17] == 0;
}

static bool test_parse_valid_keyword_hit()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendKeywordHitEntry(buf, 0x33, "ubuntu.iso", 12345, 7, true);

	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	if (count != 1 || hits.size() != 1)
		return false;
	return hits[0].filenameUtf8 == "ubuntu.iso" &&
	       hits[0].fileSize == 12345 &&
	       hits[0].availability == 7 &&
	       hits[0].fileHash[0] == 0x33;
}

static bool test_parse_zero_results()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 0);
	WORD count = 99;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return count == 0 && hits.empty();
}

static bool test_parse_skips_missing_filename()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendId(buf, 0x44);
	buf.push_back(1);
	KadAppendCompactIntTag(buf, KAD_ED2K_TAG_INT, KAD_TAG_FILESIZE, 99);

	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return count == 1 && hits.empty();
}

static bool test_parse_truncated_rejected()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendKeywordHitEntry(buf, 0x33, "ubuntu.iso", 10);
	buf.resize(buf.size() - 2);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	return !KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits);
}

static bool test_parse_malformed_tag_rejected()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendId(buf, 0x33);
	buf.push_back(1);
	buf.push_back(static_cast<BYTE>(0x80 | 0x7F)); // unknown type
	buf.push_back(KAD_TAG_FILENAME);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	return !KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits);
}

static bool test_parse_oversized_count_rejected()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 2);
	KadAppendKeywordHitEntry(buf, 0x33, "ubuntu.iso", 10);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	return !KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits);
}

static bool test_parse_uint64_filesize()
{
	const uint64_t nSize = 0x100000001ull;
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendKeywordHitEntry(buf, 0x33, "ubuntu.iso", nSize);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return count == 1 && hits.size() == 1 && hits[0].fileSize == nSize;
}

static bool test_parse_bsob_filesize()
{
	const uint64_t nSize = 0x200000002ull;
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendId(buf, 0x33);
	buf.push_back(2);
	KadAppendKeywordStringTag(buf, KAD_TAG_FILENAME, "ubuntu.iso");
	buf.push_back(static_cast<BYTE>(0x80 | KAD_ED2K_TAG_BSOB));
	buf.push_back(KAD_TAG_FILESIZE);
	buf.push_back(8);
	for (int i = 0; i < 8; ++i)
		buf.push_back(static_cast<BYTE>((nSize >> (8 * i)) & 0xFF));

	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return count == 1 && hits.size() == 1 && hits[0].fileSize == nSize;
}

static bool test_availability_cap()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendKeywordHitEntry(buf, 0x33, "ubuntu.iso", 10, 70000, true);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return hits.size() == 1 && hits[0].availability == 0;
}

static bool test_duplicate_hash_budget()
{
	KadOutstandingSearchMap map;
	BYTE target[16];
	BYTE guidA[16];
	BYTE guidB[16];
	BYTE fileHash[16];
	std::memset(target, 0x21, 16);
	std::memset(guidA, 0xA1, 16);
	std::memset(guidB, 0xB2, 16);
	std::memset(fileHash, 0xC3, 16);

	if (!map.RegisterKeyword(target, guidA, 1000))
		return false;
	if (map.RegisterKeyword(target, guidB, 1000))
		return false;
	if (!map.NoteKeywordHit(target, fileHash, 1000))
		return false;
	if (!map.NoteKeywordHit(target, fileHash, 1000))
		return false;

	KadOutstandingSearch ctx;
	bool expired = false;
	if (!map.Lookup(target, 1000, ctx, expired) || expired)
		return false;
	if (ctx.keywordHits != 1)
		return false;
	return std::memcmp(ctx.searchGuid.data(), guidA, 16) == 0;
}

static bool test_keyword_budget_cap()
{
	KadOutstandingSearchMap map;
	BYTE target[16];
	BYTE guid[16];
	std::memset(target, 0x31, 16);
	std::memset(guid, 0x41, 16);
	if (!map.RegisterKeyword(target, guid, 1))
		return false;

	BYTE fileHash[16] = {};
	for (DWORD i = 0; i < KAD_KEYWORD_RESULT_MAX; ++i)
	{
		fileHash[0] = static_cast<BYTE>(i & 0xFF);
		fileHash[1] = static_cast<BYTE>((i >> 8) & 0xFF);
		if (!map.NoteKeywordHit(target, fileHash, 1))
			return false;
	}
	fileHash[0] = 0xFF;
	fileHash[1] = 0xFF;
	return !map.NoteKeywordHit(target, fileHash, 1);
}

static bool test_unsolicited_expired_mismatch_fail_closed()
{
	if (KadClassifySearchResponse(false, false, false, KadSearchKind::None) !=
	    KadSearchResDisposition::RejectUnsolicited)
		return false;
	if (KadClassifySearchResponse(true, true, true, KadSearchKind::Keyword) !=
	    KadSearchResDisposition::RejectExpired)
		return false;
	if (KadClassifySearchResponse(true, false, false, KadSearchKind::Keyword) !=
	    KadSearchResDisposition::RejectMismatchedTarget)
		return false;
	return KadClassifySearchResponse(true, false, true, KadSearchKind::Keyword) !=
	       KadSearchResDisposition::DeliverSources;
}

static bool test_source_shaped_tags_are_not_keyword_hits()
{
	std::vector<BYTE> buf;
	append_header(buf, 0x11, 0x22, 1);
	KadAppendHighIdSourceEntry(buf, 0x55, 0x01020304, 4662);
	WORD count = 0;
	std::vector<KadKeywordHit> hits;
	if (!KadParseKeywordSearchResBody(buf.data(), buf.size(), nullptr, nullptr, count, &hits))
		return false;
	return count == 1 && hits.empty();
}

void register_kad_keyword_search_smoke_tests(TestSuite& suite)
{
	suite.add_test("kad_keyword_select_first", test_select_first_keyword);
	suite.add_test("kad_keyword_select_skips_short", test_select_skips_short_tokens);
	suite.add_test("kad_keyword_select_too_short", test_select_rejects_too_short);
	suite.add_test("kad_keyword_hash_md4", test_keyword_hash_md4);
	suite.add_test("kad_keyword_search_key_start_pos", test_search_key_req_start_pos);
	suite.add_test("kad_keyword_parse_valid", test_parse_valid_keyword_hit);
	suite.add_test("kad_keyword_parse_zero", test_parse_zero_results);
	suite.add_test("kad_keyword_parse_missing_filename", test_parse_skips_missing_filename);
	suite.add_test("kad_keyword_parse_truncated", test_parse_truncated_rejected);
	suite.add_test("kad_keyword_parse_malformed", test_parse_malformed_tag_rejected);
	suite.add_test("kad_keyword_parse_oversized_count", test_parse_oversized_count_rejected);
	suite.add_test("kad_keyword_uint64_filesize", test_parse_uint64_filesize);
	suite.add_test("kad_keyword_bsob_filesize", test_parse_bsob_filesize);
	suite.add_test("kad_keyword_availability_cap", test_availability_cap);
	suite.add_test("kad_keyword_duplicate_and_owner", test_duplicate_hash_budget);
	suite.add_test("kad_keyword_budget_cap", test_keyword_budget_cap);
	suite.add_test("kad_keyword_fail_closed_classify", test_unsolicited_expired_mismatch_fail_closed);
	suite.add_test("kad_keyword_source_tags_not_hits", test_source_shaped_tags_are_not_keyword_hits);
}

ENVY_REGISTER_TEST_MODULE(register_kad_keyword_search_smoke_tests);
