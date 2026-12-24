//
// test_ed2k_search_result_meta.cpp
//
// Golden checks for ED2K search-result metadata validation and the
// production wiring in CQueryHit::ReadEDPacket.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kSearchResultMeta.h"

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>

namespace
{

std::string read_query_hit()
{
	const char* paths[] = {
		"../Envy/QueryHit.cpp",
		"../../Envy/QueryHit.cpp",
		"Envy/QueryHit.cpp",
		"../../../Envy/QueryHit.cpp"
	};
	for (const char* path : paths)
	{
		std::ifstream in(path, std::ios::binary);
		if (!in)
			continue;
		return std::string((std::istreambuf_iterator<char>(in)),
		                   std::istreambuf_iterator<char>());
	}
	return std::string();
}

std::string function_body(const std::string& content, const char* signature)
{
	const size_t start = content.find(signature);
	if (start == std::string::npos)
		return std::string();
	const size_t brace = content.find('{', start);
	if (brace == std::string::npos)
		return std::string();
	int depth = 0;
	for (size_t i = brace; i < content.size(); ++i)
	{
		if (content[i] == '{')
			++depth;
		else if (content[i] == '}')
		{
			--depth;
			if (depth == 0)
				return content.substr(brace, i - brace + 1);
		}
	}
	return std::string();
}

} // namespace

static bool test_complete_sources_unknown_when_missing_or_wrong_type()
{
	std::uint32_t nValue = 7;
	return !Ed2kSearchAcceptCompleteSources(kEd2kSearchTagString, 0, &nValue) &&
	       !Ed2kSearchAcceptCompleteSources(0x04u, 3, &nValue);
}

static bool test_complete_sources_zero_is_known()
{
	std::uint32_t nValue = 9;
	return Ed2kSearchAcceptCompleteSources(kEd2kSearchTagInt, 0, &nValue) && nValue == 0;
}

static bool test_complete_sources_keeps_exact_count()
{
	std::uint32_t nOne = 0;
	std::uint32_t nLarge = 0;
	return Ed2kSearchAcceptCompleteSources(kEd2kSearchTagInt, 1, &nOne) && nOne == 1 &&
	       Ed2kSearchAcceptCompleteSources(kEd2kSearchTagInt, 40000, &nLarge) && nLarge == 40000 &&
	       !Ed2kSearchAcceptCompleteSources(kEd2kSearchTagInt, 0x100000000ull, &nLarge);
}

static bool test_bitrate_length_and_codec_reject_bad_values()
{
	std::uint32_t nBitrate = 0;
	std::uint32_t nLength = 0;
	return !Ed2kSearchAcceptBitrate(kEd2kSearchTagInt, 0, &nBitrate) &&
	       Ed2kSearchAcceptBitrate(kEd2kSearchTagInt, 192, &nBitrate) && nBitrate == 192 &&
	       !Ed2kSearchAcceptLength(kEd2kSearchTagString, 120, &nLength) &&
	       Ed2kSearchAcceptLength(kEd2kSearchTagInt, 215, &nLength) && nLength == 215 &&
	       Ed2kSearchAcceptCodec(kEd2kSearchTagString, 4) &&
	       !Ed2kSearchAcceptCodec(kEd2kSearchTagInt, 4) &&
	       !Ed2kSearchAcceptCodec(kEd2kSearchTagString, 0) &&
	       !Ed2kSearchAcceptCodec(kEd2kSearchTagString, kEd2kSearchCodecMax + 1);
}

static bool test_last_seen_complete_keeps_zero_and_timestamp()
{
	std::uint32_t nNow = 1;
	std::uint32_t nThen = 0;
	return Ed2kSearchAcceptLastSeenComplete(kEd2kSearchTagInt, 0, &nNow) && nNow == 0 &&
	       Ed2kSearchAcceptLastSeenComplete(kEd2kSearchTagInt, 1700000000u, &nThen) &&
	       nThen == 1700000000u &&
	       !Ed2kSearchAcceptLastSeenComplete(kEd2kSearchTagString, 1, &nThen);
}

static bool test_zero_complete_sources_warn_only_after_size()
{
	return !Ed2kSearchWarnNoCompleteSources(false, 0, true) &&
	       !Ed2kSearchWarnNoCompleteSources(true, 0, false) &&
	       !Ed2kSearchWarnNoCompleteSources(true, 2, true) &&
	       Ed2kSearchWarnNoCompleteSources(true, 0, true);
}

static bool test_duplicate_hash_keeps_highest_known_complete_count()
{
	bool bKnown = false;
	std::uint32_t nCount = 0;
	Ed2kSearchMergeCompleteSources(bKnown, nCount, false, 0);
	if (bKnown)
		return false;
	Ed2kSearchMergeCompleteSources(bKnown, nCount, true, 0);
	if (!bKnown || nCount != 0)
		return false;
	Ed2kSearchMergeCompleteSources(bKnown, nCount, true, 4);
	Ed2kSearchMergeCompleteSources(bKnown, nCount, true, 2);
	Ed2kSearchMergeCompleteSources(bKnown, nCount, false, 9);
	return bKnown && nCount == 4;
}

static bool test_legacy_match_cache_versions_omit_new_fields()
{
	return Ed2kSearchMetaArchiveHasFields(2) &&
	       !Ed2kSearchMetaArchiveHasFields(1) &&
	       !Ed2kSearchMetaArchiveHasFields(1000) &&
	       !Ed2kSearchMetaArchiveHasFields(0);
}

static bool test_read_ed_packet_stores_validated_metadata()
{
	const std::string body = function_body(read_query_hit(), "void CQueryHit::ReadEDPacket(");
	if (body.empty())
		return false;
	return body.find("Ed2kSearchAcceptCompleteSources") != std::string::npos &&
	       body.find("m_bCompleteSourcesKnown") != std::string::npos &&
	       body.find("Ed2kSearchWarnNoCompleteSources") != std::string::npos &&
	       (body.find("AddAttribute( L\"bitrate\", strBitrate )") != std::string::npos ||
	        body.find("AddAttribute(L\"bitrate\", strBitrate)") != std::string::npos) &&
	       (body.find("AddAttribute( L\"codec\", strCodec )") != std::string::npos ||
	        body.find("AddAttribute(L\"codec\", strCodec)") != std::string::npos) &&
	       body.find("//\tif ( ! strBitrate.IsEmpty() )") == std::string::npos &&
	       body.find("//\t\tm_pXML->AddAttribute( L\"codec\", strCodec );") == std::string::npos;
}

static bool test_title_artist_and_optional_schema_members()
{
	const std::string body = function_body(read_query_hit(), "void CQueryHit::ReadEDPacket(");
	return body.find("AddAttribute(L\"title\", strTitle)") != std::string::npos &&
	       body.find("AddAttribute( L\"artist\", strArtist )") != std::string::npos &&
	       body.find("GetMember(L\"codec\")") != std::string::npos &&
	       body.find("GetMember(L\"bitrate\")") != std::string::npos;
}

static bool test_serialize_uses_version_2_only()
{
	const std::string content = read_query_hit();
	return content.find("Ed2kSearchMetaArchiveHasFields(nVersion)") != std::string::npos &&
	       content.find("nVersion >= 2") == std::string::npos;
}

static bool test_native_file_size_keeps_all_bits()
{
	for (const auto value : { 0xffffffffull, 0x100000000ull, 0x100000007ull, 0x123456789abull })
	{
		Ed2kSearchFileSize size;
		size.SetHigh(kEd2kSearchTagInt, 7, false);
		size.SetSize(kEd2kSearchTagInt, value, true);
		if (size.Value() != value)
			return false;
	}
	return true;
}

static bool test_split_file_size_in_either_order()
{
	Ed2kSearchFileSize size;
	size.SetHigh(kEd2kSearchTagInt, 1, false);
	if (size.Value() != 0)
		return false;
	size.SetSize(kEd2kSearchTagInt, 0, false);
	if (size.Value() != 0x100000000ull)
		return false;
	Ed2kSearchFileSize other;
	other.SetSize(kEd2kSearchTagInt, 7, false);
	other.SetHigh(kEd2kSearchTagInt, 1, false);
	other.SetHigh(kEd2kSearchTagInt, 1, false);
	return other.Value() == 0x100000007ull;
}

static bool test_invalid_and_conflicting_size_tags()
{
	Ed2kSearchFileSize size;
	size.SetSize(kEd2kSearchTagString, 42, false);
	if (size.Value() != 0)
		return false;
	size.SetSize(kEd2kSearchTagInt, 42, false);
	size.SetSize(kEd2kSearchTagInt, 43, false);
	if (size.Value() != 0)
		return false;
	Ed2kSearchFileSize overflow;
	overflow.SetSize(kEd2kSearchTagInt, 42, false);
	overflow.SetHigh(kEd2kSearchTagInt, 0x100000000ull, true);
	Ed2kSearchFileSize unknown;
	unknown.SetSize(kEd2kSearchTagInt, UINT64_MAX, true);
	return overflow.Value() == 0 && unknown.Value() == 0;
}

static bool test_partial_warning_scales_before_narrowing()
{
	return Ed2kSearchPartialWarning(0) == 0 && Ed2kSearchPartialWarning(1) == 1 &&
	       Ed2kSearchPartialWarning(0x100000000ull) == 0x40000000u &&
	       Ed2kSearchPartialWarning(0x400000000ull) == UINT32_MAX;
}

void register_ed2k_search_result_meta_tests(TestSuite& suite)
{
	suite.add_test("ed2k_meta_title_artist_schema", test_title_artist_and_optional_schema_members);
	suite.add_test("ed2k_meta_native_size", test_native_file_size_keeps_all_bits);
	suite.add_test("ed2k_meta_split_size", test_split_file_size_in_either_order);
	suite.add_test("ed2k_meta_invalid_size", test_invalid_and_conflicting_size_tags);
	suite.add_test("ed2k_meta_large_partial_warning", test_partial_warning_scales_before_narrowing);
	suite.add_test("ed2k_meta_complete_unknown", test_complete_sources_unknown_when_missing_or_wrong_type);
	suite.add_test("ed2k_meta_complete_zero_known", test_complete_sources_zero_is_known);
	suite.add_test("ed2k_meta_complete_exact", test_complete_sources_keeps_exact_count);
	suite.add_test("ed2k_meta_media_reject_bad", test_bitrate_length_and_codec_reject_bad_values);
	suite.add_test("ed2k_meta_last_seen", test_last_seen_complete_keeps_zero_and_timestamp);
	suite.add_test("ed2k_meta_zero_complete_warn", test_zero_complete_sources_warn_only_after_size);
	suite.add_test("ed2k_meta_merge_max_known", test_duplicate_hash_keeps_highest_known_complete_count);
	suite.add_test("ed2k_meta_legacy_cache_versions", test_legacy_match_cache_versions_omit_new_fields);
	suite.add_test("ed2k_meta_serialize_version_2", test_serialize_uses_version_2_only);
	suite.add_test("ed2k_meta_production_wiring", test_read_ed_packet_stores_validated_metadata);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_search_result_meta_tests);
