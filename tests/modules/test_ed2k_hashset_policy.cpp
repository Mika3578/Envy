//
// test_ed2k_hashset_policy.cpp
//
// Checks the ED2K part-hashset gate used before block requests and before
// block data is accepted.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kHashsetPolicy.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <string>

static bool test_single_part_file_needs_no_hashset()
{
	return !Ed2kSizeNeedsPartHashset(0) &&
	       !Ed2kSizeNeedsPartHashset(1) &&
	       !Ed2kSizeNeedsPartHashset(kEd2kHashsetPartSize - 1) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetPartSize - 1, false);
}

static bool test_exact_part_size_needs_hashset()
{
	// The root covers the part and an empty trailing part, so it is not the
	// hash of the data and cannot verify it alone.
	return Ed2kSizeNeedsPartHashset(kEd2kHashsetPartSize) &&
	       !Ed2kMayTransferBlocks(kEd2kHashsetPartSize, false) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetPartSize, true);
}

static bool test_multi_part_file_waits_for_hashset()
{
	const std::uint64_t nTwoParts = kEd2kHashsetPartSize + 1;
	const std::uint64_t nLarge = 5ull * 1024ull * 1024ull * 1024ull;
	return !Ed2kMayTransferBlocks(nTwoParts, false) &&
	       Ed2kMayTransferBlocks(nTwoParts, true) &&
	       !Ed2kMayTransferBlocks(nLarge, false) &&
	       Ed2kMayTransferBlocks(nLarge, true);
}

static bool test_unknown_size_is_not_gated()
{
	return !Ed2kSizeNeedsPartHashset(kEd2kHashsetSizeUnknown) &&
	       Ed2kMayTransferBlocks(kEd2kHashsetSizeUnknown, false);
}

static bool test_constants_match_hashlib_and_stdafx()
{
	return kEd2kHashsetPartSize == 9728000ull &&
	       kEd2kHashsetSizeUnknown == 0xFFFFFFFFFFFFFFFFull;
}

static bool test_expected_part_hash_count()
{
	const std::uint64_t P = kEd2kHashsetPartSize;
	return Ed2kExpectedPartHashCount(1) == 1 &&
	       Ed2kExpectedPartHashCount(P - 1) == 1 &&
	       Ed2kExpectedPartHashCount(P) == 2 && // part + empty trailing part
	       Ed2kExpectedPartHashCount(P + 1) == 2 &&
	       Ed2kExpectedPartHashCount(2 * P - 1) == 2 &&
	       Ed2kExpectedPartHashCount(2 * P) == 3 &&
	       Ed2kExpectedPartHashCount(2 * P + 1) == 3;
}

static bool test_root_only_list_does_not_complete_multi_part()
{
	// A THEX md4 record with an empty body used to install a one-entry list,
	// which made NeedHashset() false and opened the block gate.
	const std::uint64_t P = kEd2kHashsetPartSize;
	return !Ed2kPartHashsetComplete(P, 1) &&
	       !Ed2kPartHashsetComplete(P + 1, 1) &&
	       Ed2kPartHashsetComplete(P + 1, 2) &&
	       !Ed2kPartHashsetComplete(P + 1, 3) &&
	       Ed2kPartHashsetComplete(P - 1, 1) &&
	       !Ed2kPartHashsetComplete(P - 1, 0);
}

static bool test_hashset_payload_size()
{
	const std::uint64_t P = kEd2kHashsetPartSize;
	return Ed2kPartHashsetPayloadComplete(P - 1, 0) &&   // root alone is enough
	       !Ed2kPartHashsetPayloadComplete(P + 1, 0) &&  // empty body rejected
	       !Ed2kPartHashsetPayloadComplete(P + 1, 16) && // root-only rejected
	       Ed2kPartHashsetPayloadComplete(P + 1, 32) &&
	       !Ed2kPartHashsetPayloadComplete(P + 1, 48) &&
	       Ed2kPartHashsetPayloadComplete(P, 32);
}

static std::string read_source(const char* szName)
{
	const std::array<std::string, 4> prefixes = { "../Envy/", "../../Envy/", "Envy/", "../../../Envy/" };
	for (const std::string& prefix : prefixes)
	{
		std::ifstream in(prefix + szName, std::ios::in | std::ios::binary);
		if (!in)
			continue;
		std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		// Windows checkouts may use CRLF; the patterns below expect LF.
		content.erase(std::remove(content.begin(), content.end(), '\r'), content.end());
		return content;
	}
	return std::string();
}

// Body of a top-level function: from its definition to the first closing
// brace at column 0.
static std::string function_body(const std::string& content, const char* szDefinition)
{
	const size_t nStart = content.find(szDefinition);
	if (nStart == std::string::npos)
		return std::string();
	const size_t nEnd = content.find("\n}", nStart);
	return content.substr(nStart, (nEnd == std::string::npos ? content.size() : nEnd) - nStart);
}

static bool test_fragment_requests_wait_for_hashset()
{
	const std::string content = read_source("DownloadTransferED2K.cpp");
	const std::string body = function_body(content, "bool CDownloadTransferED2K::SendFragmentRequests()");
	if (body.empty())
		return false;

	// Exact negated conditions: the gate branch runs only when blocks are not
	// allowed, and it asks for the hashset only when none was requested yet.
	const std::string kGate = "if (!BlocksAllowed())\n\t{";
	const std::string kAsk = "if (!m_bHashset)\n\t\t\treturn SendSecondaryRequest() != FALSE;";
	const size_t nGate = body.find(kGate);
	const size_t nGateEnd = nGate == std::string::npos ? std::string::npos : body.find("\n\t}", nGate);
	const size_t nAsk = body.find(kAsk, nGate == std::string::npos ? 0 : nGate);
	const size_t nRequest = body.find("ED2K_C2C_REQUESTPARTS");
	return nGate != std::string::npos && nGateEnd != std::string::npos &&
	       nAsk != std::string::npos && nRequest != std::string::npos &&
	       nGate < nAsk && nAsk < nGateEnd && nGateEnd < nRequest &&
	       body.find("BlocksAllowed()") == nGate + 5;  // no earlier, unnegated use
}

static bool test_block_data_handlers_check_gate_before_reading()
{
	const std::string content = read_source("DownloadTransferED2K.cpp");
	const std::array<const char*, 4> handlers = {
		"BOOL CDownloadTransferED2K::OnSendingPart(",
		"BOOL CDownloadTransferED2K::OnCompressedPart(",
		"BOOL CDownloadTransferED2K::OnSendingPart64(",
		"BOOL CDownloadTransferED2K::OnCompressedPart64("
	};
	for (const char* szHandler : handlers)
	{
		const std::string body = function_body(content, szHandler);
		const size_t nGate = body.find("if (!BlocksAllowed())");
		const size_t nOffset = body.find("ReadLongLE()");
		if (body.empty() || nGate == std::string::npos || nOffset == std::string::npos || nGate > nOffset)
			return false;
		if (body.compare(nGate, std::string("if (!BlocksAllowed())\n\t\treturn TRUE;").size(),
		                 "if (!BlocksAllowed())\n\t\treturn TRUE;") != 0)
			return false;
	}
	return true;
}

void register_ed2k_hashset_policy_tests(TestSuite& suite)
{
	suite.add_test("ed2k_hashset_single_part_not_gated", test_single_part_file_needs_no_hashset);
	suite.add_test("ed2k_hashset_exact_part_size_gated", test_exact_part_size_needs_hashset);
	suite.add_test("ed2k_hashset_multi_part_waits", test_multi_part_file_waits_for_hashset);
	suite.add_test("ed2k_hashset_unknown_size_not_gated", test_unknown_size_is_not_gated);
	suite.add_test("ed2k_hashset_constants", test_constants_match_hashlib_and_stdafx);
	suite.add_test("ed2k_hashset_expected_part_count", test_expected_part_hash_count);
	suite.add_test("ed2k_hashset_root_only_not_complete", test_root_only_list_does_not_complete_multi_part);
	suite.add_test("ed2k_hashset_payload_size", test_hashset_payload_size);
	suite.add_test("ed2k_hashset_fragment_requests_gated", test_fragment_requests_wait_for_hashset);
	suite.add_test("ed2k_hashset_block_handlers_gated", test_block_data_handlers_check_gate_before_reading);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_hashset_policy_tests);
