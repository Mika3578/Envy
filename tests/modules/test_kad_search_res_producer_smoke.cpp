//
// test_kad_search_res_producer_smoke.cpp
//
// Round-trip and framing tests for outbound Kad2 SEARCH_RES (#427).
// Pure helpers only — no CKademlia / sockets.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"
#include "../../Envy/KadSearchResDelivery.h"

#include <cstring>
#include <vector>

static void FillId(BYTE* p, BYTE b)
{
	memset(p, b, KAD_ID_SIZE);
}

static bool test_search_res_build_rejects_oversize_page()
{
	BYTE sender[KAD_ID_SIZE];
	BYTE target[KAD_ID_SIZE];
	FillId(sender, 0x11);
	FillId(target, 0x22);
	std::vector<KadSearchResEmitEntry> entries(KAD_SEARCH_RES_PAGE_MAX + 1);
	std::vector<BYTE> body;
	return !KadBuildSearchResBody(
	    body, sender, target, entries.data(),
	    static_cast<WORD>(entries.size()));
}

static bool test_search_res_build_zero_count_header_only()
{
	BYTE sender[KAD_ID_SIZE];
	BYTE target[KAD_ID_SIZE];
	FillId(sender, 0x11);
	FillId(target, 0x22);
	std::vector<BYTE> body;
	if (!KadBuildSearchResBody(body, sender, target, nullptr, 0))
		return false;
	if (body.size() != KAD_SEARCH_RES_MIN_HEADER)
		return false;
	return body[0] == 0x11 && body[KAD_ID_SIZE] == 0x22 &&
	       body[KAD_ID_SIZE * 2] == 0 && body[KAD_ID_SIZE * 2 + 1] == 0;
}

static bool test_search_res_roundtrip_one_source()
{
	BYTE sender[KAD_ID_SIZE];
	BYTE target[KAD_ID_SIZE];
	FillId(sender, 0xA1);
	FillId(target, 0xB2);

	KadSearchResEmitEntry entry{};
	FillId(entry.answerId, 0xC3);
	entry.sourceType = KAD_SOURCE_TYPE_HIGHID;
	entry.sourceIp = 0x01020304;
	entry.tcpPort = 4662;
	entry.udpPort = 4672;

	std::vector<BYTE> body;
	if (!KadBuildSearchResBody(body, sender, target, &entry, 1))
		return false;

	BYTE parsedSender[KAD_ID_SIZE];
	BYTE parsedTarget[KAD_ID_SIZE];
	WORD count = 0;
	std::vector<KadSourceCandidate> out;
	if (!KadParseSearchResBody(
	        body.data(), body.size(), parsedSender, parsedTarget, count, &out))
		return false;
	if (count != 1 || out.size() != 1)
		return false;
	if (memcmp(parsedSender, sender, KAD_ID_SIZE) != 0)
		return false;
	if (memcmp(parsedTarget, target, KAD_ID_SIZE) != 0)
		return false;
	if (memcmp(out[0].contactId, entry.answerId, KAD_ID_SIZE) != 0)
		return false;
	if (!out[0].sawSourceType || out[0].sourceType != KAD_SOURCE_TYPE_HIGHID)
		return false;
	if (!out[0].sawSourceIp || out[0].sourceIp != entry.sourceIp)
		return false;
	if (!out[0].sawTcpPort || out[0].tcpPort != entry.tcpPort)
		return false;
	if (out[0].udpPort != entry.udpPort)
		return false;

	KadEd2kSourceParams params;
	return KadMapSourceCandidateToEd2k(out[0], params) && params.deliverable &&
	       params.nClientPort == 4662;
}

static bool test_search_res_roundtrip_multiple_and_start_slice()
{
	BYTE sender[KAD_ID_SIZE];
	BYTE target[KAD_ID_SIZE];
	FillId(sender, 0x11);
	FillId(target, 0x22);

	KadSearchResEmitEntry entries[3]{};
	for (int i = 0; i < 3; ++i)
	{
		FillId(entries[i].answerId, static_cast<BYTE>(0x30 + i));
		entries[i].sourceType = KAD_SOURCE_TYPE_HIGHID;
		entries[i].sourceIp = 0x01020300u + static_cast<DWORD>(i + 1);
		entries[i].tcpPort = static_cast<WORD>(4662 + i);
		entries[i].udpPort = static_cast<WORD>(4672 + i);
	}

	// Emit the page starting at index 1 (two results), mirroring StartPosition.
	std::vector<BYTE> body;
	if (!KadBuildSearchResBody(body, sender, target, entries + 1, 2))
		return false;

	WORD count = 0;
	std::vector<KadSourceCandidate> out;
	if (!KadParseSearchResBody(body.data(), body.size(), nullptr, nullptr, count, &out))
		return false;
	if (count != 2 || out.size() != 2)
		return false;
	if (out[0].contactId[0] != 0x31 || out[1].contactId[0] != 0x32)
		return false;
	return out[0].tcpPort == 4663 && out[1].tcpPort == 4664;
}

static bool test_search_res_legacy_private_body_rejected()
{
	// Legacy Envy producer: <Target 16><Count uint8><SourceID><IP><UDP><TCP>...
	std::vector<BYTE> legacy;
	for (int i = 0; i < KAD_ID_SIZE; ++i)
		legacy.push_back(0xAA);
	legacy.push_back(1); // uint8 count
	for (int i = 0; i < KAD_ID_SIZE; ++i)
		legacy.push_back(0xBB);
	legacy.push_back(0x04);
	legacy.push_back(0x03);
	legacy.push_back(0x02);
	legacy.push_back(0x01); // ip
	legacy.push_back(0x40);
	legacy.push_back(0x12); // udp
	legacy.push_back(0x36);
	legacy.push_back(0x12); // tcp
	legacy.push_back(0);    // tag count

	WORD count = 99;
	std::vector<KadSourceCandidate> out;
	return !KadParseSearchResBody(legacy.data(), legacy.size(), nullptr, nullptr, count, &out);
}

void register_kad_search_res_producer_smoke_tests(TestSuite& suite)
{
	suite.add_test(
	    "kad_search_res_build_rejects_oversize_page",
	    test_search_res_build_rejects_oversize_page);
	suite.add_test(
	    "kad_search_res_build_zero_count_header_only",
	    test_search_res_build_zero_count_header_only);
	suite.add_test(
	    "kad_search_res_roundtrip_one_source",
	    test_search_res_roundtrip_one_source);
	suite.add_test(
	    "kad_search_res_roundtrip_multiple_and_start_slice",
	    test_search_res_roundtrip_multiple_and_start_slice);
	suite.add_test(
	    "kad_search_res_legacy_private_body_rejected",
	    test_search_res_legacy_private_body_rejected);
}

ENVY_REGISTER_TEST_MODULE(register_kad_search_res_producer_smoke_tests);
