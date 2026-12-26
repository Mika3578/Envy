//
// test_ed2k_udp_search.cpp
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kUdpSearch.h"

namespace
{
struct SearchPacket
{
	std::uint8_t m_nType;
};

bool test_udp_search_recycled_packet()
{
	constexpr std::uint8_t requests[] = { 0x90, 0x92, 0x98, 0x94, 0x9a };
	for (const auto opcode : requests)
	{
		SearchPacket packet{ opcode };
		const auto sent = Ed2kSendUdpSearch(&packet, [](SearchPacket* p) {
			// Immediate reuse by a different kind of request.
			p->m_nType = p->m_nType == 0x94 || p->m_nType == 0x9a ? 0x98 : 0x94;
			return true;
		});
		if (sent != opcode || packet.m_nType == opcode)
			return false;
	}
	return true;
}

bool test_udp_search_no_request_on_failure()
{
	int calls = 0;
	const auto fail = [&](SearchPacket*) {
		++calls;
		return false;
	};
	SearchPacket packet{ 0x98 };
	SearchPacket* missing = nullptr;
	return Ed2kSendUdpSearch(missing, fail) == 0 && calls == 0 &&
	       Ed2kSendUdpSearch(&packet, fail) == 0 && calls == 1;
}

struct BatchHash
{
	unsigned int value;
	friend bool validAndEqual(BatchHash a, BatchHash b) { return a.value && a.value == b.value; }
};

bool test_udp_batch_rechecks_downloads()
{
	struct File
	{
		BatchHash m_oED2K;
		std::uint32_t m_tLastED2KGlobal;
	};
	File files[] = { { { 1 }, 10 }, { { 9 }, 10 }, { { 3 }, 12 } };
	Ed2kUdpSourceBatch<BatchHash> batch;
	batch.entries = { { 0, { 1 }, 10 }, { 1, { 2 }, 10 }, { 2, { 3 }, 10 }, { 3, { 4 }, 10 } };
	batch.sentAt = 20;
	batch.Apply([&](std::uint32_t serial) { return serial < 3 ? &files[serial] : nullptr; });
	return batch.entries.empty() && files[0].m_tLastED2KGlobal == 20 && files[1].m_tLastED2KGlobal == 10 &&
	       files[2].m_tLastED2KGlobal == 12;
}

bool test_udp_search_port_does_not_wrap()
{
	return Ed2kSearchUdpPort(0) == 0 && Ed2kSearchUdpPort(4661) == 4665 &&
	       Ed2kSearchUdpPort(65531) == 65535 && Ed2kSearchUdpPort(65532) == 0 &&
	       Ed2kSearchUdpPort(65535) == 0;
}

}

void register_ed2k_udp_search_tests(TestSuite& suite)
{
	suite.add_test("ED2K UDP search: preserve replaced and newer downloads", test_udp_batch_rechecks_downloads);
	suite.add_test("ED2K UDP search: capture opcode before recycling", test_udp_search_recycled_packet);
	suite.add_test("ED2K UDP search: no request on failure", test_udp_search_no_request_on_failure);
	suite.add_test("ED2K UDP search: reject wrapped port", test_udp_search_port_does_not_wrap);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_udp_search_tests);
