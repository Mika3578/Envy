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

bool test_udp_search_port_does_not_wrap()
{
	return Ed2kSearchUdpPort(0) == 0 && Ed2kSearchUdpPort(4661) == 4665 &&
	       Ed2kSearchUdpPort(65531) == 65535 && Ed2kSearchUdpPort(65532) == 0 &&
	       Ed2kSearchUdpPort(65535) == 0;
}

}

void register_ed2k_udp_search_tests(TestSuite& suite)
{
	suite.add_test("ED2K UDP search: capture opcode before recycling", test_udp_search_recycled_packet);
	suite.add_test("ED2K UDP search: no request on failure", test_udp_search_no_request_on_failure);
	suite.add_test("ED2K UDP search: reject wrapped port", test_udp_search_port_does_not_wrap);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_udp_search_tests);
