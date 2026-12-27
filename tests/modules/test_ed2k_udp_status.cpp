// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/Ed2kUdpStatus.h"

namespace
{
bool test_ed2k_status_request()
{
	using Request = Ed2kUdpStatusRequest;
	constexpr std::uint32_t key = 0x55aa1234u;
	constexpr std::uint64_t sent = 0xfffffff0ull;
	Request request;
	if (request.Consume(0, 4661, 4665, sent))
		return false;
	request = { sent + 40, key, 4665 };
	if (request.Consume(key + 1, 4661, 4665, sent) ||
	    request.Consume(key, 4661, 4666, sent) ||
	    request.Consume(key, 4662, 4665, sent))
		return false;
	if (!request.Consume(key, 4661, 4665, sent + 40) ||
	    request.Consume(key, 4661, 4665, sent + 40))
		return false;
	request = { sent + 40, key, 65535 };
	return !request.Expire(sent + 40) && !request.Consume(key, 65531, 65535, sent + 41) &&
	       request.Expire(sent + 41) && !request.Expire(sent + 42) && request.challenge == 0 &&
	       Request::UdpPort(0) == 0 && Request::UdpPort(65531) == 65535 &&
	       Request::UdpPort(65532) == 0 && Request::UdpPort(65535) == 0;
}
} // namespace

void register_ed2k_udp_status_tests(TestSuite& suite)
{
	suite.add_test("ED2K status requires a current single-use request", test_ed2k_status_request);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_udp_status_tests);
