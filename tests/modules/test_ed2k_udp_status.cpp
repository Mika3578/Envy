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

bool test_ed2k_server_import_priority()
{
	using Action = Ed2kServerImport;
	Ed2kUdpStatusRequest request;
	constexpr std::uint64_t now = 0x100000020ull;
	if (request.ImportPolicy(4661, 4662, 0, now) != Action::Full ||
	    request.ImportPolicy(4661, 4661, now, now) != Action::MetadataOnly ||
	    request.ImportPolicy(4661, 4662, now, now) != Action::Skip ||
	    request.ImportPolicy(4661, 4662, now, now + 1) != Action::Full)
		return false;

	request = { now + 5, 123, 4665 };
	return request.ImportPolicy(4661, 4662, now, now + 5) == Action::Skip &&
	       request.ImportPolicy(4661, 4661, now, now + 5) == Action::Full &&
	       request.ImportPolicy(4661, 4662, now, now + 6) == Action::Full &&
	       request.Consume(123, 4661, 4665, now + 5);
}
} // namespace

void register_ed2k_udp_status_tests(TestSuite& suite)
{
	suite.add_test("ED2K status requires a current single-use request", test_ed2k_status_request);
	suite.add_test("ED2K server lists respect pending and recent status", test_ed2k_server_import_priority);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_udp_status_tests);
