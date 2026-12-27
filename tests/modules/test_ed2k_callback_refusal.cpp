// SPDX-License-Identifier: AGPL-3.0-or-later

#include "../test_framework.h"
#include "../../Envy/Ed2kCallbackRefusal.h"

namespace
{
bool test_server_callback_refusals()
{
	using Form = Ed2kCallbackRefusal::Form;
	const std::uint8_t body[] = { 0x56, 0x34, 0x12, 0, 7, 0xff };
	if (Ed2kReadCallbackRefusal(nullptr, 0).form != Form::Anonymous ||
	    Ed2kReadCallbackRefusal(nullptr, 5).form != Form::Invalid)
		return false;
	for (std::size_t size = 1; size < 5; ++size)
	{
		if (Ed2kReadCallbackRefusal(body, size).form != Form::Invalid)
			return false;
	}
	for (std::size_t size = 5; size <= sizeof(body); ++size)
	{
		const auto refusal = Ed2kReadCallbackRefusal(body, size);
		if (refusal.form != Form::Targeted || refusal.target != 0x123456u || refusal.reason != 7)
			return false;
	}
	const std::uint8_t zero[] = { 0, 0, 0, 0, 5 };
	const std::uint8_t high[] = { 0, 0, 0, 1, 8 };
	const std::uint8_t last[] = { 0xff, 0xff, 0xff, 0, 0xfe };
	const auto unknown = Ed2kReadCallbackRefusal(last, sizeof(last));
	return Ed2kReadCallbackRefusal(zero, sizeof(zero)).form == Form::Invalid &&
	       Ed2kReadCallbackRefusal(high, sizeof(high)).form == Form::Invalid &&
	       unknown.form == Form::Targeted && unknown.target == 0xffffffu && unknown.reason == 0xfe;
}
} // namespace

void register_ed2k_callback_refusal_tests(TestSuite& suite)
{
	suite.add_test("ED2K server callback refusal payloads", test_server_callback_refusals);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_callback_refusal_tests);
