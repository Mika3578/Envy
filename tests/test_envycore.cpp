//
// test_envycore.cpp
//
// Characterization / smoke tests for the EnvyCore scaffold.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "envycore/core.hpp"
#include "envycore/packet_framing.hpp"
#include "envycore/version.hpp"

#include <cstdio>
#include <cstring>

namespace
{

int g_nFailed = 0;

void Expect(bool bCondition, const char* pszName)
{
	if (bCondition)
	{
		std::printf("PASS %s\n", pszName);
		return;
	}

	std::printf("FAIL %s\n", pszName);
	++g_nFailed;
}

} // namespace

int main()
{
	Expect(std::strcmp(envy::core::kVersionString, "0.1.0") == 0, "version_string");
	Expect(!envy::core::IsInitialized(), "init_starts_false");
	Expect(envy::core::Initialize(), "initialize");
	Expect(envy::core::IsInitialized(), "init_true");
	envy::core::Shutdown();
	Expect(!envy::core::IsInitialized(), "shutdown");

	// Characterization vs Envy/PacketLengthValidate.h ED2K / BT predicates.
	constexpr std::uint32_t kEd2kTcpHeaderSize = 6u;
	Expect(!envy::core::framing::Ed2kTcpPacketLengthOk(kEd2kTcpHeaderSize, kEd2kTcpHeaderSize, 0),
		"ed2k_reject_zero_length");
	Expect(envy::core::framing::Ed2kTcpPacketLengthOk(kEd2kTcpHeaderSize, kEd2kTcpHeaderSize, 1),
		"ed2k_accept_type_only");
	Expect(!envy::core::framing::Ed2kTcpPacketLengthOk(kEd2kTcpHeaderSize, kEd2kTcpHeaderSize, 11),
		"ed2k_reject_body_overflow");

	Expect(envy::core::framing::BtIsKeepAliveLength(0), "bt_keepalive");
	Expect(envy::core::framing::BtPacketLengthOk(1), "bt_len_min");
	Expect(envy::core::framing::BtPacketLengthOk(envy::core::framing::kBtPacketLengthMax), "bt_len_max");
	Expect(!envy::core::framing::BtPacketLengthOk(0), "bt_len_reject_zero");
	Expect(!envy::core::framing::BtPacketLengthOk(envy::core::framing::kBtPacketLengthMax + 1u),
		"bt_len_reject_over_max");
	Expect(envy::core::framing::BtExtensionPayloadLengthOk(2), "bt_ext_ok");
	Expect(!envy::core::framing::BtExtensionPayloadLengthOk(1), "bt_ext_reject");

	if (g_nFailed != 0)
	{
		std::printf("EnvyCoreTests: %d failure(s)\n", g_nFailed);
		return 1;
	}

	std::printf("EnvyCoreTests: all passed\n");
	return 0;
}
