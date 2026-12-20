// SPDX-License-Identifier: AGPL-3.0-or-later
// libFuzzer target: Kad2 HELLO parser (KadParseHello in Envy/KadHello.h).
// Input is untrusted network data. Invariants checked on every accepted input.

#include <cstdint>
#include <cstdlib>

#include "../../Envy/KadHello.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	KadHello hello;
	if (!KadParseHello(data, size, hello))
		return 0;

	// consumed is the number of bytes actually read; it can never exceed the input.
	if (hello.consumed > size)
		std::abort();
	if (hello.consumed < KadHelloFixedBytes)
		std::abort();

	// Derived helpers must not read out of range or misbehave on any accepted value.
	(void)hello.UdpFirewalled();
	(void)hello.TcpFirewalled();
	(void)hello.RequestsAck();
	(void)KadHelloContactUdpPort(hello, 4672);
	(void)KadHelloMayEnterRoutingTable(hello);
	return 0;
}
