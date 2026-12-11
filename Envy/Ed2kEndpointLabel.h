//
// Ed2kEndpointLabel.h
//
// Display label for an ED2K client endpoint (no network / MFC), shared by
// CEDClient and EnvyTests.
//
// An ED2K client ID below 2^24 is a LowID: a server-assigned number, not an
// IPv4 address. Envy keeps it in the client's sockaddr slot, so formatting
// that slot with inet_ntoa printed pseudo addresses such as 150.185.52.0 in
// connection and timeout logs. A LowID is reached only through its server
// callback, so the label names the ID and that server instead.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>
#include <cwchar>
#include <string>

// Same rule as CEDPacket::IsLowID.
constexpr bool Ed2kClientIdIsLowId(std::uint32_t nClientID) noexcept
{
	return nClientID > 0 && nClientID < 16777216u;
}

// "LowID <id> via a.b.c.d:port", or "LowID <id>" when the server is unknown
// (all-zero address or port 0). pServerIPv4 holds the address bytes in wire
// (network) order, as in IN_ADDR.
inline std::wstring Ed2kLowIdLabel(std::uint32_t nClientID, const unsigned char pServerIPv4[4],
                                   std::uint16_t nServerPort)
{
	wchar_t szLabel[64] = {};
	const bool bServer = pServerIPv4 != nullptr && nServerPort != 0 &&
	                     (pServerIPv4[0] | pServerIPv4[1] | pServerIPv4[2] | pServerIPv4[3]) != 0;

	if (bServer)
		std::swprintf(szLabel, sizeof(szLabel) / sizeof(szLabel[0]), L"LowID %u via %u.%u.%u.%u:%u",
		              static_cast<unsigned>(nClientID), static_cast<unsigned>(pServerIPv4[0]),
		              static_cast<unsigned>(pServerIPv4[1]), static_cast<unsigned>(pServerIPv4[2]),
		              static_cast<unsigned>(pServerIPv4[3]), static_cast<unsigned>(nServerPort));
	else
		std::swprintf(szLabel, sizeof(szLabel) / sizeof(szLabel[0]), L"LowID %u",
		              static_cast<unsigned>(nClientID));

	return std::wstring(szLabel);
}
