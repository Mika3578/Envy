//
// Ed2kSourceAddressPolicy.h
//
// Pure helpers for ED2K HighID dial admission (MFC-free).
// Align always-reserved IPv4 prefixes with CNetwork::IsReserved in Network.cpp
// (multicast 224-239/8, Class E 240-255/8, and the fixed IANA cases below).
// Private/RFC1918 handling stays in CNetwork::IsReserved / IsFirewalledAddress
// with Settings.Connection.IgnoreLocalIP and Settings.Experimental.LAN_Mode so
// legitimate LAN discovery is preserved.
//
// Callers must not pass LowID client-id values here as dial targets: LowID is
// push/callback only (CEDPacket::IsLowID). Production ED2K ingest and
// CEDClients::Connect call CNetwork::IsReserved, which also applies the
// IgnoreLocalIP / LAN_Mode private-range policy. This helper is the
// always-reserved subset for MFC-free Kad mapping and tests.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

// True for IPv4 addresses that must never be used as an ED2K HighID TCP dial
// target, independent of IgnoreLocalIP / LAN_Mode (multicast, Class E, and the
// fixed reserved first-octet, documentation and benchmark prefixes).
inline int Ed2kIpv4IsAlwaysReserved(std::uint32_t nSaddr)
{
	const unsigned char* ip = reinterpret_cast<const unsigned char*>(&nSaddr);
	const unsigned char i1 = ip[0];
	const unsigned char i2 = ip[1];
	const unsigned char i3 = ip[2];

	// 224-239/8 multicast; 240-255/8 Class E (includes 255.255.255.255)
	if (i1 >= 224)
		return TRUE;

	switch (i1)
	{
	case 0:   // 0/8
	case 6:   // USA Army ISC
	case 7:   // BGP
	case 11:  // USA DOD legacy
	case 55:  // USA Armed Forces
	case 127: // loopback
		return TRUE;

	case 192:
		// 192.0.2.0/24 documentation; 192.88.99.0/24 6to4 anycast
		if (i2 == 0 && i3 == 2)
			return TRUE;
		if (i2 == 88 && i3 == 99)
			return TRUE;
		break;

	case 198:
		// 198.18.0.0/15 benchmarking and 198.51.100.0/24 documentation.
		if (i2 == 18 || i2 == 19 || (i2 == 51 && i3 == 100))
			return TRUE;
		break;

	case 203:
		if (i2 == 0 && i3 == 113) // 203.0.113.0/24 documentation
			return TRUE;
		break;

	case 204:
		if (i2 == 152 && (i3 == 64 || i3 == 65))
			return TRUE;
		break;

	default:
		break;
	}

	return FALSE;
}

// LowID threshold matches CEDPacket::IsLowID / eMule IsLowID.
inline int Ed2kClientIdIsLowId(std::uint32_t nClientId)
{
	return nClientId > 0 && nClientId < 16777216u ? TRUE : FALSE;
}

// Server search and FOUNDSOURCES send ED2K ClientIDs. LowID is the numeric
// range. The port field is the peer TCP port for both LowID and HighID, so
// port 0 is not the LowID signal on that path. A HighID ending in .0 is
// numerically LowID here; the server wire has no separate HighID class.
inline int Ed2kServerClientIdIsLowId(std::uint32_t nClientId)
{
	return Ed2kClientIdIsLowId(nClientId);
}

// After ingest, a LowID download source is stored with TCP port 0.
// A HighID whose IPv4 last octet is 0 has s_addr in the LowID range but
// keeps the peer port, so the port distinguishes that dial from a LowID
// callback. Do not use this helper on server search or FOUNDSOURCES.
inline int Ed2kClientIdUsesLowIdCallback(std::uint32_t nClientId, std::uint16_t nClientPort)
{
	return Ed2kClientIdIsLowId(nClientId) && nClientPort == 0 ? TRUE : FALSE;
}

// CDownloadSource push decision. bHighId is set when ingest already classified
// a HighID, including a converted *.*.*.0 address whose s_addr matches IsLowID.
inline int Ed2kDownloadSourceIsPushOnly(int bHighId, std::uint32_t nClientId)
{
	return !bHighId && Ed2kClientIdIsLowId(nClientId) ? TRUE : FALSE;
}

// Hello reports a server-assigned LowID or a HighID in s_addr form.
// The socket address resolves a low-range HighID ending in .0.
inline bool Ed2kHelloClientIdIsLowId(std::uint32_t nClientId, std::uint32_t nHostSaddr)
{
	return Ed2kClientIdIsLowId(nClientId) && nClientId != nHostSaddr;
}

// LowID is scoped to the server. A direct IPv4 ending in .0 can have exactly
// the same numeric value as a server-assigned LowID after hybrid decoding.
inline bool Ed2kClientRoutesMatch(bool bLowId, std::uint32_t nAddress, std::uint32_t nServer,
                                  bool bOtherLowId, std::uint32_t nOtherAddress, std::uint32_t nOtherServer)
{
	return bLowId == bOtherLowId && nAddress == nOtherAddress &&
	       (!bLowId || nServer == nOtherServer);
}

// Whether an ED2K client-id DWORD in in_addr.s_addr form may be used for a
// direct TCP dial. LowID returns FALSE (push path). Always-reserved HighIDs
// return FALSE. Private ranges are not decided here — use Network helpers.
inline int Ed2kHighIdMayDirectConnect(std::uint32_t nClientIdAsSaddr)
{
	if (Ed2kClientIdIsLowId(nClientIdAsSaddr))
		return FALSE;
	if (nClientIdAsSaddr == 0)
		return FALSE;
	return Ed2kIpv4IsAlwaysReserved(nClientIdAsSaddr) ? FALSE : TRUE;
}
