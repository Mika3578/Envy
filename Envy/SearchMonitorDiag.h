//
// SearchMonitorDiag.h
//
// Protocol-neutral Search Monitor diagnostic events for ED2K and Kad.
// These events are not CQuerySearch objects. Classic ED2K servers do not
// deliver other users' search terms to this client, and Kad keyword
// requests carry a target identifier rather than clear text.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

// Opcode values match Envy/EDPacket.h and Envy/KadOpcodes.h.
constexpr std::uint8_t SMD_ED2K_C2S_SEARCHREQUEST = 0x16;
constexpr std::uint8_t SMD_ED2K_C2S_GETSOURCES = 0x19;
constexpr std::uint8_t SMD_ED2K_C2S_MORERESULTS = 0x21;
constexpr std::uint8_t SMD_ED2K_S2C_SEARCHRESULTS = 0x33;
constexpr std::uint8_t SMD_ED2K_S2C_FOUNDSOURCES = 0x42;
constexpr std::uint8_t SMD_ED2K_C2SG_SEARCHREQUEST3 = 0x90;
constexpr std::uint8_t SMD_ED2K_C2SG_SEARCHREQUEST2 = 0x92;
constexpr std::uint8_t SMD_ED2K_C2SG_GETSOURCES2 = 0x94;
constexpr std::uint8_t SMD_ED2K_C2SG_SEARCHREQUEST = 0x98;
constexpr std::uint8_t SMD_ED2K_S2CG_SEARCHRESULT = 0x99;
constexpr std::uint8_t SMD_ED2K_C2SG_GETSOURCES = 0x9A;
constexpr std::uint8_t SMD_ED2K_S2CG_FOUNDSOURCES = 0x9B;

constexpr std::uint8_t SMD_KAD_SEARCH_KEY_REQ = 0x33;
constexpr std::uint8_t SMD_KAD_SEARCH_SOURCE_REQ = 0x34;
constexpr std::uint8_t SMD_KAD_SEARCH_RES = 0x3B;

constexpr std::size_t SMD_HASH_SIZE = 16;
constexpr std::size_t SMD_KAD_SEARCH_RES_MIN_HEADER = 34;
constexpr std::size_t SMD_TEXT_MAX = 160;

enum SearchMonitorDiagProtocol
{
	SMD_PROTOCOL_ED2K = 3,
	SMD_PROTOCOL_KAD = 8
};

enum SearchMonitorDiagDirection
{
	SMD_DIR_IN = 0,
	SMD_DIR_OUT = 1
};

inline bool SearchMonitorDiagIsEd2kSearchOpcode(std::uint8_t nOpcode) noexcept
{
	switch (nOpcode)
	{
	case SMD_ED2K_C2S_SEARCHREQUEST:
	case SMD_ED2K_C2S_GETSOURCES:
	case SMD_ED2K_C2S_MORERESULTS:
	case SMD_ED2K_S2C_SEARCHRESULTS:
	case SMD_ED2K_S2C_FOUNDSOURCES:
	case SMD_ED2K_C2SG_SEARCHREQUEST3:
	case SMD_ED2K_C2SG_SEARCHREQUEST2:
	case SMD_ED2K_C2SG_GETSOURCES2:
	case SMD_ED2K_C2SG_SEARCHREQUEST:
	case SMD_ED2K_S2CG_SEARCHRESULT:
	case SMD_ED2K_C2SG_GETSOURCES:
	case SMD_ED2K_S2CG_FOUNDSOURCES:
		return true;
	default:
		return false;
	}
}

inline const char* SearchMonitorDiagEd2kTypeName(std::uint8_t nOpcode) noexcept
{
	switch (nOpcode)
	{
	case SMD_ED2K_C2S_SEARCHREQUEST:
	case SMD_ED2K_C2SG_SEARCHREQUEST:
	case SMD_ED2K_C2SG_SEARCHREQUEST2:
	case SMD_ED2K_C2SG_SEARCHREQUEST3:
		return "SearchRequest";
	case SMD_ED2K_C2S_GETSOURCES:
	case SMD_ED2K_C2SG_GETSOURCES:
	case SMD_ED2K_C2SG_GETSOURCES2:
		return "GetSources";
	case SMD_ED2K_C2S_MORERESULTS:
		return "SearchMore";
	case SMD_ED2K_S2C_SEARCHRESULTS:
	case SMD_ED2K_S2CG_SEARCHRESULT:
		return "SearchResults";
	case SMD_ED2K_S2C_FOUNDSOURCES:
	case SMD_ED2K_S2CG_FOUNDSOURCES:
		return "FoundSources";
	default:
		return nullptr;
	}
}

inline bool SearchMonitorDiagEd2kMinLengthOk(std::uint8_t nOpcode, std::size_t nPayload) noexcept
{
	switch (nOpcode)
	{
	case SMD_ED2K_C2S_SEARCHREQUEST:
	case SMD_ED2K_C2SG_SEARCHREQUEST:
	case SMD_ED2K_C2SG_SEARCHREQUEST2:
	case SMD_ED2K_C2SG_SEARCHREQUEST3:
		return nPayload >= 1;
	case SMD_ED2K_C2S_GETSOURCES:
	case SMD_ED2K_C2SG_GETSOURCES:
		return nPayload >= SMD_HASH_SIZE;
	case SMD_ED2K_C2SG_GETSOURCES2:
		return nPayload >= SMD_HASH_SIZE + 4;
	case SMD_ED2K_C2S_MORERESULTS:
		return true;
	case SMD_ED2K_S2C_SEARCHRESULTS:
		return nPayload >= 4;
	case SMD_ED2K_S2C_FOUNDSOURCES:
	case SMD_ED2K_S2CG_FOUNDSOURCES:
		return nPayload >= SMD_HASH_SIZE + 1;
	case SMD_ED2K_S2CG_SEARCHRESULT:
		return nPayload >= SMD_HASH_SIZE;
	default:
		return false;
	}
}

inline bool SearchMonitorDiagKadKeyReqOk(std::size_t nRemaining) noexcept
{
	return nRemaining >= SMD_HASH_SIZE;
}

inline bool SearchMonitorDiagKadSourceReqOk(std::size_t nRemaining) noexcept
{
	// Hash-only, legacy hash+size, or Kad2 hash+start+size.
	return nRemaining == SMD_HASH_SIZE || nRemaining == SMD_HASH_SIZE + 8 || nRemaining == SMD_HASH_SIZE + 2 + 8;
}

inline bool SearchMonitorDiagKadSearchResOk(std::size_t nRemaining) noexcept
{
	return nRemaining >= SMD_KAD_SEARCH_RES_MIN_HEADER;
}

inline void SearchMonitorDiagFormatHash(const std::uint8_t* pHash, char* pOut, std::size_t nOut) noexcept
{
	static const char kHex[] = "0123456789ABCDEF";
	if (!pOut || nOut == 0)
		return;
	pOut[0] = '\0';
	if (!pHash || nOut < (SMD_HASH_SIZE * 2 + 1))
		return;
	for (std::size_t i = 0; i < SMD_HASH_SIZE; ++i)
	{
		pOut[i * 2] = kHex[(pHash[i] >> 4) & 0x0f];
		pOut[i * 2 + 1] = kHex[pHash[i] & 0x0f];
	}
	pOut[SMD_HASH_SIZE * 2] = '\0';
}

inline bool SearchMonitorDiagIsTelemetryLabel(const char* pText) noexcept
{
	if (!pText)
		return false;
	return std::strncmp(pText, "[IN] ", 5) == 0 || std::strncmp(pText, "[OUT] ", 6) == 0;
}

// Telemetry rows may be re-run only when a local clear-text term is present.
// Hash identifiers are never treated as keywords.
inline bool SearchMonitorDiagAllowsRequery(const char* pSearchColumn) noexcept
{
	if (!SearchMonitorDiagIsTelemetryLabel(pSearchColumn))
		return true;
	if (std::strstr(pSearchColumn, " id=") != nullptr)
		return false;
	return std::strstr(pSearchColumn, ": ") != nullptr;
}

#if defined(__cplusplus) && defined(_MFC_VER)
class CSearchMonitorWnd;

// Queue a validated event. Callers may hold Kad or Transfers locks; this
// function must not take theApp.m_pSection. The queue lock is a mutex so a
// zero wait can fail instead of blocking behind the UI flush.
void SearchMonitorDiagPost(
    int nProtocol,
    int nDirection,
    LPCTSTR pszType,
    LPCTSTR pszLocalText,
    const std::uint8_t* pHash,
    const SOCKADDR_IN* pEndpoint,
    LPCTSTR pszStatus);

DWORD SearchMonitorDiagCurrentSeq();
void SearchMonitorDiagFlush(CSearchMonitorWnd* pWnd, DWORD& nSeq);
#endif
