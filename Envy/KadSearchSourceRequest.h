//
// KadSearchSourceRequest.h
//
// Pure helpers for Kad2 KADEMLIA2_SEARCH_SOURCE_REQ (0x34) outbound framing
// and the app-trigger policy that decides when an ED2K download may call
// CKademlia::SearchSource. Shared by CKademlia / CDownloadWithSearch and
// EnvyTests. No MFC / download UI coupling.
//
// Wire reference (aMule KademliaUDPListener.cpp / Search.cpp):
//   KADEMLIA2_SEARCH_SOURCE_REQ:
//     <FileHash 16><StartPosition uint16 LE><FileSize uint64 LE>
// StartPosition uses the low 15 bits (0..0x7FFF). Inbound also accepts
// exact 16-byte hash-only and 24-byte <FileHash 16><FileSize 8 LE> tails.
// The 8-byte size tail is decoded little-endian to match this helper's
// historical contract. Older CEDPacket WriteInt64 emission followed
// m_bBigEndian (TRUE by default); inbound FileSize is unused for store
// selection in this slice.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#ifndef KAD_ID_SIZE
#define KAD_ID_SIZE 16
#endif

constexpr uint16_t KAD_SEARCH_SOURCE_START_POSITION_MASK = 0x7fffu;
constexpr size_t KAD_SEARCH_SOURCE_REQ_LEGACY_BODY_SIZE = KAD_ID_SIZE + sizeof(uint64_t);
constexpr size_t KAD_SEARCH_SOURCE_REQ_TAIL_SIZE = sizeof(uint16_t) + sizeof(uint64_t);
constexpr size_t KAD_SEARCH_SOURCE_REQ_BODY_SIZE = KAD_ID_SIZE + KAD_SEARCH_SOURCE_REQ_TAIL_SIZE;

inline void KadWriteUInt16LE(uint8_t* out, uint16_t value)
{
	out[0] = static_cast<uint8_t>(value & 0xffu);
	out[1] = static_cast<uint8_t>((value >> 8) & 0xffu);
}

inline uint16_t KadReadUInt16LE(const uint8_t* in)
{
	return static_cast<uint16_t>(
	    static_cast<uint16_t>(in[0]) |
	    (static_cast<uint16_t>(in[1]) << 8));
}

inline void KadWriteUInt64LE(uint8_t* out, uint64_t value)
{
	for (size_t i = 0; i < sizeof(uint64_t); ++i)
		out[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xffu);
}

inline uint64_t KadReadUInt64LE(const uint8_t* in)
{
	uint64_t value = 0;
	for (size_t i = 0; i < sizeof(uint64_t); ++i)
		value |= (static_cast<uint64_t>(in[i]) << (8 * i));
	return value;
}

// Encode the maintained Kad2 layout into out. Returns bytes written, or 0 if
// outCap is too small. Integer fields are always little-endian regardless of
// CPacket::m_bBigEndian.
inline size_t KadEncodeSearchSourceRequest(
    uint8_t* out,
    size_t outCap,
    const uint8_t fileHash[KAD_ID_SIZE],
    uint16_t startPosition,
    uint64_t fileSize)
{
	if (out == nullptr || fileHash == nullptr)
		return 0;
	if (outCap < KAD_SEARCH_SOURCE_REQ_BODY_SIZE)
		return 0;

	std::memcpy(out, fileHash, KAD_ID_SIZE);
	KadWriteUInt16LE(
	    out + KAD_ID_SIZE,
	    static_cast<uint16_t>(startPosition & KAD_SEARCH_SOURCE_START_POSITION_MASK));
	KadWriteUInt64LE(out + KAD_ID_SIZE + sizeof(uint16_t), fileSize);
	return KAD_SEARCH_SOURCE_REQ_BODY_SIZE;
}

// Decode the bytes after FileHash. Accepted shapes are:
//   0 bytes  — legacy hash-only request
//   8 bytes  — legacy Envy <FileSize uint64 LE>
//   10 bytes — Kad2 <StartPosition uint16 LE><FileSize uint64 LE>
// Any other tail length is malformed and rejected.
inline bool KadDecodeSearchSourceRequestTail(
    const uint8_t* tail,
    size_t remaining,
    uint16_t& outStartPosition,
    uint64_t& outFileSize)
{
	outStartPosition = 0;
	outFileSize = 0;

	if (remaining == 0)
		return true;
	if (tail == nullptr)
		return false;

	if (remaining == sizeof(uint64_t))
	{
		outFileSize = KadReadUInt64LE(tail);
		return true;
	}
	if (remaining == KAD_SEARCH_SOURCE_REQ_TAIL_SIZE)
	{
		outStartPosition = static_cast<uint16_t>(
		    KadReadUInt16LE(tail) & KAD_SEARCH_SOURCE_START_POSITION_MASK);
		outFileSize = KadReadUInt64LE(tail + sizeof(uint16_t));
		return true;
	}
	return false;
}

// Feature flags and per-download period only (no routing-table lock).
// Period is wall-clock ms (GetTickCount style); tLastTrigger==0 means never
// triggered. Size must be known — FileSize is required on the wire.
inline bool KadSourceSearchScheduleReady(
    bool bEnableKad,
    bool bKadInitialized,
    bool bHasEd2kHash,
    bool bSizeKnown,
    uint32_t tNow,
    uint32_t tLastTrigger,
    uint32_t nMinPeriodMs)
{
	if (!bEnableKad || !bKadInitialized || !bHasEd2kHash || !bSizeKnown)
		return false;
	if (tLastTrigger != 0)
	{
		const uint32_t elapsed = tNow - tLastTrigger;
		if (elapsed < nMinPeriodMs)
			return false;
	}
	return true;
}

// App-trigger policy for calling SearchSource from ED2K download source
// acquisition. Requires a non-empty routing table so empty-table periods do
// not fan out one SearchSource call per download.
inline bool KadMayTriggerSourceSearch(
    bool bEnableKad,
    bool bKadInitialized,
    bool bHasEd2kHash,
    bool bSizeKnown,
    uint32_t tNow,
    uint32_t tLastTrigger,
    uint32_t nMinPeriodMs,
    uint32_t nRoutingContacts)
{
	if (!KadSourceSearchScheduleReady(
	        bEnableKad,
	        bKadInitialized,
	        bHasEd2kHash,
	        bSizeKnown,
	        tNow,
	        tLastTrigger,
	        nMinPeriodMs))
		return false;
	return nRoutingContacts != 0;
}

// True when the schedule is due but the routing table is empty: the caller
// should advance its per-download period (same timing as a prior empty
// SearchSource) and may bump the process-wide empty-skip aggregate.
inline bool KadShouldDeferEmptySourceSearch(
    bool bEnableKad,
    bool bKadInitialized,
    bool bHasEd2kHash,
    bool bSizeKnown,
    uint32_t tNow,
    uint32_t tLastTrigger,
    uint32_t nMinPeriodMs,
    uint32_t nRoutingContacts)
{
	if (nRoutingContacts != 0)
		return false;
	return KadSourceSearchScheduleReady(
	    bEnableKad,
	    bKadInitialized,
	    bHasEd2kHash,
	    bSizeKnown,
	    tNow,
	    tLastTrigger,
	    nMinPeriodMs);
}

// Process-wide aggregate empty-skip counter: at most once per nMinPeriodMs
// (simulated clock / GetTickCount style). Keeps one status-line bump instead
// of one increment per download.
inline bool KadMayRecordEmptySourceSearchSkip(
    uint32_t tNow,
    uint32_t tLastRecord,
    uint32_t nMinPeriodMs)
{
	if (tLastRecord != 0)
	{
		const uint32_t elapsed = tNow - tLastRecord;
		if (elapsed < nMinPeriodMs)
			return false;
	}
	return true;
}

// Contacts-available fairness (aMule PartFile + SearchManager / prefs):
//   * KadMaxSourceSearches default 30 (clamped 5..50)
//   * PrepareLookup returns null when AlreadySearchingFor(hash)
//   * DoKademliaFileRequest spacing KADEMLIAASKTIME = 1 s between starts
constexpr uint32_t KAD_MAX_CONCURRENT_SOURCE_SEARCHES = 30u;
constexpr uint32_t KAD_SOURCE_SEARCH_ASK_INTERVAL_MS = 1000u;
// aMule KadSourceReaskMinutes default (30), as milliseconds. Used as the
// per-download due period once contacts exist so a completed search does not
// immediately re-contend with downloads that have not searched yet.
constexpr uint32_t KAD_SOURCE_SEARCH_REASK_MS = 30u * 60u * 1000u;

enum class KadSourceSearchAdmit : uint8_t
{
	Emit = 0,
	SkipNotDue = 1,
	DeferEmpty = 2,
	SkipAlreadyActive = 3,
	DeferGlobalBudget = 4,
	DeferAskInterval = 5,
	DeferTransport = 6
};

// The previous outcome determines the wait. Contacts appearing after an
// empty tick must not turn a short retry into a full file reask.
struct KadSourceSearchSchedule
{
	uint32_t last = 0;
	KadSourceSearchAdmit previous = KadSourceSearchAdmit::SkipNotDue;

	bool IsReask() const
	{
		return previous == KadSourceSearchAdmit::Emit || previous == KadSourceSearchAdmit::SkipAlreadyActive;
	}

	bool Due(uint32_t now, uint32_t quarter) const
	{
		if (previous == KadSourceSearchAdmit::SkipNotDue)
			return true;
		const uint32_t wait = IsReask() && quarter < KAD_SOURCE_SEARCH_REASK_MS
		                          ? KAD_SOURCE_SEARCH_REASK_MS
		                          : quarter;
		return now - last >= wait;
	}

	void Record(uint32_t now, KadSourceSearchAdmit outcome)
	{
		if (outcome == KadSourceSearchAdmit::DeferGlobalBudget ||
		    outcome == KadSourceSearchAdmit::DeferAskInterval ||
		    outcome == KadSourceSearchAdmit::SkipNotDue)
			return;
		last = now;
		previous = outcome;
	}
};

// A silent network can hold all request slots for longer than a queue
// sweep. Give first attempts priority over repeats while they are being
// observed. A removed or paused download cannot leave a permanent claim.
struct KadSourceSearchPriority
{
	uint32_t lastFirst = 0;
	bool seen = false;

	bool Allow(uint32_t now, bool reask)
	{
		if (!reask)
		{
			lastFirst = now;
			seen = true;
			return true;
		}
		return !seen || now - lastFirst >= 5000u;
	}
};

struct KadSourceSearchStats
{
	uint32_t planned = 0;
	uint32_t started = 0;
	uint32_t datagrams = 0;
	uint32_t sendFailed = 0;
	uint32_t answered = 0;
	uint32_t expired = 0;
	uint32_t cancelled = 0;
};

// One socket acceptance is enough to keep the context for replies. A
// completely failed batch must not consume the long per-file reask.
template<typename Send>
KadSourceSearchAdmit KadDispatchSourceSearch(size_t count, Send send, KadSourceSearchStats& stats)
{
	++stats.planned;
	uint32_t sent = 0;
	for (size_t i = 0; i < count; ++i)
	{
		if (send(i))
			++sent;
		else
			++stats.sendFailed;
	}
	if (!sent)
		return KadSourceSearchAdmit::DeferTransport;
	++stats.started;
	stats.datagrams += sent;
	return KadSourceSearchAdmit::Emit;
}

// Pure admit policy for contacts-available source search. Inputs are snapshots
// (simulated clock / GetTickCount style); no I/O.
inline KadSourceSearchAdmit KadAdmitSourceSearch(
    bool bEnableKad,
    bool bKadInitialized,
    bool bHasEd2kHash,
    bool bSizeKnown,
    uint32_t tNow,
    uint32_t tLastTrigger,
    uint32_t nMinPeriodMs,
    uint32_t nRoutingContacts,
    bool bHashAlreadyActive,
    uint32_t nActiveSourceSearches,
    uint32_t nMaxConcurrent,
    uint32_t tLastGlobalAsk,
    uint32_t nAskIntervalMs)
{
	if (!KadSourceSearchScheduleReady(
	        bEnableKad,
	        bKadInitialized,
	        bHasEd2kHash,
	        bSizeKnown,
	        tNow,
	        tLastTrigger,
	        nMinPeriodMs))
		return KadSourceSearchAdmit::SkipNotDue;

	if (nRoutingContacts == 0)
		return KadSourceSearchAdmit::DeferEmpty;

	if (bHashAlreadyActive)
		return KadSourceSearchAdmit::SkipAlreadyActive;

	const uint32_t nBudget =
	    (nMaxConcurrent == 0) ? KAD_MAX_CONCURRENT_SOURCE_SEARCHES : nMaxConcurrent;
	if (nActiveSourceSearches >= nBudget)
		return KadSourceSearchAdmit::DeferGlobalBudget;

	if (tLastGlobalAsk != 0 && nAskIntervalMs != 0)
	{
		const uint32_t elapsed = tNow - tLastGlobalAsk;
		if (elapsed < nAskIntervalMs)
			return KadSourceSearchAdmit::DeferAskInterval;
	}

	return KadSourceSearchAdmit::Emit;
}
