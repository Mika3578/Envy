//
// ManagedSearchDebugLog.h
//
// Pure helpers for managed-search DEBUG aggregation and G1 send-bound
// documentation. No MFC / network / client objects — shared by
// ManagedSearch.cpp and EnvyTests.
//
// ExecuteG1Mesh used to log one DEBUG line per call. With many active
// CManagedSearch instances that produced log floods even though each
// search is already gated by QueryGlobalThrottle and SearchManager::OnRun
// returns after one successful Execute. Aggregate counts only; never log
// endpoints here. Wire-rate fairness across searches remains #319.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <algorithm>
#include <cstdint>

// Pending DEBUG counters for managed-search UDP sends (G1 multicast and
// ED2K server walk). Counts only — no addresses or payloads.
struct ManagedSearchDebugLogState
{
	bool bHasEmitted = false;
	std::uint32_t tLastEmit = 0;
	std::uint32_t nG1Multicast = 0;
	std::uint32_t nEd2kUdp = 0;
};

struct ManagedSearchDebugLogSnapshot
{
	std::uint32_t nG1Multicast = 0;
	std::uint32_t nEd2kUdp = 0;
};

inline void ManagedSearchDebugLogNoteG1(ManagedSearchDebugLogState& state)
{
	++state.nG1Multicast;
}

inline void ManagedSearchDebugLogNoteEd2k(ManagedSearchDebugLogState& state)
{
	++state.nEd2kUdp;
}

// Emit at most once per nWindowMs when there is pending traffic. Uses
// unsigned tick wrap (GetTickCount-compatible). On success, clears the
// pending counters into outSnapshot and advances tLastEmit.
inline bool ManagedSearchDebugLogTryEmit(
    ManagedSearchDebugLogState& state,
    std::uint32_t tNow,
    std::uint32_t nWindowMs,
    ManagedSearchDebugLogSnapshot& outSnapshot)
{
	if (state.nG1Multicast == 0 && state.nEd2kUdp == 0)
		return false;

	if (state.bHasEmitted &&
	    (tNow - state.tLastEmit) < nWindowMs)
		return false;

	outSnapshot.nG1Multicast = state.nG1Multicast;
	outSnapshot.nEd2kUdp = state.nEd2kUdp;
	state.nG1Multicast = 0;
	state.nEd2kUdp = 0;
	state.tLastEmit = tNow;
	state.bHasEmitted = true;
	return true;
}

// Upper bound on G1 multicast SendQuery attempts in a wall window when:
// - each search may send at most once per nPerSearchThrottleMs, and
// - SearchManager::OnRun allows at most one successful Execute per
//   nOnRunIntervalMs (and ExecuteG1Mesh returns TRUE when invoked).
// Matches Shareaza's per-search timer + OnRun return-after-success shape;
// not a new policy knob.
inline std::uint32_t ManagedSearchMaxG1MulticastSends(
    std::uint32_t nSearches,
    std::uint32_t nOnRunIntervalMs,
    std::uint32_t nPerSearchThrottleMs,
    std::uint32_t nWindowMs)
{
	if (nSearches == 0 || nWindowMs == 0)
		return 0;

	const std::uint32_t nOnRunSlots =
	    nOnRunIntervalMs == 0
	        ? nWindowMs
	        : (nWindowMs / nOnRunIntervalMs) + 1u;

	const std::uint32_t nPerSearch =
	    nPerSearchThrottleMs == 0
	        ? nWindowMs
	        : (nWindowMs / nPerSearchThrottleMs) + 1u;

	const std::uint64_t nBySearch =
	    static_cast<std::uint64_t>(nSearches) * nPerSearch;
	const std::uint64_t nCap = (std::min)(
	    static_cast<std::uint64_t>(nOnRunSlots),
	    nBySearch);
	return nCap > 0xffffffffull
	           ? 0xffffffffu
	           : static_cast<std::uint32_t>(nCap);
}
