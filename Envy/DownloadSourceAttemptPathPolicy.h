//
// DownloadSourceAttemptPathPolicy.h
//
// Pure helpers documenting how ED2K / download sources schedule m_tAttempt
// relative to CalcFailureDelay / DownloadFailureDelayDueTick.
//
// Production paths (develop audit):
// - Close(TRI_UNKNOWN) → OnFailure(FALSE) → CalcFailureDelay (RetryDelay).
// - Close(TRI_TRUE) → OnFailure(TRUE) → CalcFailureDelay (failures unchanged).
// - Close(TRI_FALSE) → Remove (no attempt timer).
// - Some ED2K paths set m_tAttempt to ReAskTime (or ReAskTime/2) *before*
//   Close; OnFailure then keeps max(existing, CalcFailureDelay).
// - OnResume / OnResumeClosed clear m_tAttempt to 0 (fresh dial).
// - CDownloadSource::Equals: when both GUIDs are valid, identity is GUID-only,
//   so the same IP under two GUIDs is two sources (each with its own timer).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include "DownloadFailureDelayPolicy.h"

#include <algorithm>
#include <cstdint>

// Defaults aligned with Settings.cpp eDonkey.ReAskTime (minutes → ms).
inline DWORD Ed2kReAskTimeDefaultMs()
{
	return 29u * 60u * 1000u;
}

inline DWORD Ed2kNoUsefulRangesReAskMs()
{
	// DownloadTransferED2K uses ReAskTime * 500 (half of the second-based value).
	return Ed2kReAskTimeDefaultMs() / 2u;
}

// OnFailure keeps the later due tick when a path pre-armed m_tAttempt.
inline DWORD DownloadSourceRetainLaterAttemptTick(DWORD tExistingAttempt, DWORD tFailureDue)
{
	return (std::max)(tExistingAttempt, tFailureDue);
}

// Models CDownloadSource::Equals GUID-first identity (no MFC hashes).
// When both sides have a GUID, IP/port are ignored.
inline bool DownloadSourceEqualsByGuidOrEndpoint(
    bool bLeftGuidValid,
    bool bRightGuidValid,
    bool bGuidsEqual,
    bool bServerPortsEqual,
    bool bPushStyle,
    bool bServerAddressEqual,
    bool bClientAddressEqual,
    bool bClientPortsEqual)
{
	if (bLeftGuidValid && bRightGuidValid)
		return bGuidsEqual;

	if (!bServerPortsEqual)
		return false;

	if (bPushStyle)
		return bServerAddressEqual && bClientAddressEqual;

	return bClientAddressEqual && bClientPortsEqual;
}

// Fresh duplicate source (m_tAttempt == 0) may dial immediately even if a
// sibling source for the same IP is still in RetryDelay backoff.
inline bool DownloadSourceDuplicateMayBypassSiblingBackoff(
    bool bSourcesEqual,
    DWORD tSiblingAttempt,
    DWORD tNowMs)
{
	if (bSourcesEqual)
		return false;
	return DownloadSourceAttemptMayStart(tNowMs, 0u) &&
	       !DownloadSourceAttemptMayStart(tNowMs, tSiblingAttempt);
}
