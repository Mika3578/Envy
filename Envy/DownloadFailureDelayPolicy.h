//
// DownloadFailureDelayPolicy.h
//
// Pure download-source failure delay helpers (no MFC Settings / network).
// Shared by CDownloadSource::CalcFailureDelay and EnvyTests.
//
// Models the Shareaza-lineage attempt timer used after a transfer close:
//   m_tAttempt = DownloadFailureDelayDueTick(...)
// StartNewTransfer may dial when m_tAttempt == 0 (fresh) or when
// m_tAttempt > 0 && m_tAttempt <= tNow (due). Connect timeout
// (Settings.Connection.TimeoutConnect, default 15 s) is the dial budget for
// one attempt; it is not the retry interval. RetryDelay default is 10 min
// with exponential growth on the failure/busy factor.
//
// Destructive OnFailure increments m_nFailures before calling this helper, so
// the first connect-timeout failure uses factor 1 (2 * RetryDelay).
// Nondestructive OnFailure leaves m_nFailures unchanged (factor 0 → RetryDelay).
//
// Paused downloads currently return ConnectThrottle as an absolute tick value
// (legacy quirk; Resume clears m_tAttempt via OnResume). Keep that behaviour
// until a dedicated fix is proven necessary.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstdint>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
using DWORD = std::uint32_t;
#endif

// Defaults must stay aligned with Settings.cpp Add() registrations.
inline DWORD DownloadFailureRetryDelayDefaultMs()
{
	return 10u * 60u * 1000u;
}

inline DWORD DownloadFailureRetryDelayMinMs()
{
	return 120u * 1000u;
}

inline DWORD DownloadFailureRetryDelayMaxMs()
{
	return 60u * 60u * 1000u;
}

inline DWORD DownloadFailureConnectThrottleDefaultMs()
{
	return 250u;
}

inline DWORD DownloadFailureDelayFactor(DWORD nBusyCount, DWORD nFailures)
{
	const DWORD nBusyFactor = nBusyCount ? (nBusyCount - 1u) : 0u;
	return (nBusyFactor > nFailures) ? nBusyFactor : nFailures;
}

inline DWORD DownloadFailureDelayMs(DWORD nRetryDelayMs, DWORD nBusyCount, DWORD nFailures)
{
	DWORD nDelayFactor = DownloadFailureDelayFactor(nBusyCount, nFailures);
	// Guard the shift: factor 31+ is undefined for 32-bit left shift.
	if (nDelayFactor >= 31u)
		nDelayFactor = 30u;

	DWORD nDelay = nRetryDelayMs * (1u << nDelayFactor);

	if (nDelayFactor < 20u)
	{
		if (nDelay > 3600000u)
			nDelay = 3600000u;
	}
	else
	{
		if (nDelay > 72000000u)
			nDelay = 72000000u;
	}

	return nDelay;
}

// Absolute due tick for the next dial attempt (same return shape as
// CDownloadSource::CalcFailureDelay).
inline DWORD DownloadFailureDelayDueTick(
    DWORD tNowMs,
    DWORD nRetryAfterSec,
    bool bPaused,
    DWORD nConnectThrottleMs,
    DWORD nRetryDelayMs,
    DWORD nBusyCount,
    DWORD nFailures)
{
	if (nRetryAfterSec)
		return tNowMs + nRetryAfterSec * 1000u;

	if (bPaused)
		return nConnectThrottleMs;

	return tNowMs + DownloadFailureDelayMs(nRetryDelayMs, nBusyCount, nFailures);
}

// StartNewTransfer eligibility for a single idle source's attempt timer.
inline bool DownloadSourceAttemptMayStart(DWORD tNowMs, DWORD tAttemptMs)
{
	if (tAttemptMs == 0u)
		return true;
	return tAttemptMs > 0u && tAttemptMs <= tNowMs;
}

// Destructive connect-fail path: Close(TRI_UNKNOWN) → OnFailure(FALSE).
// Returns the new failure count and due tick after one destructive failure.
inline void DownloadDestructiveConnectFailSchedule(
    DWORD tNowMs,
    DWORD nRetryDelayMs,
    DWORD nBusyCount,
    DWORD nFailuresBefore,
    DWORD* pnFailuresAfter,
    DWORD* ptAttemptDue)
{
	DWORD nFailures = nFailuresBefore + 1u;
	if (pnFailuresAfter)
		*pnFailuresAfter = nFailures;
	if (ptAttemptDue)
	{
		*ptAttemptDue = DownloadFailureDelayDueTick(
		    tNowMs,
		    0u,
		    false,
		    DownloadFailureConnectThrottleDefaultMs(),
		    nRetryDelayMs,
		    nBusyCount,
		    nFailures);
	}
}
