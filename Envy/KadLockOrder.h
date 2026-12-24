//
// KadLockOrder.h
//
// Lock order between the Transfers section and the Kad section.
//
// Global order when both sections are held (outer, then inner):
//   1. CTransfers::m_pSection
//   2. CKademlia::m_pKadSection
//
// Transfers → Kad (correct):
//   Downloads.cpp OnRun holds Transfers.m_pSection, then CDownload::OnRun
//   → RunSearch → MaybeSearchKadSources → SearchSource
//   (DownloadWithSearch.cpp:~205) which takes m_pKadSection.
//   WndDownloads FindMoreSources holds Transfers then calls the same path.
//
// Kad then Transfers (forbidden while Kad is still held):
//   SEARCH_RES must copy candidates under m_pKadSection, release it, then
//   deliver via Transfers. Taking Transfers while Kad is held deadlocks
//   against the transfers thread above.
//
// Datagrams.cpp / CEDPacket::OnPacket do not hold m_pKadSection before
// calling CKademlia::OnPacket; OnPacket acquires the section itself.
//
// Outstanding-request helpers take m_pKadSection. Callers that already
// hold Transfers (SearchSource, ED2K OP_KAD_FWTCPCHECK_ACK) keep
// Transfers → Kad. Packet/timer callers hold Kad only (or neither,
// after OnTimer/Init release). TCP firewall ACK mutates m_firewall
// under m_pKadSection so it cannot race UDP FIREWALLED_* handling.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

inline constexpr int KAD_LOCK_ORDER_TRANSFERS = 1;
inline constexpr int KAD_LOCK_ORDER_KAD = 2;

// Minimum spacing between debug logs when source delivery is refused
// because this thread still holds m_pKadSection.
inline constexpr unsigned KAD_SOURCE_DELIVERY_DROP_LOG_MS = 5000u;

inline bool KadLockOrderTransfersBeforeKad() noexcept
{
	return KAD_LOCK_ORDER_TRANSFERS < KAD_LOCK_ORDER_KAD;
}

inline bool KadSourceDeliveryAllowed(bool kadSectionHeld) noexcept
{
	return !kadSectionHeld;
}

inline bool KadMustDeferSourceDelivery(bool kadSectionHeld) noexcept
{
	return kadSectionHeld;
}

inline bool KadMayMutateOutstandingRequests(bool kadSectionHeld) noexcept
{
	return kadSectionHeld;
}

inline bool KadFileHashAcceptable(const unsigned char* hash, unsigned size) noexcept
{
	return hash != nullptr && size == 16u;
}

// Rate-limit decision for the silent-drop debug log. Returns true when the
// caller should emit one MSG_DEBUG line and updates lastLogTick.
inline bool KadShouldLogSourceDeliveryDrop(bool kadSectionHeld, unsigned now, unsigned& lastLogTick) noexcept
{
	if (!kadSectionHeld)
		return false;
	if (lastLogTick != 0 && (now - lastLogTick) < KAD_SOURCE_DELIVERY_DROP_LOG_MS)
		return false;
	lastLogTick = now;
	return true;
}

inline int& KadSectionHoldDepth() noexcept
{
	static thread_local int depth = 0;
	return depth;
}

inline bool KadSectionHeldByThisThread() noexcept
{
	return KadSectionHoldDepth() > 0;
}

inline void KadNoteSectionEnter() noexcept
{
	++KadSectionHoldDepth();
}

inline void KadNoteSectionLeave() noexcept
{
	if (KadSectionHoldDepth() > 0)
		--KadSectionHoldDepth();
}

// Records that this thread owns m_pKadSection for the lifetime of the
// matching CSingleLock. Nested acquisitions increase the depth.
struct KadSectionHoldScope
{
	bool m_held;

	KadSectionHoldScope() noexcept
	    : m_held(false)
	{
		Acquire();
	}

	KadSectionHoldScope(const KadSectionHoldScope&) = delete;
	KadSectionHoldScope& operator=(const KadSectionHoldScope&) = delete;

	void Acquire() noexcept
	{
		if (!m_held)
		{
			KadNoteSectionEnter();
			m_held = true;
		}
	}

	void Release() noexcept
	{
		if (m_held)
		{
			KadNoteSectionLeave();
			m_held = false;
		}
	}

	~KadSectionHoldScope()
	{
		Release();
	}
};
