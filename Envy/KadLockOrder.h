//
// KadLockOrder.h
//
// Lock order between the Transfers section and the Kad section.
// The transfers thread holds Transfers.m_pSection and then takes
// m_pKadSection through SearchSource (Downloads.cpp OnRun). Source
// delivery must not take Transfers.m_pSection while m_pKadSection is
// held. Copy deliverable candidates under the Kad section, release it,
// then deliver.
//
// Outstanding Kad requests are read and written only while the calling
// thread holds m_pKadSection. Maintenance sends that register after
// OnTimer releases the section rely on the mutators taking that lock.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

// Documented order when both sections are held (outer, then inner):
//   1. CTransfers::m_pSection
//   2. CKademlia::m_pKadSection
//
// The reverse order deadlocks against the transfers thread, which holds
// Transfers and then waits for m_pKadSection.

inline constexpr int KAD_LOCK_ORDER_TRANSFERS = 1;
inline constexpr int KAD_LOCK_ORDER_KAD = 2;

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
