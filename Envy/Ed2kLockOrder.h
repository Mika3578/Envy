//
// Ed2kLockOrder.h
//
// Canonical blocking lock order when both EDClients and Transfers sections
// are held. Always acquire Transfers.m_pSection before EDClients.m_pSection.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

// Documented blocking dual-hold order (outer → inner):
//   1. CTransfers::m_pSection
//   2. CEDClients::m_pSection
//
// The transfers thread already holds Transfers.m_pSection and then takes
// EDClients.m_pSection from nested calls (Connect / IsFull / Add / Remove).
// A blocking EDClients-then-Transfers acquisition deadlocks against that path.
//
// Timed dual holds that start unlocked (CEDClients::OnRun / OnAccept /
// OnPacket, 250 ms) may still take EDClients then Transfers; the timeout
// prevents a permanent wait if Transfers is already held.

inline constexpr int ED2K_LOCK_ORDER_TRANSFERS = 1;
inline constexpr int ED2K_LOCK_ORDER_EDCLIENTS = 2;

inline constexpr bool Ed2kLockOrderTransfersBeforeEdClients()
{
	return ED2K_LOCK_ORDER_TRANSFERS < ED2K_LOCK_ORDER_EDCLIENTS;
}

// Named predicate for static_assert / compile-time checks (MSVC v145).
inline constexpr bool ED2K_LOCK_ORDER_TRANSFERS_BEFORE_EDCLIENTS =
    Ed2kLockOrderTransfersBeforeEdClients();

// Acquire both sections in the blocking dual-hold order. Lockable types must
// expose Lock() with no arguments (for example a recording test lock, or a
// thin adapter around a critical section).
template<typename Lockable>
inline void Ed2kAcquireTransfersThenEdClients(Lockable& transfers, Lockable& edClients)
{
	transfers.Lock();
	edClients.Lock();
}
