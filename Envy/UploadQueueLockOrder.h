// SPDX-License-Identifier: AGPL-3.0-or-later
//
// UploadQueueLockOrder.h
//
// Lock order for upload queue position lookups.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

// Explicit states for CUploadQueues::GetPosition(). Kept here so EnvyTests can
// cover the enqueue policy without pulling the MFC UploadQueues header.
enum QueuePositionState
{
	qpsReady,         // Queue position is valid
	qpsTransientBusy, // A bounded lock wait timed out; retry later
	qpsNoQueue,       // No valid queue tracks this upload
	qpsShutdown       // Envy is closing; teardown owns the transfer
};

/// True when a failed GetPosition may safely call Enqueue. Contention and
/// shutdown must not Enqueue: it dequeues first and would reset a live seat.
inline bool QueuePositionAllowsEnqueue(QueuePositionState state) noexcept
{
	return state != qpsTransientBusy && state != qpsShutdown;
}

// HTTP 503 re-ask uses (position+1)/2. A contended GetPosition returns -1, so
// clamp before that arithmetic; position 0 is the ready-to-send path.
inline int UploadQueueHttpReaskMultiplier(int nPosition) noexcept
{
	if (nPosition < 1)
		nPosition = 1;
	return (nPosition <= 9) ? ((nPosition + 1) / 2) : 5;
}

// A seated upload must keep its queue seat when the position lookup is busy
// or the process is shutting down. Dequeue + BUSY on that path drops a live
// client because a bounded lock wait timed out.
inline bool QueuePositionKeepsSeatOnContention(QueuePositionState state,
                                               bool bSeated) noexcept
{
	return bSeated && (state == qpsTransientBusy || state == qpsShutdown);
}

// How the sections actually nest:
//   - The transfers thread runs transfers while holding
//     CTransfers::m_pSection (recursive on that thread), and ranking inside
//     it acquires CNetwork::m_pSection before CUploadQueues::m_pSection.
//   - CUploadQueue::Start, reached while UploadQueues is held, touches the
//     transfers list; safe because those calls run on the transfers thread,
//     which already holds CTransfers::m_pSection, and no other thread takes
//     CTransfers::m_pSection while holding CUploadQueues::m_pSection.
//   - Never acquire CNetwork::m_pSection after CUploadQueues::m_pSection:
//     CUploadQueues::GetPosition takes Network first and would deadlock
//     against itself in reverse.

inline constexpr int UPLOAD_LOCK_ORDER_NETWORK = 1;
inline constexpr int UPLOAD_LOCK_ORDER_QUEUES = 2;
inline constexpr int UPLOAD_LOCK_ORDER_TRANSFERS = 3;

static_assert(UPLOAD_LOCK_ORDER_NETWORK < UPLOAD_LOCK_ORDER_QUEUES,
              "CNetwork::m_pSection must be acquired before CUploadQueues::m_pSection");
// Higher number = outer / already-held on the transfers thread: Transfers is
// held before ranking acquires Network then UploadQueues (see comment above).
static_assert(UPLOAD_LOCK_ORDER_QUEUES < UPLOAD_LOCK_ORDER_TRANSFERS,
              "CTransfers::m_pSection is already held before CUploadQueues::m_pSection on the transfers thread");
