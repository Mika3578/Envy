//
// Ed2kFileRequestOutcome.h
//
// Decision policy for ED2K FILEREQUEST replies.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <atomic>
#include <cstdint>

// A transient Library lock timeout must not become a protocol-visible
// FILENOTFOUND for a shared-only file: eMule/aMule peers re-ask, so the
// busy case defers by silence instead of reporting a missing file.
enum class Ed2kFileRequestOutcome : unsigned char
{
	AnswerShared,   // Shared and uploadable: FILEREQANSWER + comments
	AnswerDownload, // Active download source: FILEREQANSWER with its name
	DeferredBusy,   // Library lock unavailable: no reply, peer re-asks
	NotFound        // Genuinely missing or not uploadable: FILENOTFOUND
};

// Preserve the latest queue request or release when duplicate clients merge.
// Only a pending hash can suppress a UDP miss, and only until it expires.
template<typename Hash>
class Ed2kDeferredUploadRequest
{
public:
	template<typename ApplyRequest>
	bool Dispatch(Ed2kFileRequestOutcome nOutcome, const Hash& oHash, std::uint64_t tNow, ApplyRequest apply)
	{
		if (nOutcome == Ed2kFileRequestOutcome::DeferredBusy)
		{
			m_oHash = oHash;
			MarkUpdated(tNow);
			return false;
		}

		Clear(tNow);
		return apply();
	}

	template<typename SendRank>
	bool HandleReask(const Hash& oHash, std::uint64_t tNow, std::uint64_t nTimeout, SendRank sendRank) const
	{
		return sendRank() || (validAndEqual(m_oHash, oHash) && tNow - m_tUpdated < nTimeout);
	}

	void MergeFrom(const Ed2kDeferredUploadRequest& oOther, std::uint64_t tNow, std::uint64_t nTimeout)
	{
		if (oOther.m_nUpdate > m_nUpdate && tNow - oOther.m_tUpdated < nTimeout)
			*this = oOther;
	}

	void Cancel(const Hash& oHash, std::uint64_t tNow)
	{
		if (validAndEqual(m_oHash, oHash))
			Clear(tNow);
	}

	void Clear(std::uint64_t tNow)
	{
		m_oHash.clear();
		MarkUpdated(tNow);
	}

private:
	void MarkUpdated(std::uint64_t tNow)
	{
		m_tUpdated = tNow;
		// Order events from different clients even when they share the same tick.
		m_nUpdate = s_nUpdates.fetch_add(1, std::memory_order_relaxed) + 1;
	}

	inline static std::atomic<std::uint64_t> s_nUpdates{ 0 };
	Hash m_oHash;
	std::uint64_t m_tUpdated = 0;
	std::uint64_t m_nUpdate = 0;
};

// Precedence: a shared file the queues can serve wins over an active
// download, a download match wins over deferral and a real miss, and
// contention defers before any negative reply is produced.
inline Ed2kFileRequestOutcome Ed2kResolveFileRequestOutcome(
    bool bLibraryLockHeld,
    bool bSharedFileAvailable,
    bool bDownloadMatch)
{
	if (bLibraryLockHeld && bSharedFileAvailable)
		return Ed2kFileRequestOutcome::AnswerShared;
	if (bDownloadMatch)
		return Ed2kFileRequestOutcome::AnswerDownload;
	if (!bLibraryLockHeld)
		return Ed2kFileRequestOutcome::DeferredBusy;
	return Ed2kFileRequestOutcome::NotFound;
}
