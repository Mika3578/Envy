//
// Ed2kFileRequestOutcome.h
//
// Decision policy for ED2K FILEREQUEST, FILESTATUS and HASHSET replies.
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
	AnswerShared,   // Shared file answered from the Library
	AnswerDownload, // Active download answered from transfer state
	DeferredBusy,   // Library lock unavailable: no reply, peer re-asks
	NotFound        // Genuinely missing or not uploadable: FILENOTFOUND
};

// Preserve the latest queue request or release when duplicate clients merge.
// Only a pending hash can suppress a UDP miss, and only until it expires.
template<typename Hash>
class Ed2kDeferredUploadRequest
{
public:
	// A filename lookup can precede a queue request. A definitive result
	// resolves only that file, without replacing an unrelated queued upload.
	void RecordFileRequest(Ed2kFileRequestOutcome outcome, const Hash& hash, std::uint64_t now)
	{
		if (outcome == Ed2kFileRequestOutcome::DeferredBusy)
			Defer(hash, now);
		else
			Cancel(hash, now);
	}

	template<typename ApplyRequest>
	bool Dispatch(Ed2kFileRequestOutcome nOutcome, const Hash& oHash, std::uint64_t tNow, ApplyRequest apply)
	{
		if (nOutcome == Ed2kFileRequestOutcome::DeferredBusy)
		{
			Defer(oHash, tNow);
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
		{
			m_oHash = oOther.m_oHash;
			m_tUpdated = oOther.m_tUpdated;
			m_nUpdate = oOther.m_nUpdate;
		}

		// A filename can be resolved on either duplicate, even one that never
		// held the pending request. Never cancel a different file on merge.
		if (ResolvedBy(*this) || ResolvedBy(oOther))
			m_oHash.clear();
		if (oOther.m_nResolution > m_nResolution && tNow - oOther.m_tResolved < nTimeout)
		{
			m_oResolved = oOther.m_oResolved;
			m_tResolved = oOther.m_tResolved;
			m_nResolution = oOther.m_nResolution;
		}
	}

	void Cancel(const Hash& oHash, std::uint64_t tNow)
	{
		m_oResolved = oHash;
		m_tResolved = tNow;
		m_nResolution = s_nUpdates.fetch_add(1) + 1;
		if (validAndEqual(m_oHash, oHash))
			m_oHash.clear();
	}

	void Clear(std::uint64_t tNow)
	{
		m_oHash.clear();
		MarkUpdated(tNow);
	}

private:
	bool ResolvedBy(const Ed2kDeferredUploadRequest& source) const
	{
		return source.m_nResolution > m_nUpdate && validAndEqual(m_oHash, source.m_oResolved);
	}

	void Defer(const Hash& hash, std::uint64_t now)
	{
		m_oHash = hash;
		MarkUpdated(now);
	}

	void MarkUpdated(std::uint64_t tNow)
	{
		m_tUpdated = tNow;
		// Order events from different clients even when they share the same tick.
		m_nUpdate = s_nUpdates.fetch_add(1) + 1;
	}

	inline static std::atomic<std::uint64_t> s_nUpdates{ 0 };
	Hash m_oHash;
	std::uint64_t m_tUpdated = 0;
	std::uint64_t m_nUpdate = 0;
	Hash m_oResolved;
	std::uint64_t m_tResolved = 0;
	std::uint64_t m_nResolution = 0;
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

enum class Ed2kHashsetRequestOutcome : unsigned char
{
	Answer,
	DeferredBusy,
	MetadataUnavailable,
	NotFound
};

inline Ed2kHashsetRequestOutcome Ed2kResolveHashsetRequestOutcome(
    bool bLibraryLockHeld,
    bool bFileFound,
    bool bHashsetAvailable)
{
	if (bFileFound && bHashsetAvailable)
		return Ed2kHashsetRequestOutcome::Answer;
	if (!bLibraryLockHeld)
		return Ed2kHashsetRequestOutcome::DeferredBusy;
	if (bFileFound)
		return Ed2kHashsetRequestOutcome::MetadataUnavailable;
	return Ed2kHashsetRequestOutcome::NotFound;
}
