//
// EDPartMergePolicy.h
//
// Pure decisions for ED2K .part.met import when an existing download already
// owns the same ED2K identity: size compatibility, create-vs-merge disposition,
// pause restore after the asynchronous merge task, and whether source-present
// ranges can still fill destination gaps.
// Header-only so EnvyTests can cover complementary-fragment scenarios without
// the MFC importer.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include "Ed2kHashsetPolicy.h"

#include <cstddef>
#include <cstdint>

// Half-open byte range [begin, end).
struct EDPartByteRange
{
	std::uint64_t begin;
	std::uint64_t end;
};

enum class EDPartImportDisposition : std::uint8_t
{
	CreateNew = 0,
	MergeExisting,
	RejectSizeMismatch,
	RejectUnavailable // completed, moving, or another task already running
};

// Existing and import sizes must both be known and equal before merge.
constexpr bool EDPartImportSizeCompatible(std::uint64_t nExistingSize,
                                          std::uint64_t nImportSize) noexcept
{
	return nExistingSize != 0 && nExistingSize != kEd2kHashsetSizeUnknown &&
	       nImportSize != 0 && nImportSize != kEd2kHashsetSizeUnknown &&
	       nExistingSize == nImportSize;
}

// Target may receive a complementary merge only while it is still an active
// incomplete download (not complete/moving) and not already tasking.
constexpr bool EDPartImportTargetAcceptsMerge(bool bCompleted, bool bMoving,
                                              bool bTasking) noexcept
{
	return !bCompleted && !bMoving && !bTasking;
}

constexpr EDPartImportDisposition EDPartDecideImport(bool bFoundExisting,
                                                     bool bSizeCompatible,
                                                     bool bTargetAcceptsMerge) noexcept
{
	if (!bFoundExisting)
		return EDPartImportDisposition::CreateNew;
	if (!bSizeCompatible)
		return EDPartImportDisposition::RejectSizeMismatch;
	if (!bTargetAcceptsMerge)
		return EDPartImportDisposition::RejectUnavailable;
	return EDPartImportDisposition::MergeExisting;
}

// Resume after merge only when the importer paused an active target. A real
// user pause applied during the merge must stay in place. New downloads start
// with Pause() (real pause) and resume from the .part.met paused flag instead.
// The same decision applies when the importer is cancelled: restore only after
// the merge task has ended, never while it is still writing.
// PauseAll and disk/file Pause(FALSE) do not set m_bPaused; a later Pause()
// after the importer armed restore must cancel that restore instead.
// New imports already use a real Pause(), so Pause() must cancel restore even
// when it no-ops because m_bPaused is already set.
constexpr bool EDPartShouldResumeAfterMerge(bool bWasPausedBeforeImport,
                                            bool bUserPausedNow,
                                            bool bCreatedNew) noexcept
{
	if (bWasPausedBeforeImport)
		return false;
	if (!bCreatedNew && bUserPausedNow)
		return false;
	return true;
}

// Destination still needs bytes that the source .part actually holds (i.e. that
// are outside the source gap map). Mirrors RunMergeFile's empty-list ∩ complement(gaps).
inline bool EDPartHasComplementaryBytes(const EDPartByteRange* pNeeded, std::size_t nNeeded,
                                        const EDPartByteRange* pSourceGaps, std::size_t nGaps,
                                        std::uint64_t nFileSize) noexcept
{
	if (pNeeded == nullptr || nNeeded == 0 || nFileSize == 0 ||
	    nFileSize == kEd2kHashsetSizeUnknown)
		return false;

	for (std::size_t i = 0; i < nNeeded; ++i)
	{
		const EDPartByteRange& need = pNeeded[i];
		if (need.end <= need.begin || need.begin >= nFileSize)
			continue;

		const std::uint64_t nClipEnd = need.end < nFileSize ? need.end : nFileSize;
		std::uint64_t nCursor = need.begin;
		while (nCursor < nClipEnd)
		{
			std::uint64_t nNextGap = nClipEnd;
			bool bInsideGap = false;

			if (pSourceGaps != nullptr)
			{
				for (std::size_t g = 0; g < nGaps; ++g)
				{
					const EDPartByteRange& gap = pSourceGaps[g];
					if (gap.end <= gap.begin)
						continue;
					if (nCursor >= gap.begin && nCursor < gap.end)
					{
						bInsideGap = true;
						if (gap.end < nNextGap)
							nNextGap = gap.end;
						break;
					}
					if (gap.begin > nCursor && gap.begin < nNextGap)
						nNextGap = gap.begin;
				}
			}

			if (!bInsideGap)
				return true; // at least one needed byte is present in the source

			nCursor = nNextGap;
		}
	}

	return false;
}
