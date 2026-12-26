//
// test_ed2k_file_request_outcome_smoke.cpp
//
// Regression tests for the ED2K FILEREQUEST, FILESTATUS and HASHSET reply decision.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/Ed2kFileRequestOutcome.h"
#include "../Envy/Ed2kHashsetPolicy.h"
#include <initializer_list>

namespace
{
struct TestUploadHash
{
	unsigned int nValue = 0;

	void clear()
	{
		nValue = 0;
	}

	friend bool validAndEqual(TestUploadHash oLeft, TestUploadHash oRight)
	{
		return oLeft.nValue != 0 && oLeft.nValue == oRight.nValue;
	}
};

bool TestBusyQueueRequestPreservesRank()
{
	Ed2kDeferredUploadRequest<TestUploadHash> oRequest;
	const TestUploadHash oQueued{1};
	const TestUploadHash oOther{2};
	int nRank = 7;

	// Both a repeat request and a switch to an unavailable file must leave the
	// active upload alone. Before the fix, applying the busy request closed it.
	const auto closeUpload = [&] {
		nRank = -1;
		return false;
	};
	const auto nBusy = Ed2kResolveFileRequestOutcome(false, false, false);
	if (oRequest.Dispatch(nBusy, oQueued, 100, closeUpload) ||
	    oRequest.Dispatch(nBusy, oOther, 101, closeUpload) || nRank != 7)
		return false;

	int nSentRank = -1;
	return oRequest.HandleReask(oQueued, 102, 60, [&] {
		       nSentRank = nRank;
		       return true;
	       }) &&
	       nSentRank == 7;
}

bool TestDeferredUdpReaskOnlySilencesPendingFile()
{
	Ed2kDeferredUploadRequest<TestUploadHash> oRequest;
	const TestUploadHash oPending{1};
	const TestUploadHash oUnrelated{2};
	const auto noRank = [] { return false; };
	const auto nBusy = Ed2kResolveFileRequestOutcome(false, false, false);

	oRequest.Dispatch(nBusy, oPending, 100, noRank);
	if (!oRequest.HandleReask(oPending, 101, 60, noRank) ||
	    oRequest.HandleReask(oUnrelated, 101, 60, noRank) ||
	    oRequest.HandleReask(oPending, 160, 60, noRank))
		return false;

	// A confirmed miss after the lock becomes available ends the deferral
	// and still reaches the normal negative reply path.
	const auto nMissing = Ed2kResolveFileRequestOutcome(true, false, false);
	bool bReportedMissing = false;
	oRequest.Dispatch(nMissing, oPending, 161, [&] {
		bReportedMissing = true;
		return false;
	});
	return bReportedMissing && !oRequest.HandleReask(oPending, 162, 60, noRank);
}

bool TestFileRequestBeforeQueueAndUdpReask()
{
	using Outcome = Ed2kFileRequestOutcome;
	const TestUploadHash file{1};
	const TestUploadHash other{2};
	const auto noRank = [] { return false; };
	Ed2kDeferredUploadRequest<TestUploadHash> request;
	request.RecordFileRequest(Outcome::DeferredBusy, file, 100);
	if (!request.HandleReask(file, 101, 60, noRank) || request.HandleReask(other, 102, 60, noRank))
		return false;
	request.RecordFileRequest(Outcome::AnswerShared, other, 103);
	if (!request.HandleReask(file, 159, 60, noRank) || request.HandleReask(file, 160, 60, noRank))
		return false;

	// A definitive result on a duplicate connection wins within the same tick.
	request.RecordFileRequest(Outcome::DeferredBusy, file, 161);
	for (const bool sameFile : { false, true })
	{
		Ed2kDeferredUploadRequest<TestUploadHash> resolved;
		resolved.RecordFileRequest(Outcome::NotFound, sameFile ? file : other, 161);
		auto survivor = request;
		survivor.MergeFrom(resolved, 162, 60);
		resolved.MergeFrom(request, 162, 60);
		if (survivor.HandleReask(file, 163, 60, noRank) == sameFile ||
		    resolved.HandleReask(file, 163, 60, noRank) == sameFile)
			return false;
	}
	request.RecordFileRequest(Outcome::DeferredBusy, file, 164);
	request.RecordFileRequest(Outcome::AnswerDownload, file, 165);
	return !request.HandleReask(file, 166, 60, noRank);
}

bool TestDeferredUploadSurvivesClientMerge()
{
	Ed2kDeferredUploadRequest<TestUploadHash> oSurvivor;
	Ed2kDeferredUploadRequest<TestUploadHash> oOther;
	const TestUploadHash oOlder{1};
	const TestUploadHash oNewer{2};
	const auto noRank = [] { return false; };
	const auto nBusy = Ed2kResolveFileRequestOutcome(false, false, false);

	oOther.Dispatch(nBusy, oOlder, 100, noRank);
	const auto oStale = oOther;
	oSurvivor.MergeFrom(oOther, 105, 60);
	if (!oSurvivor.HandleReask(oOlder, 106, 60, noRank))
		return false;

	oOther.Dispatch(nBusy, oNewer, 110, noRank);
	oSurvivor.MergeFrom(oOther, 111, 60);
	if (!oSurvivor.HandleReask(oNewer, 112, 60, noRank) ||
	    oSurvivor.HandleReask(oOlder, 112, 60, noRank))
		return false;

	oSurvivor.MergeFrom(oStale, 113, 60);
	if (!oSurvivor.HandleReask(oNewer, 114, 60, noRank) ||
	    oSurvivor.HandleReask(oNewer, 170, 60, noRank))
		return false;

	Ed2kDeferredUploadRequest<TestUploadHash> oEmpty;
	oEmpty.MergeFrom(oStale, 171, 60);
	return !oEmpty.HandleReask(oOlder, 171, 60, noRank);
}

bool TestDeferredUploadReleaseAndReplacement()
{
	Ed2kDeferredUploadRequest<TestUploadHash> oRequest;
	const TestUploadHash oPending{1};
	const TestUploadHash oActive{2};
	const auto noRank = [] { return false; };
	const auto nBusy = Ed2kResolveFileRequestOutcome(false, false, false);

	oRequest.Dispatch(nBusy, oPending, 100, noRank);
	oRequest.Cancel(oActive, 101);
	if (!oRequest.HandleReask(oPending, 101, 60, noRank))
		return false;

	oRequest.Cancel(oPending, 102);
	if (oRequest.HandleReask(oPending, 102, 60, noRank))
		return false;

	oRequest.Dispatch(nBusy, oPending, 103, noRank);
	const auto nFound = Ed2kResolveFileRequestOutcome(true, true, false);
	return oRequest.Dispatch(nFound, oActive, 104, [] { return true; }) &&
	       !oRequest.HandleReask(oPending, 105, 60, noRank);
}
bool TestClientMergeKeepsLatestResolvedRequest()
{
	Ed2kDeferredUploadRequest<TestUploadHash> oDeferred;
	Ed2kDeferredUploadRequest<TestUploadHash> oResolved;
	const TestUploadHash oFile{1};
	const auto noRank = [] { return false; };
	const auto nBusy = Ed2kResolveFileRequestOutcome(false, false, false);
	const auto nMissing = Ed2kResolveFileRequestOutcome(true, false, false);

	oDeferred.Dispatch(nBusy, oFile, 110, noRank);
	oResolved.Dispatch(nMissing, oFile, 110, noRank);

	// A newer answer takes precedence regardless of which client survives.
	oResolved.MergeFrom(oDeferred, 111, 60);
	if (oResolved.HandleReask(oFile, 112, 60, noRank))
		return false;
	oDeferred.MergeFrom(oResolved, 113, 60);
	if (oDeferred.HandleReask(oFile, 114, 60, noRank))
		return false;

	oDeferred.Dispatch(nBusy, oFile, 115, noRank);
	oResolved.MergeFrom(oDeferred, 116, 60);
	return oResolved.HandleReask(oFile, 117, 60, noRank);
}
} // namespace

// Shared file with a free Library lock answers normally.
static bool test_outcome_shared_available_answers()
{
	return Ed2kResolveFileRequestOutcome( true, true, false ) == Ed2kFileRequestOutcome::AnswerShared
		&& Ed2kResolveFileRequestOutcome( true, true, true ) == Ed2kFileRequestOutcome::AnswerShared;
}

// An active download answers even when the library lookup found nothing.
static bool test_outcome_download_answers()
{
	return Ed2kResolveFileRequestOutcome( true, false, true ) == Ed2kFileRequestOutcome::AnswerDownload
		&& Ed2kResolveFileRequestOutcome( false, false, true ) == Ed2kFileRequestOutcome::AnswerDownload;
}

// Transient lock contention must defer, never produce a negative reply:
// this is the false-FILENOTFOUND regression the decision prevents.
static bool test_outcome_busy_defers_not_found()
{
	return Ed2kResolveFileRequestOutcome( false, false, false ) == Ed2kFileRequestOutcome::DeferredBusy;
}

// A held lock with neither a shared match nor a download is a real miss.
static bool test_outcome_genuine_not_found()
{
	return Ed2kResolveFileRequestOutcome( true, false, false ) == Ed2kFileRequestOutcome::NotFound;
}

static bool test_hashset_request_outcomes()
{
	using Outcome = Ed2kHashsetRequestOutcome;
	return Ed2kResolveHashsetRequestOutcome( true, true, true ) == Outcome::Answer
		&& Ed2kResolveHashsetRequestOutcome( false, true, true ) == Outcome::Answer
		&& Ed2kResolveHashsetRequestOutcome( false, true, false ) == Outcome::DeferredBusy
		&& Ed2kResolveHashsetRequestOutcome( false, false, false ) == Outcome::DeferredBusy
		&& Ed2kResolveHashsetRequestOutcome( true, true, false ) == Outcome::MetadataUnavailable
		&& Ed2kResolveHashsetRequestOutcome( true, false, false ) == Outcome::NotFound;
}

static bool test_hashset_reply_requires_complete_wire_count()
{
	return Ed2kHashsetCanAnswer( kEd2kHashsetPartSize - 1, 1 )
		&& ! Ed2kHashsetCanAnswer( kEd2kHashsetPartSize - 1, 2 )
		&& ! Ed2kHashsetCanAnswer( kEd2kHashsetPartSize, 1 )
		&& Ed2kHashsetCanAnswer( kEd2kHashsetPartSize, 2 )
		&& Ed2kHashsetCanAnswer( kEd2kHashsetPartSize * ( UINT16_MAX - 1 ), UINT16_MAX )
		&& ! Ed2kHashsetCanAnswer( 0, 1 )
		&& ! Ed2kHashsetCanAnswer( kEd2kHashsetSizeUnknown, 1 )
		&& ! Ed2kHashsetCanAnswer( kEd2kHashsetPartSize * UINT16_MAX, UINT16_MAX + 1 );
}

static bool test_virtual_id3_hashset_uses_advertised_range()
{
	// VirtualFiles excludes the trailing 128-byte ID3v1 tag from both the
	// advertised size and the range that produced the hashset.
	constexpr auto nSharedSize = kEd2kHashsetPartSize - 64;
	constexpr auto nDiskSize = nSharedSize + 128;
	constexpr auto nStoredCount = Ed2kExpectedPartHashCount(nSharedSize);
	return nStoredCount == 1
		&& Ed2kExpectedPartHashCount(nDiskSize) == 2
		&& Ed2kHashsetCanAnswer(nSharedSize, nStoredCount)
		&& !Ed2kHashsetCanAnswer(nDiskSize, nStoredCount);
}

void register_ed2k_file_request_outcome_smoke_tests( TestSuite& suite )
{
	suite.add_test("ed2k_busy_queue_request_preserves_rank", TestBusyQueueRequestPreservesRank);
	suite.add_test("ed2k_deferred_udp_reask_only_silences_pending_file", TestDeferredUdpReaskOnlySilencesPendingFile);
	suite.add_test("ed2k_file_request_before_queue_and_udp_reask", TestFileRequestBeforeQueueAndUdpReask);
	suite.add_test("ed2k_deferred_upload_survives_client_merge", TestDeferredUploadSurvivesClientMerge);
	suite.add_test("ed2k_deferred_upload_release_and_replacement", TestDeferredUploadReleaseAndReplacement);
	suite.add_test("ed2k_client_merge_keeps_latest_resolved_request", TestClientMergeKeepsLatestResolvedRequest);
	suite.add_test( "ed2k_file_request_shared_available_answers",
		test_outcome_shared_available_answers );
	suite.add_test( "ed2k_file_request_download_answers",
		test_outcome_download_answers );
	suite.add_test( "ed2k_file_request_busy_defers_not_found",
		test_outcome_busy_defers_not_found );
	suite.add_test( "ed2k_file_request_genuine_not_found",
		test_outcome_genuine_not_found );
	suite.add_test( "ed2k_hashset_request_outcomes", test_hashset_request_outcomes );
	suite.add_test( "ed2k_hashset_reply_requires_complete_wire_count",
		test_hashset_reply_requires_complete_wire_count );
	suite.add_test("ed2k_virtual_id3_hashset_uses_advertised_range", test_virtual_id3_hashset_uses_advertised_range);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_file_request_outcome_smoke_tests);
