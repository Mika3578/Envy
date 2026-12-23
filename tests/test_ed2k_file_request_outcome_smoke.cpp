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

void register_ed2k_file_request_outcome_smoke_tests( TestSuite& suite )
{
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
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_file_request_outcome_smoke_tests);
