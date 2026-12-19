//
// test_edpart_merge_policy.cpp
//
// Regression coverage for ED2K .part.met import merge-into-existing policy:
// size identity, create-vs-merge disposition, busy/completed rejects, and
// complementary fragment usefulness without weakening Phase 3 path/met gates.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/EDPartMergePolicy.h"

namespace
{

bool test_size_compatible()
{
	constexpr std::uint64_t nSize = 1024;
	return EDPartImportSizeCompatible(nSize, nSize) &&
	       !EDPartImportSizeCompatible(nSize, nSize + 1) &&
	       !EDPartImportSizeCompatible(0, nSize) &&
	       !EDPartImportSizeCompatible(nSize, 0) &&
	       !EDPartImportSizeCompatible(kEd2kHashsetSizeUnknown, nSize) &&
	       !EDPartImportSizeCompatible(nSize, kEd2kHashsetSizeUnknown);
}

bool test_target_accepts_merge()
{
	return EDPartImportTargetAcceptsMerge(false, false, false) &&
	       !EDPartImportTargetAcceptsMerge(true, false, false) &&
	       !EDPartImportTargetAcceptsMerge(false, true, false) &&
	       !EDPartImportTargetAcceptsMerge(false, false, true) &&
	       !EDPartImportTargetAcceptsMerge(true, true, true);
}

bool test_decide_create_vs_merge()
{
	return EDPartDecideImport(false, false, false) == EDPartImportDisposition::CreateNew &&
	       EDPartDecideImport(true, true, true) == EDPartImportDisposition::MergeExisting &&
	       EDPartDecideImport(true, false, true) ==
	           EDPartImportDisposition::RejectSizeMismatch &&
	       EDPartDecideImport(true, true, false) ==
	           EDPartImportDisposition::RejectUnavailable;
}

// Synthetic complementary parts: dest still needs [50,150); source holds
// [0,100) (gap [100,200)) so the overlap [50,100) is useful.
bool test_complementary_useful_overlap()
{
	constexpr std::uint64_t nFileSize = 200;
	const EDPartByteRange needed[] = { { 50, 150 } };
	const EDPartByteRange gaps[] = { { 100, 200 } };
	return EDPartHasComplementaryBytes(needed, 1, gaps, 1, nFileSize);
}

// Same identity but no complementary bytes: dest needs only what source lacks.
bool test_complementary_no_overlap()
{
	constexpr std::uint64_t nFileSize = 200;
	const EDPartByteRange needed[] = { { 100, 200 } };
	const EDPartByteRange gaps[] = { { 100, 200 } };
	return !EDPartHasComplementaryBytes(needed, 1, gaps, 1, nFileSize);
}

// Two successive complementary imports: after first fills [0,100), a second
// source with present [100,200) still has useful bytes for remaining need.
bool test_successive_complementary_imports()
{
	constexpr std::uint64_t nFileSize = 200;
	const EDPartByteRange neededAfterFirst[] = { { 100, 200 } };
	const EDPartByteRange secondGaps[] = { { 0, 100 } }; // second source missing first half
	return EDPartHasComplementaryBytes(neededAfterFirst, 1, secondGaps, 1, nFileSize);
}

// Concurrent-style disposition: while a merge task is running, decide reject.
bool test_concurrent_busy_rejects_duplicate_create()
{
	return EDPartDecideImport(true, true, /*bTargetAcceptsMerge=*/false) ==
	       EDPartImportDisposition::RejectUnavailable;
}

bool test_resume_after_merge_respects_prior_and_user_pause()
{
	return EDPartShouldResumeAfterMerge(false, false, false) &&
	       !EDPartShouldResumeAfterMerge(true, false, false) &&
	       !EDPartShouldResumeAfterMerge(false, true, false) &&
	       EDPartShouldResumeAfterMerge(false, true, true) &&
	       !EDPartShouldResumeAfterMerge(true, true, true);
}

// After the merge task ends, cancel uses the same restore decision as a
// completed import wait: resume an importer-owned pause, keep a user pause.
bool test_cancel_restore_uses_same_resume_policy()
{
	return EDPartShouldResumeAfterMerge(false, false, false) &&
	       !EDPartShouldResumeAfterMerge(false, true, false) &&
	       !EDPartShouldResumeAfterMerge(true, false, false) &&
	       EDPartShouldResumeAfterMerge(false, false, true);
}

// PauseAll uses Pause(FALSE), and new imports already have m_bPaused set, so
// policy alone would still resume. CDownload::Pause cancels the armed restore
// even when Pause() no-ops.
bool test_pause_all_is_invisible_to_real_pause_flag()
{
	return EDPartShouldResumeAfterMerge(/*bWasPausedBeforeImport=*/false,
	                                    /*bUserPausedNow=*/false,
	                                    /*bCreatedNew=*/false) &&
	       EDPartShouldResumeAfterMerge(false, true, true);
}

} // namespace

void register_edpart_merge_policy_tests(TestSuite& suite)
{
	suite.add_test("edpart_merge_size", test_size_compatible);
	suite.add_test("edpart_merge_target", test_target_accepts_merge);
	suite.add_test("edpart_merge_decide", test_decide_create_vs_merge);
	suite.add_test("edpart_merge_complementary", test_complementary_useful_overlap);
	suite.add_test("edpart_merge_no_overlap", test_complementary_no_overlap);
	suite.add_test("edpart_merge_successive", test_successive_complementary_imports);
	suite.add_test("edpart_merge_busy", test_concurrent_busy_rejects_duplicate_create);
	suite.add_test("edpart_merge_resume_after", test_resume_after_merge_respects_prior_and_user_pause);
	suite.add_test("edpart_merge_cancel_restore", test_cancel_restore_uses_same_resume_policy);
	suite.add_test("edpart_merge_pause_all_temp", test_pause_all_is_invisible_to_real_pause_flag);
}

ENVY_REGISTER_TEST_MODULE(register_edpart_merge_policy_tests);
