//
// test_ed2k_request_pipe_smoke.cpp
//
// Deterministic tests for ED2K download request-pipe slot semantics
// (Lot G / "Too many pending requests (3 >= 3)"). No live network.
//
// Locks current behaviour:
// - Default RequestPipe is 3.
// - Saturation is counted by outstanding range entries, not by bytes.
// - Partial receipt shrinks a range in place and leaves size unchanged, so
//   SendFragmentRequests correctly reports pipe-full until a range completes.
// - Completing a range frees one slot and allows another request.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/Ed2kRequestPipePolicy.h"
#include "../Envy/Ed2kUdpReask.h"
#include "../Envy/DownloadSourceAttemptPathPolicy.h"

static bool test_request_pipe_default_is_three()
{
	return Ed2kRequestPipeDefault() == 3u && Ed2kRequestPipeMin() == 1u &&
	       Ed2kRequestPipeMax() == 10u;
}

static bool test_pipe_saturated_at_limit()
{
	return Ed2kRequestPipeIsSaturated(3, Ed2kRequestPipeDefault()) &&
	       !Ed2kRequestPipeIsSaturated(2, Ed2kRequestPipeDefault()) &&
	       Ed2kRequestPipeIsSaturated(4, Ed2kRequestPipeDefault());
}

static bool test_partial_receipt_keeps_pipe_full()
{
	Ed2kPendingRequestQueue oRequested;
	oRequested.push_back(0, 90000);
	oRequested.push_back(90000, 180000);
	oRequested.push_back(180000, 270000);

	if (!Ed2kRequestPipeIsSaturated(oRequested.size(), Ed2kRequestPipeDefault()))
		return false;

	// Peer sends the first ~10 KiB of the first outstanding range.
	oRequested.erase(0, 10000);

	// Slot count stays 3 → SendFragmentRequests logs "Too many pending" and
	// returns without scheduling a fourth request. This is normal saturation.
	return oRequested.size() == 3u &&
	       Ed2kRequestPipeIsSaturated(oRequested.size(), Ed2kRequestPipeDefault());
}

static bool test_full_range_receipt_frees_one_slot()
{
	Ed2kPendingRequestQueue oRequested;
	oRequested.push_back(0, 90000);
	oRequested.push_back(90000, 180000);
	oRequested.push_back(180000, 270000);

	oRequested.erase(0, 90000);

	return oRequested.size() == 2u &&
	       !Ed2kRequestPipeIsSaturated(oRequested.size(), Ed2kRequestPipeDefault());
}

static bool test_clear_requests_empties_pipe()
{
	Ed2kPendingRequestQueue oRequested;
	oRequested.push_back(0, 1000);
	oRequested.push_back(1000, 2000);
	oRequested.push_back(2000, 3000);
	oRequested.clear();
	return oRequested.empty() && oRequested.size() == 0u;
}

static bool test_middle_split_increases_entry_count()
{
	// Mirrors Ranges::Queue: erasing the middle of a single range splits it
	// into two entries. Production SENDINPART usually arrives from the start
	// of a requested range, but this locks the underlying queue rule.
	Ed2kPendingRequestQueue oRequested;
	oRequested.push_back(0, 90000);
	oRequested.erase(30000, 60000);
	return oRequested.size() == 2u;
}

static bool test_reask_then_destructive_failure_keeps_later_due()
{
	const DWORD tNow = 4000000u;
	const DWORD tReAsk = tNow + Ed2kReAskTimeDefaultMs();
	DWORD nFailuresAfter = 0;
	DWORD tFailureDue = 0;

	DownloadDestructiveConnectFailSchedule(
	    tNow,
	    DownloadFailureRetryDelayDefaultMs(),
	    0u,
	    0u,
	    &nFailuresAfter,
	    &tFailureDue);

	const DWORD tKept =
	    DownloadSourceRetainLaterAttemptTick(tReAsk, tFailureDue);

	// Default ReAsk (29 min) is later than first destructive RetryDelay (20 min).
	return nFailuresAfter == 1u && tKept == tReAsk && tReAsk > tFailureDue &&
	       !DownloadSourceAttemptMayStart(tFailureDue, tKept);
}

static bool test_guid_mismatch_allows_duplicate_immediate_dial()
{
	const bool bEqual = DownloadSourceEqualsByGuidOrEndpoint(
	    true, true, false, true, false, true, true, true);
	const DWORD tNow = 1000u;
	const DWORD tSiblingBackoff = tNow + 2u * DownloadFailureRetryDelayDefaultMs();

	return !bEqual &&
	       DownloadSourceDuplicateMayBypassSiblingBackoff(
	           bEqual, tSiblingBackoff, tNow);
}

static bool test_same_guid_coalesces_sources()
{
	return DownloadSourceEqualsByGuidOrEndpoint(
	    true, true, true, false, false, false, false, false);
}

static bool test_direct_endpoint_equals_without_guid()
{
	return DownloadSourceEqualsByGuidOrEndpoint(
	           false, false, false, true, false, true, true, true) &&
	       !DownloadSourceEqualsByGuidOrEndpoint(
	           false, false, false, true, false, true, true, false);
}

static bool test_udp_reask_belongs_to_one_queue_attempt()
{
	constexpr std::uint8_t missing[] = { 0xc5, 0x92 };
	constexpr std::uint8_t full[] = { 0xc5, 0x93 };
	constexpr std::uint8_t shortAck[] = { 0xc5, 0x91 };
	constexpr std::uint8_t server[] = { 0xe3, 0x92 };
	constexpr std::uint8_t padded[] = { 0xc5, 0x92, 0x00 };
	if (!Ed2kIsBodylessQueueReply(missing, 2) || !Ed2kIsBodylessQueueReply(full, 2) ||
	    Ed2kIsBodylessQueueReply(shortAck, 2) || Ed2kIsBodylessQueueReply(server, 2) ||
	    Ed2kIsBodylessQueueReply(missing, 1) || Ed2kIsBodylessQueueReply(padded, 3))
		return false;

	Ed2kUdpReask pending;
	constexpr std::uint32_t interval = 1740000;
	constexpr std::uint32_t sentAt = 0xfffffff0;
	if (pending.Consume(1, 4665, sentAt) || pending.Due(interval - 20001, interval) ||
	    !pending.Due(interval - 20000, interval) || pending.Due(interval, interval))
		return false;

	pending.Record(1, 4665, sentAt, 50, false);
	if (pending.Due(interval - 10, interval) || pending.Consume(1, 4665, sentAt))
		return false;

	pending.Reset();
	pending.Record(1, 4665, sentAt, 50, true);
	if (pending.Consume(2, 4665, 1) || pending.Consume(1, 4675, 1) ||
	    !pending.Consume(1, 4665, 33) || pending.Consume(1, 4665, 33))
		return false;

	pending.Reset();
	pending.Record(1, 4665, sentAt, 50, true);
	if (pending.Consume(1, 4665, 34))
		return false;

	pending.Reset();
	pending.Record(1, 4665, sentAt, 50, true);
	pending.Reset();
	return !pending.Consume(1, 4665, 1) && pending.Due(interval - 1, interval);
}

void register_ed2k_request_pipe_smoke_tests(TestSuite& suite)
{
	suite.add_test("ed2k_udp_reask_ownership", test_udp_reask_belongs_to_one_queue_attempt);
	suite.add_test("ed2k_request_pipe_default_three",
	               test_request_pipe_default_is_three);
	suite.add_test("ed2k_request_pipe_saturated_at_limit",
	               test_pipe_saturated_at_limit);
	suite.add_test("ed2k_request_pipe_partial_keeps_full",
	               test_partial_receipt_keeps_pipe_full);
	suite.add_test("ed2k_request_pipe_full_range_frees_slot",
	               test_full_range_receipt_frees_one_slot);
	suite.add_test("ed2k_request_pipe_clear_empties",
	               test_clear_requests_empties_pipe);
	suite.add_test("ed2k_request_pipe_middle_split_grows",
	               test_middle_split_increases_entry_count);
	suite.add_test("ed2k_attempt_reask_keeps_later_due",
	               test_reask_then_destructive_failure_keeps_later_due);
	suite.add_test("ed2k_attempt_guid_mismatch_bypasses_sibling",
	               test_guid_mismatch_allows_duplicate_immediate_dial);
	suite.add_test("ed2k_attempt_same_guid_coalesces",
	               test_same_guid_coalesces_sources);
	suite.add_test("ed2k_attempt_direct_endpoint_equals",
	               test_direct_endpoint_equals_without_guid);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_request_pipe_smoke_tests);
