//
// test_download_queue_log_policy_smoke.cpp
//
// Regression tests for download queue log selection (#325) and OP_QUEUERANK semantics.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/DownloadQueueLogPolicy.h"

static bool test_download_queue_total_unknown_when_zero()
{
	return !DownloadQueueTotalIsKnown(0u) && DownloadQueueTotalIsKnown(1u) &&
	       DownloadQueueTotalIsKnown(69u) && DownloadQueueTotalIsKnown(0xffffffffu);
}

static bool test_ed2k_op_queuerank_payload_length_gate()
{
	return !Ed2kOpQueueRankPayloadOk(0u) && !Ed2kOpQueueRankPayloadOk(3u) &&
	       Ed2kOpQueueRankPayloadOk(4u) && Ed2kOpQueueRankPayloadOk(8u);
}

static bool test_ed2k_op_queuerank_clears_stale_total()
{
	return Ed2kOpQueueRankClearsQueueTotal() == 0u;
}

void register_download_queue_log_policy_smoke_tests(TestSuite& suite)
{
	suite.add_test("download_queue_total_unknown_when_zero", test_download_queue_total_unknown_when_zero);
	suite.add_test("ed2k_op_queuerank_payload_length_gate", test_ed2k_op_queuerank_payload_length_gate);
	suite.add_test("ed2k_op_queuerank_clears_stale_total", test_ed2k_op_queuerank_clears_stale_total);
}

ENVY_REGISTER_TEST_MODULE(register_download_queue_log_policy_smoke_tests);