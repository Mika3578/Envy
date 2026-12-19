//
// test_upload_queue_lock_order_smoke.cpp
//
// Smoke test for upload queue lock-order constants and contention enqueue
// policy (#332).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/UploadQueueLockOrder.h"

static bool test_upload_queue_lock_order_network_before_queues()
{
	return UPLOAD_LOCK_ORDER_NETWORK == 1
		&& UPLOAD_LOCK_ORDER_QUEUES == 2
		&& UPLOAD_LOCK_ORDER_TRANSFERS == 3
		&& UPLOAD_LOCK_ORDER_NETWORK < UPLOAD_LOCK_ORDER_QUEUES
		&& UPLOAD_LOCK_ORDER_QUEUES < UPLOAD_LOCK_ORDER_TRANSFERS;
}

static bool test_queue_position_allows_enqueue_policy()
{
	// Contention and shutdown must not Enqueue (dequeue-first would reset a
	// live seat). A genuine no-queue miss may Enqueue; ready is not an enqueue
	// path but the helper still returns true for completeness.
	return QueuePositionAllowsEnqueue(qpsNoQueue)
		&& QueuePositionAllowsEnqueue(qpsReady)
		&& !QueuePositionAllowsEnqueue(qpsTransientBusy)
		&& !QueuePositionAllowsEnqueue(qpsShutdown);
}

static bool test_http_reask_multiplier_rejects_negative_position()
{
	// Contended lookups report -1. The old (position+1)/2 path became 0 and
	// divided by zero on the 503 re-ask timer.
	return UploadQueueHttpReaskMultiplier(-1) == 1
		&& UploadQueueHttpReaskMultiplier(0) == 1
		&& UploadQueueHttpReaskMultiplier(1) == 1
		&& UploadQueueHttpReaskMultiplier(9) == 5
		&& UploadQueueHttpReaskMultiplier(10) == 5;
}

static bool test_keep_seat_on_contention_policy()
{
	return QueuePositionKeepsSeatOnContention(qpsTransientBusy, true)
		&& QueuePositionKeepsSeatOnContention(qpsShutdown, true)
		&& !QueuePositionKeepsSeatOnContention(qpsTransientBusy, false)
		&& !QueuePositionKeepsSeatOnContention(qpsNoQueue, true)
		&& !QueuePositionKeepsSeatOnContention(qpsReady, true);
}

void register_upload_queue_lock_order_smoke_tests( TestSuite& suite )
{
	suite.add_test( "upload_queue_lock_order_network_before_queues",
		test_upload_queue_lock_order_network_before_queues );
	suite.add_test( "upload_queue_position_allows_enqueue_policy",
		test_queue_position_allows_enqueue_policy );
	suite.add_test( "upload_queue_http_reask_multiplier",
		test_http_reask_multiplier_rejects_negative_position );
	suite.add_test( "upload_queue_keep_seat_on_contention",
		test_keep_seat_on_contention_policy );
}

ENVY_REGISTER_TEST_MODULE(register_upload_queue_lock_order_smoke_tests);
