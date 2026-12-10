//
// test_ed2k_lock_order_smoke.cpp
//
// Smoke test for the blocking ED2K dual-hold lock order
// (Transfers before EDClients). Uses a recording lock so the acquisition
// helper can be checked without MFC.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/Ed2kLockOrder.h"

#include <vector>

namespace {

struct RecordingLock
{
	std::vector<int>* order = nullptr;
	int id = 0;

	void Lock()
	{
		if ( order != nullptr )
			order->push_back( id );
	}
};

} // namespace

static_assert( ED2K_LOCK_ORDER_TRANSFERS_BEFORE_EDCLIENTS );
static_assert( Ed2kLockOrderTransfersBeforeEdClients() );

static bool test_ed2k_lock_order_transfers_before_edclients_constants()
{
	return Ed2kLockOrderTransfersBeforeEdClients()
		&& ED2K_LOCK_ORDER_TRANSFERS == 1
		&& ED2K_LOCK_ORDER_EDCLIENTS == 2;
}

static bool test_ed2k_acquire_transfers_then_edclients_order()
{
	std::vector<int> order;
	RecordingLock transfers{ &order, ED2K_LOCK_ORDER_TRANSFERS };
	RecordingLock edClients{ &order, ED2K_LOCK_ORDER_EDCLIENTS };

	Ed2kAcquireTransfersThenEdClients( transfers, edClients );

	return order.size() == 2
		&& order[0] == ED2K_LOCK_ORDER_TRANSFERS
		&& order[1] == ED2K_LOCK_ORDER_EDCLIENTS;
}

static bool test_ed2k_acquire_rejects_inverted_order_when_swapped()
{
	// Calling the helper with arguments swapped records EDClients then
	// Transfers. That sequence is exactly the Browse regression from #154
	// and must not match the documented blocking dual-hold order.
	std::vector<int> order;
	RecordingLock transfers{ &order, ED2K_LOCK_ORDER_TRANSFERS };
	RecordingLock edClients{ &order, ED2K_LOCK_ORDER_EDCLIENTS };

	Ed2kAcquireTransfersThenEdClients( edClients, transfers );

	const bool inverted = order.size() == 2
		&& order[0] == ED2K_LOCK_ORDER_EDCLIENTS
		&& order[1] == ED2K_LOCK_ORDER_TRANSFERS;
	const bool matchesPolicy = order.size() == 2
		&& order[0] == ED2K_LOCK_ORDER_TRANSFERS
		&& order[1] == ED2K_LOCK_ORDER_EDCLIENTS;

	return inverted && ! matchesPolicy;
}

void register_ed2k_lock_order_smoke_tests( TestSuite& suite )
{
	suite.add_test( "ed2k_lock_order_transfers_before_edclients_constants",
		test_ed2k_lock_order_transfers_before_edclients_constants );
	suite.add_test( "ed2k_acquire_transfers_then_edclients_order",
		test_ed2k_acquire_transfers_then_edclients_order );
	suite.add_test( "ed2k_acquire_rejects_inverted_order_when_swapped",
		test_ed2k_acquire_rejects_inverted_order_when_swapped );
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_lock_order_smoke_tests);
